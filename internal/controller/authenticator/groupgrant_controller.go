package authenticator

import (
	"context"
	"fmt"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	reconcilepkg "sigs.k8s.io/controller-runtime/pkg/reconcile"

	authenticatorv1alpha1 "go.holos.run/authenticator/api/authenticator/v1alpha1"
	"go.holos.run/authenticator/internal/authenticator"
)

// GroupGrantReconciler reports the status of an authenticator.holos.run
// GroupGrant. It never writes the Store: the Backend reconciler reads the
// grants naming a Backend and merges their groups into that Backend's anyOf
// filter. This reconciler only tells the grant's author whether the grant was
// accepted and whether the Backend it names exists.
type GroupGrantReconciler struct {
	// Client is the manager's cached client for GroupGrants and Backends.
	client.Client
	// Recorder emits Kubernetes Events for condition transitions.
	Recorder record.EventRecorder
}

// The GroupGrant markers carry the authorizer's namespace, so `make manifests`
// emits them into the namespaced Role, not the ClusterRole: the manager's cache
// is scoped to that namespace, and a grant elsewhere is never read.
//
// +kubebuilder:rbac:groups=authenticator.holos.run,namespace=holos-authenticator,resources=groupgrants,verbs=get;list;watch
// +kubebuilder:rbac:groups=authenticator.holos.run,namespace=holos-authenticator,resources=groupgrants/status,verbs=get;update;patch

// Reconcile sets a GroupGrant's conditions. A grant naming a missing Backend
// is Accepted but not Ready (BackendNotFound); a grant with an entry the named
// Backend cannot accept is rejected (InvalidSpec); a grant whose Backend is
// not Ready is Accepted but not Ready (BackendNotReady), since its groups reach
// no request until the Backend serves; otherwise it is Ready.
func (r *GroupGrantReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	grant := &authenticatorv1alpha1.GroupGrant{}
	if err := r.Get(ctx, req.NamespacedName, grant); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !grant.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}

	backend := &authenticatorv1alpha1.Backend{}
	backendKey := types.NamespacedName{Namespace: grant.Namespace, Name: grant.Spec.BackendRef.Name}
	if err := r.Get(ctx, backendKey, backend); err != nil {
		if !apierrors.IsNotFound(err) {
			return ctrl.Result{}, err
		}
		// No requeue: the Backend watch below enqueues this grant when a Backend
		// of that name is created.
		changed := markAccepted(&grant.Status.Conditions, ReasonReconciled, "spec accepted", grant.Generation)
		changed = markNotReady(&grant.Status.Conditions, ReasonBackendNotFound,
			fmt.Sprintf("Backend %q not found in namespace %q; the grant has no effect until it exists", backendKey.Name, backendKey.Namespace),
			grant.Generation) || changed
		return ctrl.Result{}, r.writeStatus(ctx, grant, changed, corev1.EventTypeWarning, ReasonBackendNotFound)
	}

	if err := validateGrant(grant, backendSeparator(backend)); err != nil {
		changed := markRejected(&grant.Status.Conditions, ReasonInvalidSpec, err.Error(), grant.Generation)
		return ctrl.Result{}, r.writeStatus(ctx, grant, changed, corev1.EventTypeWarning, ReasonInvalidSpec)
	}

	// The Backend's own Ready, for the generation it has now. The Backend
	// watch below enqueues this grant when it changes.
	if c := meta.FindStatusCondition(backend.Status.Conditions, ConditionReady); c == nil || c.Status != metav1.ConditionTrue || c.ObservedGeneration != backend.Generation {
		changed := markAccepted(&grant.Status.Conditions, ReasonReconciled, "spec accepted", grant.Generation)
		changed = markNotReady(&grant.Status.Conditions, ReasonBackendNotReady,
			fmt.Sprintf("Backend %q is not Ready; the grant has no effect until it is", backend.Name),
			grant.Generation) || changed
		return ctrl.Result{}, r.writeStatus(ctx, grant, changed, corev1.EventTypeWarning, ReasonBackendNotReady)
	}

	message := fmt.Sprintf("groups added to the anyOf allowlist of Backend %q", backend.Name)
	if len(backend.Spec.GroupMapping.AnyOf) == 0 {
		message = fmt.Sprintf("Backend %q has no anyOf allowlist and already forwards every mapped group; the grant changes nothing", backend.Name)
	}
	changed := markReady(&grant.Status.Conditions, ReasonReconciled, message, grant.Generation)
	return ctrl.Result{}, r.writeStatus(ctx, grant, changed, corev1.EventTypeNormal, ReasonReconciled)
}

// writeStatus writes the status subresource when a condition or the observed
// generation changed, and does nothing otherwise. It emits an Event only for a
// condition change, and only once the write has succeeded.
func (r *GroupGrantReconciler) writeStatus(ctx context.Context, grant *authenticatorv1alpha1.GroupGrant, conditionsChanged bool, eventType, reason string) error {
	if !conditionsChanged && grant.Status.ObservedGeneration == grant.Generation {
		return nil
	}
	grant.Status.ObservedGeneration = grant.Generation
	desired := grant.Status.DeepCopy()
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		updateErr := r.Status().Update(ctx, grant)
		if apierrors.IsConflict(updateErr) {
			if getErr := r.Get(ctx, client.ObjectKeyFromObject(grant), grant); getErr != nil {
				return getErr
			}
			desired.DeepCopyInto(&grant.Status)
		}
		return updateErr
	})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("updating GroupGrant status: %w", err)
	}
	if conditionsChanged {
		if c := meta.FindStatusCondition(grant.Status.Conditions, ConditionReady); c != nil {
			r.Recorder.Event(grant, eventType, reason, c.Message)
		}
	}
	return nil
}

// SetupWithManager watches GroupGrants, and Backends so a grant's status
// follows the creation, deletion, readiness or separator change of the Backend
// it names. The Backend watch has no predicate: the Backend's Ready is a
// status change.
func (r *GroupGrantReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.Recorder == nil {
		r.Recorder = mgr.GetEventRecorderFor("groupgrant-controller")
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&authenticatorv1alpha1.GroupGrant{}).
		Watches(&authenticatorv1alpha1.Backend{}, handler.EnqueueRequestsFromMapFunc(r.grantsNamingBackend)).
		Complete(r)
}

// grantsNamingBackend maps a Backend to the GroupGrants that name it.
func (r *GroupGrantReconciler) grantsNamingBackend(ctx context.Context, obj client.Object) []reconcilepkg.Request {
	grants, err := listGrants(ctx, r.Client, obj.GetNamespace(), obj.GetName())
	if err != nil {
		log.FromContext(ctx).Error(err, "listing GroupGrants for Backend requeue")
		return nil
	}
	reqs := make([]reconcilepkg.Request, 0, len(grants))
	for i := range grants {
		reqs = append(reqs, reconcilepkg.Request{NamespacedName: client.ObjectKeyFromObject(&grants[i])})
	}
	return reqs
}

// listGrants returns the GroupGrants in namespace whose spec.backendRef names
// backendName.
func listGrants(ctx context.Context, c client.Reader, namespace, backendName string) ([]authenticatorv1alpha1.GroupGrant, error) {
	var list authenticatorv1alpha1.GroupGrantList
	if err := c.List(ctx, &list, client.InNamespace(namespace)); err != nil {
		return nil, err
	}
	out := list.Items[:0]
	for _, g := range list.Items {
		if g.Spec.BackendRef.Name == backendName {
			out = append(out, g)
		}
	}
	return out, nil
}

// validateGrant checks every entry of a grant's spec.groups with the same rule
// the Backend applies to its own anyOf entries, under the Backend's separator.
func validateGrant(grant *authenticatorv1alpha1.GroupGrant, sep string) error {
	for _, g := range grant.Spec.Groups {
		if err := authenticator.ValidateFilterGroup(g, sep); err != nil {
			return fmt.Errorf("invalid spec.groups entry: %w", err)
		}
	}
	return nil
}

// backendSeparator returns the Backend's groups-header separator, defaulted as
// the Backend reconciler defaults it.
func backendSeparator(backend *authenticatorv1alpha1.Backend) string {
	if backend.Spec.GroupsHeaderSeparator == "" {
		return authenticator.DefaultGroupsSeparator
	}
	return backend.Spec.GroupsHeaderSeparator
}

// effectiveAnyOf merges the Backend's own anyOf with the groups of every valid
// grant naming it, in that order and without duplicates. An empty static list
// stays empty: there is no allowlist to widen, and turning one on from a grant
// would narrow what the Backend forwards. A grant with an entry the Backend
// cannot accept is skipped whole and logged; the GroupGrant reconciler reports
// it on the grant.
func effectiveAnyOf(logger logr.Logger, static []string, grants []authenticatorv1alpha1.GroupGrant, sep string) []string {
	if len(static) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(static))
	out := make([]string, 0, len(static))
	add := func(g string) {
		if _, dup := seen[g]; dup {
			return
		}
		seen[g] = struct{}{}
		out = append(out, g)
	}
	for _, g := range static {
		add(g)
	}
	for i := range grants {
		if err := validateGrant(&grants[i], sep); err != nil {
			logger.Info("ignoring GroupGrant with an invalid entry", "groupGrant", grants[i].Name, "error", err.Error())
			continue
		}
		for _, g := range grants[i].Spec.Groups {
			add(g)
		}
	}
	return out
}
