package authenticator

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	reconcilepkg "sigs.k8s.io/controller-runtime/pkg/reconcile"

	authenticatorv1alpha1 "go.holos.run/authenticator/api/authenticator/v1alpha1"
	"go.holos.run/authenticator/internal/authenticator"
)

// BackendReconciler reconciles an authenticator.holos.run Backend: it performs
// OIDC issuer discovery, compiles the group-mapping CEL expression, validates the
// spec, sets Gateway-API status, and maintains the host-keyed in-memory Store of
// ready backends the gRPC Check path consumes.
//
// Unlike the quay controllers it programs no external system and so needs no
// finalizer: a deleted Backend leaves nothing behind in a remote system, only an
// entry in the in-memory Store, which the reconcile removes on the not-found
// path. "Programmed" here means OIDC discovery and CEL compilation succeeded and
// the entry was loaded into the Store.
type BackendReconciler struct {
	// Client is the manager's cached client for the Backend CR and its status.
	client.Client
	// APIReader is the manager's non-caching reader. It is wired for parity with
	// holos-controller's reconcilers; credential Secret reads happen in the Check
	// path, so the reconciler does not read Secrets.
	APIReader client.Reader
	// Recorder emits Kubernetes Events for ready/failed/rejected transitions.
	Recorder record.EventRecorder
	// Store is the shared host-keyed registry of ready backends. The reconciler is
	// its sole writer; the gRPC Check Runnable reads it. Injected from main so the
	// reconciler and the gRPC server share one instance.
	Store *authenticator.Store
	// Discover performs OIDC discovery and returns a token verifier. Defaults to
	// authenticator.DiscoverVerifier; tests override it with a fake that returns a
	// stub verifier without contacting a live issuer.
	Discover authenticator.DiscoverFunc

	// verifiers holds, by Backend object key, the verifier of the last
	// successful OIDC discovery and the issuer, client ID and CA bundle it was
	// made for. When discovery fails for the same three, the reconciler keeps
	// serving with that verifier rather than dropping a working Store entry: a
	// GroupGrant change re-runs the reconcile, and a transient issuer outage
	// must not then take kubectl down on the replica.
	verifiersMu sync.Mutex
	verifiers   map[string]discovered
}

// discovered is a verifier from a successful OIDC discovery and what it was
// discovered for.
type discovered struct {
	issuerURL string
	clientID  string
	caBundle  string
	verifier  authenticator.TokenVerifier
}

// rememberVerifier records the verifier of a successful discovery for key.
func (r *BackendReconciler) rememberVerifier(key string, d discovered) {
	r.verifiersMu.Lock()
	defer r.verifiersMu.Unlock()
	if r.verifiers == nil {
		r.verifiers = make(map[string]discovered)
	}
	r.verifiers[key] = d
}

// previousVerifier returns the verifier last discovered for key, if it was
// discovered for the same issuer, client ID and CA bundle as d.
func (r *BackendReconciler) previousVerifier(key string, d discovered) (authenticator.TokenVerifier, bool) {
	r.verifiersMu.Lock()
	defer r.verifiersMu.Unlock()
	prev, ok := r.verifiers[key]
	if !ok || prev.issuerURL != d.issuerURL || prev.clientID != d.clientID || prev.caBundle != d.caBundle {
		return nil, false
	}
	return prev.verifier, true
}

// drop removes key's Store entry and its remembered verifier.
func (r *BackendReconciler) drop(key string) {
	r.Store.DeleteByKey(key)
	r.verifiersMu.Lock()
	defer r.verifiersMu.Unlock()
	delete(r.verifiers, key)
}

// +kubebuilder:rbac:groups=authenticator.holos.run,resources=backends,verbs=get;list;watch
// +kubebuilder:rbac:groups=authenticator.holos.run,resources=backends/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=authenticator.holos.run,resources=backends/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch
//
// NOTE: this reconciler intentionally requests NO Secret access. It records
// spec.credentialsSecretRef in the store but never reads the Secret — the
// privileged impersonator credential is resolved on the Check path, which must
// do so via a namespace-scoped Role/RoleBinding rather than the cluster-wide
// `secrets get` a ClusterRole grant would imply (the confused-deputy hazard the
// main.go wiring calls out). Adding `secrets get` here would grant cluster-wide
// Secret reads for a capability the reconciler does not exercise.

// Reconcile drives a Backend toward its desired state. Loop shape: fetch CR
// (not-found ⇒ drop from the Store) → compile the group-mapping CEL (a malformed
// expression rejects the spec, Accepted=False) → perform OIDC discovery (a
// failure is a transient operational error, Programmed=False) → register the
// resolved entry in the Store and mark Ready.
func (r *BackendReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	backend := &authenticatorv1alpha1.Backend{}
	if err := r.Get(ctx, req.NamespacedName, backend); err != nil {
		if apierrors.IsNotFound(err) {
			// The Backend was deleted. Remove its Store entry by object key — the
			// Store's reverse index resolves the host the not-found Get cannot read.
			r.drop(req.String())
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	// A Backend pending deletion: remove it from the Store and let the API server
	// finish the delete. No finalizer is registered, so there is no remote cleanup
	// to gate on.
	if !backend.DeletionTimestamp.IsZero() {
		r.drop(req.String())
		return ctrl.Result{}, nil
	}

	return r.reconcileNormal(ctx, logger, backend)
}

// reconcileNormal compiles the CEL expression, validates the spec (server URL,
// groups separator, group-filter entries, extra keys), resolves a token verifier
// (an offline static-JWKS verifier when spec.oidc.jwks is set, else OIDC
// discovery), builds the Store entry, and marks the Backend Ready.
func (r *BackendReconciler) reconcileNormal(ctx context.Context, logger logr.Logger, backend *authenticatorv1alpha1.Backend) (ctrl.Result, error) {
	key := client.ObjectKeyFromObject(backend).String()

	// Compile the group-mapping expression first: it is a pure-spec operation, so
	// a malformed expression is a spec rejection (Accepted=False) independent of
	// any external system. Default an empty expression to the groups-claim mapping.
	// spec.oidc.groupsPrefix applies only to the default mapping; a CEL
	// expression returns the final group set itself.
	expr := backend.Spec.GroupMapping.CELExpression
	var groupsPrefix string
	if expr == "" {
		expr = authenticator.DefaultGroupExpression(backend.Spec.OIDC.GroupsClaim)
		groupsPrefix = backend.Spec.OIDC.GroupsPrefix
	}
	mapper, err := authenticator.NewGroupMapper(expr)
	if err != nil {
		// A bad CEL expression is an invalid spec: the backend can never become
		// ready until it is corrected, so remove any stale Store entry and reject.
		r.drop(key)
		return r.reject(ctx, backend, ReasonInvalidSpec,
			fmt.Sprintf("compiling group-mapping CEL expression: %v", err))
	}

	// Validate the upstream API server URL. The CRD enforces only MinLength, so a
	// non-URL string ("not a url") or an unsupported scheme passes admission; a
	// Backend whose status claims the upstream is valid must not be marked Ready
	// with a URL the Check path could never dial. Reject as an invalid spec.
	if err := validateServerURL(backend.Spec.Server.URL); err != nil {
		r.drop(key)
		return r.reject(ctx, backend, ReasonInvalidSpec,
			fmt.Sprintf("invalid spec.server.url: %v", err))
	}

	// Validate the groups-header separator. The CRD pattern already restricts it
	// to a single printable, non-space ASCII character, but re-validate
	// defensively (like the server URL) so an Entry is never built with a
	// separator the join/split round-trip cannot use. An empty value — the CRD
	// default populates "|" for API-served objects — normalizes to the default
	// vertical pipe so a CR that bypassed defaulting still behaves as documented.
	groupsSeparator := backend.Spec.GroupsHeaderSeparator
	if groupsSeparator == "" {
		groupsSeparator = authenticator.DefaultGroupsSeparator
	}
	if err := authenticator.ValidateGroupsSeparator(groupsSeparator); err != nil {
		r.drop(key)
		return r.reject(ctx, backend, ReasonInvalidSpec,
			fmt.Sprintf("invalid spec.groupsHeaderSeparator: %v", err))
	}

	// Validate the group-filter entries against the (now known-good) separator.
	// A mapped group containing the active separator or surrounding whitespace is
	// one the Check path refuses to forward: the firstUnsafeGroup guard denies the
	// whole request fail-closed (403), because such a group is a smuggling signal.
	// The filter runs BEFORE that guard, inside Authenticate, so an anyOf/noneOf
	// entry of that shape is not inert — a noneOf entry would match the group and
	// drop it, the guard would then see nothing, and a request that today is a
	// denial would become a logged drop. An entry that can only ever turn a
	// refusal into a silent drop is an invalid spec (Accepted=False), fixed only by
	// editing it, so reject without requeue. Empties, lengths, item count and
	// duplicates are already enforced by the CRD schema.
	for _, list := range []struct {
		field   string
		entries []string
	}{
		{"anyOf", backend.Spec.GroupMapping.AnyOf},
		{"noneOf", backend.Spec.GroupMapping.NoneOf},
	} {
		for _, g := range list.entries {
			if err := authenticator.ValidateFilterGroup(g, groupsSeparator); err != nil {
				r.drop(key)
				return r.reject(ctx, backend, ReasonInvalidSpec,
					fmt.Sprintf("invalid spec.groupMapping.%s entry: %v", list.field, err))
			}
		}
	}

	// Validate spec.requirePrefix. The CRD rejects the same combinations with CEL
	// rules; checking again keeps a Backend that bypassed admission from being
	// served with a prefix guarantee it cannot keep.
	if err := validateRequirePrefix(&backend.Spec); err != nil {
		r.drop(key)
		return r.reject(ctx, backend, ReasonInvalidSpec,
			fmt.Sprintf("invalid spec.requirePrefix: %v", err))
	}

	// Validate the extra-mapping keys: each is emitted verbatim as the suffix of an
	// Impersonate-Extra-<key> header, so it must be a valid HTTP header token. A bad
	// key is an invalid spec (Accepted=False) — like a malformed CEL expression or a
	// bad URL — fixed only by editing the spec, so reject without requeue. Key
	// uniqueness is already enforced by the CRD's listMapKey.
	for _, m := range backend.Spec.OIDC.Extra {
		if err := authenticator.ValidateExtraKey(m.Key); err != nil {
			r.drop(key)
			return r.reject(ctx, backend, ReasonInvalidSpec,
				fmt.Sprintf("invalid spec.oidc.extra key: %v", err))
		}
	}

	// Validate spec.impersonation.extra the same way: each key is emitted as
	// the suffix of an Impersonate-Extra-<key> header describing the actor, so it
	// must be a canonical extra key. It may overlap with spec.oidc.extra because
	// the two fields are emitted in different modes: oidc.extra in self mode,
	// impersonation.extra in delegated mode. A nil Impersonation skips the block.
	if backend.Spec.Impersonation != nil {
		for _, m := range backend.Spec.Impersonation.Extra {
			if err := authenticator.ValidateExtraKey(m.Key); err != nil {
				r.drop(key)
				return r.reject(ctx, backend, ReasonInvalidSpec,
					fmt.Sprintf("invalid spec.impersonation.extra key: %v", err))
			}
		}
	}

	// The spec parsed and the CEL expression compiled: the resource is Accepted
	// (Gateway-API "the spec was understood"). Set it before discovery so a backend
	// whose discovery then fails still reports Accepted=True — discovery is a
	// programming concern, not a spec-validity one. markReady on the success path
	// re-asserts Accepted=True idempotently.
	markAccepted(&backend.Status.Conditions, ReasonReconciled, "spec accepted and group-mapping expression compiled", backend.Generation)

	// Select the verifier source by spec. A static JWKS is pure spec data validated
	// entirely offline (no external system), so a parse/usable-key failure is an
	// invalid-spec rejection (Accepted=False), not a transient DiscoveryFailed.
	// Otherwise discovery is a transient operational concern (the issuer may be
	// temporarily unreachable): Programmed=False, requeued with backoff.
	var verifier authenticator.TokenVerifier
	// discoveryErr is set when discovery failed but the verifier of the last
	// successful one, for the same issuer, client and CA, still serves.
	var discoveryErr error
	if len(backend.Spec.OIDC.JWKS) > 0 {
		verifier, err = authenticator.StaticVerifier(backend.Spec.OIDC.IssuerURL, backend.Spec.OIDC.ClientID, backend.Spec.OIDC.JWKS)
		if err != nil {
			// The static JWKS could not yield a verifier: the backend can never become
			// ready until the spec is corrected, so remove any stale Store entry and
			// reject (no requeue storm — a spec edit re-triggers the watch).
			r.drop(key)
			return r.reject(ctx, backend, ReasonInvalidSpec,
				fmt.Sprintf("invalid spec.oidc.jwks: %v", err))
		}
	} else {
		want := discovered{
			issuerURL: backend.Spec.OIDC.IssuerURL,
			clientID:  backend.Spec.OIDC.ClientID,
			caBundle:  string(backend.Spec.OIDC.CABundle),
		}
		verifier, err = r.Discover(ctx, want.issuerURL, want.clientID, backend.Spec.OIDC.CABundle)
		if err == nil {
			want.verifier = verifier
			r.rememberVerifier(key, want)
		} else {
			prev, ok := r.previousVerifier(key, want)
			if !ok {
				// Discovery failed and no earlier discovery for this issuer
				// serves: the backend is not usable. Drop it from the Store so
				// the Check path stops serving it, mark NotReady, and requeue.
				r.drop(key)
				return r.fail(ctx, backend, ReasonDiscoveryFailed,
					fmt.Sprintf("OIDC discovery for issuer %q: %v", want.issuerURL, err))
			}
			// The issuer is unreachable, but nothing it published has
			// changed in the spec: keep the last verifier, rebuild the rest
			// of the entry (the group filter among it), report the failure
			// and requeue.
			verifier = prev
			discoveryErr = err
		}
	}

	// Build the resolved entry and attempt to register it keyed by spec.host. The
	// Store resolves a host collision deterministically (the lexicographically
	// smallest object key wins), so every replica converges on the same owner
	// regardless of the order it observes the colliding Backends. Set returns false
	// when this key lost the tie-break: report Ready=False/HostConflict (and requeue
	// so it recovers if the winner is later deleted) rather than silently
	// overwriting the data-path routing for that host.
	// Resolve the credential ref to a value. credentialsSecretRef is a pointer so
	// the CRD CEL rule can distinguish an omitted ref from a set one; a nil ref
	// means "use the default Secret", which resolveImpersonatorToken already
	// produces from a zero SecretReference (its Name defaults to
	// DefaultCredentialsSecretName). Keep Entry's value-typed field unchanged.
	var credRef authenticatorv1alpha1.SecretReference
	if backend.Spec.CredentialsSecretRef != nil {
		credRef = *backend.Spec.CredentialsSecretRef
	}
	// Record the ServiceAccount credential source when set, normalized with its CRD
	// defaults so the Check path need not re-apply them — the CRD defaults populate
	// for an API-server-validated CR, but normalizing here keeps the Check path's
	// minting deterministic even if an Entry were ever built from a CR that bypassed
	// defaulting. serviceAccountRef and credentialsSecretRef are mutually
	// exclusive (the CRD CEL rule); the Check path additionally prefers the SA path
	// when both are somehow present, so recording the SA ref is sufficient.
	saRef := normalizeServiceAccountRef(backend.Spec.ServiceAccountRef)
	// Resolve the delegated-impersonation config once so the Check path (a later
	// phase) need not re-derive it. A nil spec.impersonation yields a nil resolved
	// value — delegated impersonation off, the fail-closed default. The
	// impersonation extra mappings flow into the Authenticator for delegated-branch
	// resolution; the group allowlist is precomputed into a set for O(1) membership
	// tests.
	var impersonation *authenticator.ResolvedImpersonation
	var impersonationExtra []authenticatorv1alpha1.ExtraMapping
	if backend.Spec.Impersonation != nil {
		groups := make(map[string]struct{}, len(backend.Spec.Impersonation.Groups))
		for _, g := range backend.Spec.Impersonation.Groups {
			groups[g] = struct{}{}
		}
		impersonationExtra = backend.Spec.Impersonation.Extra
		impersonation = &authenticator.ResolvedImpersonation{
			Groups: groups,
			Extra:  impersonationExtra,
		}
	}
	// Build the mapped-group filter (spec.groupMapping.anyOf / noneOf). It runs
	// inside Authenticate on the FINAL mapped list — after the default mapping with
	// its groupsPrefix, or after a custom celExpression — so it composes with both
	// and has no mutual exclusion with either. Nil when both lists are empty, which
	// forwards every mapped group (the backward-compatible default).
	//
	// The allowlist is the Backend's own anyOf widened by the groups of every
	// GroupGrant naming it (effectiveAnyOf). A list error is transient: return it
	// so the request requeues, leaving the previous Store entry in place rather
	// than serving a filter without the granted groups.
	grants, err := listGrants(ctx, r.Client, backend.Namespace, backend.Name)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("listing GroupGrants for Backend %s: %w", key, err)
	}
	anyOf := effectiveAnyOf(logger, backend.Spec.GroupMapping.AnyOf, grants, groupsSeparator)
	filter := authenticator.NewGroupFilter(anyOf, backend.Spec.GroupMapping.NoneOf)
	auth := authenticator.NewAuthenticator(verifier, mapper, authenticator.Options{
		UsernameClaim:        backend.Spec.OIDC.UsernameClaim,
		UsernamePrefix:       backend.Spec.OIDC.UsernamePrefix,
		LowercaseUsername:    backend.Spec.OIDC.LowercaseUsername,
		GroupsPrefix:         groupsPrefix,
		LowercaseGroups:      backend.Spec.OIDC.LowercaseGroups,
		RequireEmailVerified: backend.Spec.OIDC.RequireEmailVerified,
		RequirePrefix:        backend.Spec.RequirePrefix,
		UIDClaim:             backend.Spec.OIDC.UIDClaim,
		Extra:                backend.Spec.OIDC.Extra,
		RequiredClaims:       backend.Spec.OIDC.RequiredClaims,
		ImpersonationExtra:   impersonationExtra,
		Filter:               filter,
	})
	entry := &authenticator.Entry{
		Host:                 backend.Spec.Host,
		Authenticator:        auth,
		GroupFilter:          filter,
		UsernameClaim:        backend.Spec.OIDC.UsernameClaim,
		ServerURL:            backend.Spec.Server.URL,
		ServerCABundle:       backend.Spec.Server.CABundle,
		CredentialsSecretRef: credRef,
		ServiceAccountRef:    saRef,
		GroupsSeparator:      groupsSeparator,
		Impersonation:        impersonation,
	}
	if !r.Store.Set(key, entry) {
		owner, _ := r.Store.Owner(backend.Spec.Host)
		return r.fail(ctx, backend, ReasonHostConflict,
			fmt.Sprintf("host %q is already claimed by another Backend (%s); the lexicographically-smallest Backend key owns a shared host", backend.Spec.Host, owner))
	}
	if discoveryErr != nil {
		return r.fail(ctx, backend, ReasonDiscoveryFailed,
			fmt.Sprintf("OIDC discovery for issuer %q: %v; serving with the verifier of the last successful discovery", backend.Spec.OIDC.IssuerURL, discoveryErr))
	}

	return r.succeed(ctx, logger, backend)
}

// succeed marks Accepted/Programmed/Ready true and writes status only on a
// change, mirroring the quay controller's churn-free success path.
func (r *BackendReconciler) succeed(ctx context.Context, logger logr.Logger, backend *authenticatorv1alpha1.Backend) (ctrl.Result, error) {
	message := fmt.Sprintf("backend %q is ready (issuer %q)", backend.Spec.Host, backend.Spec.OIDC.IssuerURL)
	changed := markReady(&backend.Status.Conditions, ReasonReconciled, message, backend.Generation)
	changed = changed || backend.Status.ObservedGeneration != backend.Generation
	if !changed {
		return ctrl.Result{}, nil
	}
	r.Recorder.Event(backend, corev1.EventTypeNormal, ReasonReconciled, message)
	logger.Info("reconciled Backend", "host", backend.Spec.Host, "issuer", backend.Spec.OIDC.IssuerURL)
	if err := r.updateStatus(ctx, backend); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

// reject records an invalid-spec rejection: Accepted/Programmed/Ready all False.
// The spec must change to recover, so it does not return an error (no requeue
// storm); a spec edit re-triggers the watch. Status and event are written only on
// a change.
func (r *BackendReconciler) reject(ctx context.Context, backend *authenticatorv1alpha1.Backend, reason, message string) (ctrl.Result, error) {
	changed := markRejected(&backend.Status.Conditions, reason, message, backend.Generation)
	changed = changed || backend.Status.ObservedGeneration != backend.Generation
	if !changed {
		return ctrl.Result{}, nil
	}
	r.Recorder.Event(backend, corev1.EventTypeWarning, reason, message)
	if err := r.updateStatus(ctx, backend); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

// fail records a transient operational failure (Programmed/Ready False, Accepted
// untouched) and returns an error so the request requeues with backoff. Status
// and event are emitted only on a change so a persistently failing reconcile does
// not re-emit identical events on every retry — the returned error drives the
// requeue.
func (r *BackendReconciler) fail(ctx context.Context, backend *authenticatorv1alpha1.Backend, reason, message string) (ctrl.Result, error) {
	if changed := markNotReady(&backend.Status.Conditions, reason, message, backend.Generation); changed {
		r.Recorder.Event(backend, corev1.EventTypeWarning, reason, message)
		if err := r.updateStatus(ctx, backend); err != nil {
			log.FromContext(ctx).Error(err, "updating status after discovery failure")
		}
	}
	return ctrl.Result{}, fmt.Errorf("%s", message)
}

// updateStatus stamps observedGeneration and writes the status subresource,
// retrying on conflict and re-applying the computed status onto the refetched
// object. A concurrent delete (NotFound) is ignored.
func (r *BackendReconciler) updateStatus(ctx context.Context, backend *authenticatorv1alpha1.Backend) error {
	backend.Status.ObservedGeneration = backend.Generation
	desired := backend.Status.DeepCopy()

	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if updateErr := r.Status().Update(ctx, backend); updateErr != nil {
			if apierrors.IsConflict(updateErr) {
				if getErr := r.Get(ctx, client.ObjectKeyFromObject(backend), backend); getErr != nil {
					return getErr
				}
				desired.DeepCopyInto(&backend.Status)
			}
			return updateErr
		}
		return nil
	})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("updating Backend status: %w", err)
	}
	return nil
}

// SetupWithManager wires the reconciler into the manager: it watches Backend
// resources and defaults the recorder, discovery func, and Store if unset.
func (r *BackendReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.APIReader == nil {
		r.APIReader = mgr.GetAPIReader()
	}
	if r.Recorder == nil {
		r.Recorder = mgr.GetEventRecorderFor("backend-controller")
	}
	if r.Discover == nil {
		r.Discover = authenticator.DiscoverVerifier
	}
	if r.Store == nil {
		r.Store = authenticator.NewStore()
	}
	// Run on every replica, not only the elected leader. The reconciler's job is
	// to populate the process-local Store the always-on ext_authz gRPC server
	// (NeedLeaderElection=false) reads; if it ran only on the leader, non-leader
	// replicas would serve Envoy from an empty store and deny every request. Each
	// replica independently reconciles the same Backends into its own store — there
	// is no external system to coordinate, so concurrent reconcilers are safe (Codex
	// round 2).
	runOnEveryReplica := false
	return ctrl.NewControllerManagedBy(mgr).
		For(&authenticatorv1alpha1.Backend{}).
		// Re-enqueue every other Backend that shares a changed Backend's spec.host
		// so host-collision losers/winners re-converge promptly. Without this, a
		// Backend that was Ready and then loses its host to a newly-created smaller
		// key (or that should reclaim a host whose owner was just deleted) would keep
		// a stale Ready/HostConflict status until some unrelated reconcile. The map
		// func lists Backends and returns the requests for those matching the host;
		// the event source's own object is excluded because For() already enqueues it.
		Watches(&authenticatorv1alpha1.Backend{}, handler.EnqueueRequestsFromMapFunc(r.backendsSharingHost)).
		// Re-enqueue the Backend a GroupGrant names, so a grant's create, update or
		// delete rebuilds that Backend's filter. On an update the map func sees both
		// the old and the new object, so moving a grant to another Backend
		// reconciles both.
		//
		// Only a create, a delete or a change of spec: a grant's status
		// write, which the GroupGrant reconciler makes, changes nothing here
		// and would otherwise re-run discovery for every grant.
		Watches(&authenticatorv1alpha1.GroupGrant{}, handler.EnqueueRequestsFromMapFunc(backendNamedByGrant),
			builder.WithPredicates(grantWatchPredicate)).
		WithOptions(controller.Options{NeedLeaderElection: &runOnEveryReplica}).
		Complete(r)
}

// backendsSharingHost returns reconcile requests for every Backend that declares
// the same spec.host as the changed object (excluding the object itself, which
// For() already enqueues). It is the watch map func that keeps host-collision
// status convergent: when one Backend claiming a shared host changes, its
// co-claimants re-reconcile and re-evaluate ownership. A List error yields no
// requests (best effort) — the periodic informer resync remains a backstop.
func (r *BackendReconciler) backendsSharingHost(ctx context.Context, obj client.Object) []reconcilepkg.Request {
	changed, ok := obj.(*authenticatorv1alpha1.Backend)
	if !ok {
		return nil
	}
	var list authenticatorv1alpha1.BackendList
	if err := r.List(ctx, &list); err != nil {
		log.FromContext(ctx).Error(err, "listing Backends for host-sharing requeue")
		return nil
	}
	var reqs []reconcilepkg.Request
	for i := range list.Items {
		b := &list.Items[i]
		if b.Spec.Host != changed.Spec.Host {
			continue
		}
		if b.Namespace == changed.Namespace && b.Name == changed.Name {
			continue // For() already enqueues the changed object itself
		}
		reqs = append(reqs, reconcilepkg.Request{NamespacedName: client.ObjectKeyFromObject(b)})
	}
	return reqs
}

// grantWatchPredicate passes a GroupGrant's create and delete, and an update
// only when its generation changed, which a status write never does.
var grantWatchPredicate = predicate.GenerationChangedPredicate{}

// backendNamedByGrant maps a GroupGrant to the Backend its spec.backendRef
// names.
func backendNamedByGrant(_ context.Context, obj client.Object) []reconcilepkg.Request {
	grant, ok := obj.(*authenticatorv1alpha1.GroupGrant)
	if !ok {
		return nil
	}
	return []reconcilepkg.Request{{NamespacedName: types.NamespacedName{Namespace: grant.Namespace, Name: grant.Spec.BackendRef.Name}}}
}

// normalizeServiceAccountRef returns a copy of ref with its CRD defaults applied
// (Name=DefaultImpersonatorServiceAccountName when empty,
// ExpirationSeconds=DefaultTokenExpirationSeconds when nil or non-positive), or nil
// when ref is nil. The CRD defaults populate these for any API-server-validated
// Backend, but normalizing here makes the Check path's TokenManager.Token call
// deterministic regardless — the Entry carries a fully-resolved ref, so the Check
// path applies no further defaulting. The returned ref is a fresh value so the
// Entry never aliases the live spec's pointer.
func normalizeServiceAccountRef(ref *authenticatorv1alpha1.ServiceAccountReference) *authenticatorv1alpha1.ServiceAccountReference {
	if ref == nil {
		return nil
	}
	out := *ref
	if out.Name == "" {
		out.Name = authenticatorv1alpha1.DefaultImpersonatorServiceAccountName
	}
	if out.ExpirationSeconds == nil || *out.ExpirationSeconds <= 0 {
		def := authenticator.DefaultTokenExpirationSeconds
		out.ExpirationSeconds = &def
	}
	return &out
}

// validateRequirePrefix checks that a spec setting requirePrefix also sets both
// prefixes, uses the default group mapping (the only one groupsPrefix applies
// to) and leaves delegated impersonation off.
func validateRequirePrefix(spec *authenticatorv1alpha1.BackendSpec) error {
	if !spec.RequirePrefix {
		return nil
	}
	if spec.OIDC.UsernamePrefix == "" || spec.OIDC.GroupsPrefix == "" {
		return fmt.Errorf("spec.oidc.usernamePrefix and spec.oidc.groupsPrefix must both be set")
	}
	for _, p := range []struct{ field, value string }{
		{"spec.oidc.usernamePrefix", spec.OIDC.UsernamePrefix},
		{"spec.oidc.groupsPrefix", spec.OIDC.GroupsPrefix},
	} {
		if !strings.HasSuffix(p.value, ":") || strings.HasPrefix(p.value, "system:") {
			return fmt.Errorf("%s %q must end with \":\" and must not start with \"system:\"", p.field, p.value)
		}
	}
	if spec.GroupMapping.CELExpression != "" {
		return fmt.Errorf("spec.groupMapping.celExpression must be empty, because spec.oidc.groupsPrefix applies only to the default mapping")
	}
	if spec.Impersonation != nil {
		return fmt.Errorf("spec.impersonation must be omitted")
	}
	return nil
}

// validateServerURL checks that the upstream API server URL is a well-formed
// absolute http(s) URL with a host. The CRD enforces only MinLength, so this
// guards against a Backend being marked Ready with a URL the Check path could
// never dial (a relative path, a missing host, or a non-http scheme).
func validateServerURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("parsing %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("scheme %q is not http or https (url %q)", u.Scheme, raw)
	}
	if u.Host == "" {
		return fmt.Errorf("missing host in %q", raw)
	}
	return nil
}
