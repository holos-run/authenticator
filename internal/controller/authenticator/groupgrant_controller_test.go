package authenticator

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"

	authenticatorv1alpha1 "go.holos.run/authenticator/api/authenticator/v1alpha1"
	"go.holos.run/authenticator/internal/authenticator"
)

// makeGrant returns a GroupGrant fixture naming backend, ready to Create.
func makeGrant(namespace, name, backend string, groups ...string) *authenticatorv1alpha1.GroupGrant {
	return &authenticatorv1alpha1.GroupGrant{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec: authenticatorv1alpha1.GroupGrantSpec{
			BackendRef: authenticatorv1alpha1.BackendReference{Name: backend},
			Groups:     groups,
		},
	}
}

// createGrant persists g and returns its object key.
func createGrant(ctx context.Context, t *testing.T, g *authenticatorv1alpha1.GroupGrant) client.ObjectKey {
	t.Helper()
	if err := shared.k8sClient.Create(ctx, g); err != nil {
		t.Fatalf("creating GroupGrant: %v", err)
	}
	return client.ObjectKeyFromObject(g)
}

// getGrant fetches the current GroupGrant state.
func getGrant(ctx context.Context, t *testing.T, key client.ObjectKey) *authenticatorv1alpha1.GroupGrant {
	t.Helper()
	g := &authenticatorv1alpha1.GroupGrant{}
	if err := shared.k8sClient.Get(ctx, key, g); err != nil {
		t.Fatalf("getting GroupGrant: %v", err)
	}
	return g
}

// grantCond returns the named condition of a GroupGrant, or a zero Condition.
func grantCond(g *authenticatorv1alpha1.GroupGrant, condType string) metav1.Condition {
	if c := meta.FindStatusCondition(g.Status.Conditions, condType); c != nil {
		return *c
	}
	return metav1.Condition{}
}

// newGrantReconciler builds a GroupGrantReconciler wired to the envtest client.
func newGrantReconciler() (*GroupGrantReconciler, *record.FakeRecorder) {
	recorder := record.NewFakeRecorder(64)
	return &GroupGrantReconciler{Client: shared.k8sClient, Recorder: recorder}, recorder
}

// discoverGroups returns a DiscoverFunc whose verifier yields a token for bob
// carrying groups.
func discoverGroups(groups ...string) authenticator.DiscoverFunc {
	claimGroups := make([]any, len(groups))
	for i, g := range groups {
		claimGroups[i] = g
	}
	return func(context.Context, string, string, []byte) (authenticator.TokenVerifier, error) {
		return claimsVerifier{claims: map[string]any{"sub": "bob", "groups": claimGroups}}, nil
	}
}

// authenticateGroups reconciles the Backend at key and returns the forwarded
// and dropped groups of its Store entry's Authenticator for host.
func authenticateGroups(ctx context.Context, t *testing.T, r *BackendReconciler, store *authenticator.Store, key client.ObjectKey, host string) (kept, dropped []string) {
	t.Helper()
	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if s := condStatus(getBackend(ctx, t, key), ConditionReady); s != metav1.ConditionTrue {
		t.Fatalf("Backend Ready = %q, want True", s)
	}
	entry, ok := store.Get(host)
	if !ok {
		t.Fatalf("store missing entry for host %s", host)
	}
	id, err := entry.Authenticator.Authenticate(ctx, "raw-token")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	return id.Groups, id.DroppedGroups
}

// TestReconcileGroupGrantWidensAnyOf asserts the Backend's effective allowlist
// is its own anyOf together with the groups of every GroupGrant naming it: a
// granted group is forwarded, a group in no grant and not in the list is
// dropped, and a grant naming another Backend has no effect.
func TestReconcileGroupGrantWidensAnyOf(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	r, store, _ := newReconciler(discoverGroups("/authenticated", "/projects/a/roles/owner", "/projects/b/roles/owner", "/projects/c/roles/owner"))
	b := makeBackend(ns, "backend-grant", "api-grant.example.test")
	b.Spec.GroupMapping.AnyOf = []string{"/authenticated"}
	key := createBackend(ctx, t, b)
	createGrant(ctx, t, makeGrant(ns, "project-a", "backend-grant", "/projects/a/roles/owner"))
	// Two grants may name the same group; it is forwarded once.
	createGrant(ctx, t, makeGrant(ns, "project-b", "backend-grant", "/projects/b/roles/owner", "/projects/a/roles/owner"))
	createGrant(ctx, t, makeGrant(ns, "project-c", "other-backend", "/projects/c/roles/owner"))

	kept, dropped := authenticateGroups(ctx, t, r, store, key, "api-grant.example.test")
	if want := []string{"/authenticated", "/projects/a/roles/owner", "/projects/b/roles/owner"}; !reflect.DeepEqual(kept, want) {
		t.Errorf("Groups = %v, want %v", kept, want)
	}
	if want := []string{"/projects/c/roles/owner"}; !reflect.DeepEqual(dropped, want) {
		t.Errorf("DroppedGroups = %v, want %v", dropped, want)
	}
}

// TestReconcileGroupGrantDeletedDropsGroup asserts deleting a grant and
// reconciling the Backend again removes its group from the allowlist.
func TestReconcileGroupGrantDeletedDropsGroup(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	r, store, _ := newReconciler(discoverGroups("/authenticated", "/projects/a/roles/owner"))
	b := makeBackend(ns, "backend-grant-del", "api-grant-del.example.test")
	b.Spec.GroupMapping.AnyOf = []string{"/authenticated"}
	key := createBackend(ctx, t, b)
	g := makeGrant(ns, "project-a", "backend-grant-del", "/projects/a/roles/owner")
	createGrant(ctx, t, g)

	kept, _ := authenticateGroups(ctx, t, r, store, key, "api-grant-del.example.test")
	if want := []string{"/authenticated", "/projects/a/roles/owner"}; !reflect.DeepEqual(kept, want) {
		t.Fatalf("Groups before delete = %v, want %v", kept, want)
	}

	if err := shared.k8sClient.Delete(ctx, g); err != nil {
		t.Fatalf("deleting GroupGrant: %v", err)
	}
	kept, dropped := authenticateGroups(ctx, t, r, store, key, "api-grant-del.example.test")
	if want := []string{"/authenticated"}; !reflect.DeepEqual(kept, want) {
		t.Errorf("Groups after delete = %v, want %v", kept, want)
	}
	if want := []string{"/projects/a/roles/owner"}; !reflect.DeepEqual(dropped, want) {
		t.Errorf("DroppedGroups after delete = %v, want %v", dropped, want)
	}
}

// TestReconcileGroupGrantEmptyAnyOfChangesNothing asserts a grant never turns
// the filter on: a Backend with no anyOf forwards every mapped group, grants or
// not, and its entry carries no filter.
func TestReconcileGroupGrantEmptyAnyOfChangesNothing(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	r, store, _ := newReconciler(discoverGroups("/authenticated", "/projects/a/roles/owner"))
	key := createBackend(ctx, t, makeBackend(ns, "backend-open", "api-open.example.test"))
	createGrant(ctx, t, makeGrant(ns, "project-a", "backend-open", "/projects/a/roles/owner"))

	kept, dropped := authenticateGroups(ctx, t, r, store, key, "api-open.example.test")
	if want := []string{"/authenticated", "/projects/a/roles/owner"}; !reflect.DeepEqual(kept, want) {
		t.Errorf("Groups = %v, want %v", kept, want)
	}
	if len(dropped) != 0 {
		t.Errorf("DroppedGroups = %v, want none", dropped)
	}
	entry, _ := store.Get("api-open.example.test")
	if entry.GroupFilter != nil {
		t.Errorf("entry.GroupFilter = %#v, want nil: a grant must not turn the filter on", entry.GroupFilter)
	}
}

// TestReconcileGroupGrantNoneOfWins asserts noneOf still takes precedence over
// a group a grant adds.
func TestReconcileGroupGrantNoneOfWins(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	r, store, _ := newReconciler(discoverGroups("/authenticated", "system:masters"))
	b := makeBackend(ns, "backend-noneof", "api-grant-noneof.example.test")
	b.Spec.GroupMapping.AnyOf = []string{"/authenticated"}
	b.Spec.GroupMapping.NoneOf = []string{"system:masters"}
	key := createBackend(ctx, t, b)
	createGrant(ctx, t, makeGrant(ns, "masters", "backend-noneof", "system:masters"))

	kept, dropped := authenticateGroups(ctx, t, r, store, key, "api-grant-noneof.example.test")
	if want := []string{"/authenticated"}; !reflect.DeepEqual(kept, want) {
		t.Errorf("Groups = %v, want %v", kept, want)
	}
	if want := []string{"system:masters"}; !reflect.DeepEqual(dropped, want) {
		t.Errorf("DroppedGroups = %v, want %v", dropped, want)
	}
}

// TestReconcileInvalidGroupGrantIgnored asserts a grant with an entry the
// Backend cannot accept (its separator, or surrounding whitespace) is skipped
// whole, while the Backend stays Ready and a valid grant still applies.
func TestReconcileInvalidGroupGrantIgnored(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	r, store, _ := newReconciler(discoverGroups("/authenticated", "/projects/a/roles/owner", "/projects/b/roles/owner"))
	b := makeBackend(ns, "backend-badgrant", "api-badgrant.example.test")
	b.Spec.GroupMapping.AnyOf = []string{"/authenticated"}
	key := createBackend(ctx, t, b)
	createGrant(ctx, t, makeGrant(ns, "good", "backend-badgrant", "/projects/a/roles/owner"))
	createGrant(ctx, t, makeGrant(ns, "bad-sep", "backend-badgrant", "/projects/b/roles/owner", "x|y"))
	createGrant(ctx, t, makeGrant(ns, "bad-space", "backend-badgrant", "/projects/b/roles/owner "))

	kept, dropped := authenticateGroups(ctx, t, r, store, key, "api-badgrant.example.test")
	if want := []string{"/authenticated", "/projects/a/roles/owner"}; !reflect.DeepEqual(kept, want) {
		t.Errorf("Groups = %v, want %v", kept, want)
	}
	if want := []string{"/projects/b/roles/owner"}; !reflect.DeepEqual(dropped, want) {
		t.Errorf("DroppedGroups = %v, want %v", dropped, want)
	}
}

// TestGroupGrantStatus covers each condition transition of a GroupGrant: a
// missing Backend (Accepted, not Ready), the Backend created (Ready), an entry
// the Backend's separator forbids (rejected), and a Backend with no allowlist
// (Ready, with a message saying the grant changes nothing).
func TestGroupGrantStatus(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)
	gr, recorder := newGrantReconciler()

	run := func(key client.ObjectKey) *authenticatorv1alpha1.GroupGrant {
		t.Helper()
		res, err := gr.Reconcile(ctx, ctrl.Request{NamespacedName: key})
		if err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if res.RequeueAfter != 0 {
			t.Errorf("RequeueAfter = %v, want 0", res.RequeueAfter)
		}
		return getGrant(ctx, t, key)
	}

	// The Backend does not exist yet.
	key := createGrant(ctx, t, makeGrant(ns, "project-a", "backend-later", "/projects/a/roles/owner"))
	g := run(key)
	if c := grantCond(g, ConditionAccepted); c.Status != metav1.ConditionTrue {
		t.Errorf("Accepted = %q, want True", c.Status)
	}
	if c := grantCond(g, ConditionReady); c.Status != metav1.ConditionFalse || c.Reason != ReasonBackendNotFound {
		t.Errorf("Ready = %q/%q, want False/%s", c.Status, c.Reason, ReasonBackendNotFound)
	}
	if g.Status.ObservedGeneration != g.Generation {
		t.Errorf("observedGeneration = %d, want %d", g.Status.ObservedGeneration, g.Generation)
	}
	if ev := drain(recorder); len(ev) != 1 || !strings.Contains(ev[0], ReasonBackendNotFound) {
		t.Errorf("events = %v, want one %s event", ev, ReasonBackendNotFound)
	}

	// A second pass with nothing changed writes nothing and emits nothing.
	before := g.ResourceVersion
	if g = run(key); g.ResourceVersion != before {
		t.Errorf("resourceVersion changed on an idempotent reconcile")
	}
	if ev := drain(recorder); len(ev) != 0 {
		t.Errorf("events on an idempotent reconcile = %v, want none", ev)
	}

	// The Backend appears, with an allowlist, but is not Ready yet.
	b := makeBackend(ns, "backend-later", "api-later.example.test")
	b.Spec.GroupMapping.AnyOf = []string{"/authenticated"}
	bkey := createBackend(ctx, t, b)
	g = run(key)
	if c := grantCond(g, ConditionAccepted); c.Status != metav1.ConditionTrue {
		t.Errorf("Accepted = %q, want True", c.Status)
	}
	if c := grantCond(g, ConditionReady); c.Status != metav1.ConditionFalse || c.Reason != ReasonBackendNotReady {
		t.Errorf("Ready = %q/%q, want False/%s", c.Status, c.Reason, ReasonBackendNotReady)
	}
	drain(recorder)

	// The Backend becomes Ready, and so does the grant.
	br, _, _ := newReconciler(discoverOK)
	if _, err := reconcile(ctx, br, bkey); err != nil {
		t.Fatalf("reconciling Backend: %v", err)
	}
	g = run(key)
	for _, ct := range []string{ConditionAccepted, ConditionProgrammed, ConditionReady} {
		if c := grantCond(g, ct); c.Status != metav1.ConditionTrue {
			t.Errorf("%s = %q, want True", ct, c.Status)
		}
	}
	if ev := drain(recorder); len(ev) != 1 || !strings.Contains(ev[0], ReasonReconciled) {
		t.Errorf("events = %v, want one %s event", ev, ReasonReconciled)
	}

	// A stale observedGeneration alone is written back without an Event.
	g.Status.ObservedGeneration = 0
	if err := shared.k8sClient.Status().Update(ctx, g); err != nil {
		t.Fatalf("resetting observedGeneration: %v", err)
	}
	if g = run(key); g.Status.ObservedGeneration != g.Generation {
		t.Errorf("observedGeneration = %d, want %d", g.Status.ObservedGeneration, g.Generation)
	}
	if ev := drain(recorder); len(ev) != 0 {
		t.Errorf("events for an observedGeneration-only change = %v, want none", ev)
	}

	// An entry with the Backend's separator rejects the grant.
	g.Spec.Groups = []string{"/projects/a/roles/owner", "a|b"}
	if err := shared.k8sClient.Update(ctx, g); err != nil {
		t.Fatalf("updating GroupGrant: %v", err)
	}
	g = run(key)
	if c := grantCond(g, ConditionAccepted); c.Status != metav1.ConditionFalse || c.Reason != ReasonInvalidSpec {
		t.Errorf("Accepted = %q/%q, want False/%s", c.Status, c.Reason, ReasonInvalidSpec)
	}

	// A Backend with no allowlist: Ready, and the message says why it is inert.
	open := makeBackend(ns, "backend-open", "api-grant-open.example.test")
	if _, err := reconcile(ctx, br, createBackend(ctx, t, open)); err != nil {
		t.Fatalf("reconciling Backend: %v", err)
	}
	okey := createGrant(ctx, t, makeGrant(ns, "project-open", "backend-open", "/projects/a/roles/owner"))
	g = run(okey)
	if c := grantCond(g, ConditionReady); c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, "changes nothing") {
		t.Errorf("Ready = %q %q, want True with a changes-nothing message", c.Status, c.Message)
	}
}

// drain returns the events the fake recorder holds.
func drain(r *record.FakeRecorder) []string {
	var out []string
	for {
		select {
		case e := <-r.Events:
			out = append(out, e)
		default:
			return out
		}
	}
}

// TestGroupGrantWatchMaps asserts the two watch map funcs: a grant enqueues
// the Backend it names, and a Backend enqueues the grants that name it.
func TestGroupGrantWatchMaps(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	g := makeGrant(ns, "project-a", "backend-x", "/projects/a/roles/owner")
	createGrant(ctx, t, g)
	createGrant(ctx, t, makeGrant(ns, "project-b", "backend-y", "/projects/b/roles/owner"))

	got := backendNamedByGrant(ctx, g)
	if want := (types.NamespacedName{Namespace: ns, Name: "backend-x"}); len(got) != 1 || got[0].NamespacedName != want {
		t.Errorf("backendNamedByGrant = %v, want [%v]", got, want)
	}

	gr, _ := newGrantReconciler()
	reqs := gr.grantsNamingBackend(ctx, makeBackend(ns, "backend-x", "api-x.example.test"))
	if want := (types.NamespacedName{Namespace: ns, Name: "project-a"}); len(reqs) != 1 || reqs[0].NamespacedName != want {
		t.Errorf("grantsNamingBackend = %v, want [%v]", reqs, want)
	}
}

// TestGroupGrantCRDBounds asserts the CRD schema at admission: groups must be
// non-empty, unique and bounded, and backendRef.name is required.
func TestGroupGrantCRDBounds(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	tooMany := make([]string, 257)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("group-%d", i)
	}
	tests := []struct {
		name    string
		mutate  func(*authenticatorv1alpha1.GroupGrant)
		wantErr bool
	}{
		{name: "valid grant accepted", mutate: func(*authenticatorv1alpha1.GroupGrant) {}},
		{name: "no groups rejected", mutate: func(g *authenticatorv1alpha1.GroupGrant) { g.Spec.Groups = nil }, wantErr: true},
		{name: "duplicate groups rejected", mutate: func(g *authenticatorv1alpha1.GroupGrant) { g.Spec.Groups = []string{"a", "a"} }, wantErr: true},
		{name: "empty group rejected", mutate: func(g *authenticatorv1alpha1.GroupGrant) { g.Spec.Groups = []string{""} }, wantErr: true},
		{name: "over-long group rejected", mutate: func(g *authenticatorv1alpha1.GroupGrant) { g.Spec.Groups = []string{strings.Repeat("g", 1025)} }, wantErr: true},
		{name: "too many groups rejected", mutate: func(g *authenticatorv1alpha1.GroupGrant) { g.Spec.Groups = tooMany }, wantErr: true},
		{name: "empty backendRef name rejected", mutate: func(g *authenticatorv1alpha1.GroupGrant) { g.Spec.BackendRef.Name = "" }, wantErr: true},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := makeGrant(ns, fmt.Sprintf("grant-crd-%d", i), "backend", "/projects/a/roles/owner")
			tc.mutate(g)
			err := shared.k8sClient.Create(ctx, g)
			if tc.wantErr && err == nil {
				t.Fatalf("Create accepted the GroupGrant; want a CRD schema rejection")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("Create rejected a valid GroupGrant: %v", err)
			}
		})
	}
}

// TestGrantWatchPredicate asserts the Backend reconciler's GroupGrant watch
// passes a create, a delete and a spec change, and drops an update that
// leaves the generation alone, such as the grant's own status write.
func TestGrantWatchPredicate(t *testing.T) {
	g := makeGrant("ns", "g", "backend", "/projects/a/roles/owner")
	g.Generation = 1
	status := g.DeepCopy()
	status.Status.ObservedGeneration = 1
	spec := g.DeepCopy()
	spec.Generation = 2

	if !grantWatchPredicate.Create(event.CreateEvent{Object: g}) {
		t.Errorf("Create dropped")
	}
	if !grantWatchPredicate.Delete(event.DeleteEvent{Object: g}) {
		t.Errorf("Delete dropped")
	}
	if grantWatchPredicate.Update(event.UpdateEvent{ObjectOld: g, ObjectNew: status}) {
		t.Errorf("status-only Update passed; want it dropped")
	}
	if !grantWatchPredicate.Update(event.UpdateEvent{ObjectOld: g, ObjectNew: spec}) {
		t.Errorf("spec Update dropped")
	}
}

// TestReconcileDiscoveryFailureKeepsEntry asserts a failed discovery does not
// drop a working Store entry when an earlier discovery for the same issuer,
// client and CA succeeded: the entry is rebuilt with the earlier verifier, so
// a grant added meanwhile still applies, and the Backend reports the failure
// and requeues. A changed issuer has no earlier verifier, so the entry goes.
func TestReconcileDiscoveryFailureKeepsEntry(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	ok := discoverGroups("/authenticated", "/projects/a/roles/owner")
	r, store, _ := newReconciler(ok)
	b := makeBackend(ns, "backend-flaky", "api-flaky.example.test")
	b.Spec.GroupMapping.AnyOf = []string{"/authenticated"}
	key := createBackend(ctx, t, b)
	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	createGrant(ctx, t, makeGrant(ns, "project-a", "backend-flaky", "/projects/a/roles/owner"))
	r.Discover = func(context.Context, string, string, []byte) (authenticator.TokenVerifier, error) {
		return nil, fmt.Errorf("issuer unreachable")
	}
	if _, err := reconcile(ctx, r, key); err == nil {
		t.Fatalf("reconcile = nil error, want a requeue error on discovery failure")
	}
	if reason := condReason(getBackend(ctx, t, key), ConditionReady); reason != ReasonDiscoveryFailed {
		t.Errorf("Ready reason = %q, want %q", reason, ReasonDiscoveryFailed)
	}
	entry, found := store.Get("api-flaky.example.test")
	if !found {
		t.Fatalf("store dropped the entry on a discovery failure with an earlier verifier")
	}
	id, err := entry.Authenticator.Authenticate(ctx, "raw-token")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if want := []string{"/authenticated", "/projects/a/roles/owner"}; !reflect.DeepEqual(id.Groups, want) {
		t.Errorf("Groups = %v, want %v (grant not applied with the earlier verifier)", id.Groups, want)
	}

	// A new issuer: nothing earlier was discovered for it.
	cur := getBackend(ctx, t, key)
	cur.Spec.OIDC.IssuerURL = "https://other-issuer.example.test/realms/holos"
	if err := shared.k8sClient.Update(ctx, cur); err != nil {
		t.Fatalf("updating Backend: %v", err)
	}
	if _, err := reconcile(ctx, r, key); err == nil {
		t.Fatalf("reconcile = nil error, want a requeue error on discovery failure")
	}
	if _, found := store.Get("api-flaky.example.test"); found {
		t.Errorf("store kept the entry for an issuer never discovered")
	}
}

// TestGroupGrantSpecRequired asserts the CRD refuses a GroupGrant with no
// spec, which the typed client cannot send.
func TestGroupGrantSpecRequired(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "authenticator.holos.run/v1alpha1",
		"kind":       "GroupGrant",
		"metadata":   map[string]any{"namespace": ns, "name": "no-spec"},
	}}
	if err := shared.k8sClient.Create(ctx, u); err == nil {
		t.Fatalf("Create accepted a GroupGrant without spec; want a CRD schema rejection")
	}
}
