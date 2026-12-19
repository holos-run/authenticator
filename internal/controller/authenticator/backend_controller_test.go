package authenticator

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	authenticatorv1alpha1 "go.holos.run/authenticator/api/authenticator/v1alpha1"
	"go.holos.run/authenticator/internal/authenticator"
)

// validJWKS builds a JWKS document carrying a freshly-generated RSA public key,
// so a static-JWKS Backend fixture can validate offline without a live issuer.
func validJWKS(t *testing.T) []byte {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key:       priv.Public(),
		KeyID:     "key-0",
		Algorithm: string(jose.RS256),
		Use:       "sig",
	}}}
	raw, err := json.Marshal(set)
	if err != nil {
		t.Fatalf("marshaling JWKS: %v", err)
	}
	return raw
}

// discoverFailing is a DiscoverFunc that fails if ever called, used by the
// static-JWKS tests to prove OIDC discovery is skipped when spec.oidc.jwks is set.
func discoverFailing(called *bool) authenticator.DiscoverFunc {
	return func(context.Context, string, string, []byte) (authenticator.TokenVerifier, error) {
		*called = true
		return nil, fmt.Errorf("Discover must not be called when spec.oidc.jwks is set")
	}
}

// makeNamespace creates a uniquely-named namespace so each test's Backend is
// isolated.
func makeNamespace(ctx context.Context, t *testing.T) string {
	t.Helper()
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: "test-"}}
	if err := shared.k8sClient.Create(ctx, ns); err != nil {
		t.Fatalf("creating namespace: %v", err)
	}
	t.Cleanup(func() { _ = shared.k8sClient.Delete(context.Background(), ns) })
	return ns.Name
}

// createBackend persists b and returns its object key.
func createBackend(ctx context.Context, t *testing.T, b *authenticatorv1alpha1.Backend) client.ObjectKey {
	t.Helper()
	if err := shared.k8sClient.Create(ctx, b); err != nil {
		t.Fatalf("creating Backend: %v", err)
	}
	return client.ObjectKeyFromObject(b)
}

// getBackend fetches the current Backend state.
func getBackend(ctx context.Context, t *testing.T, key client.ObjectKey) *authenticatorv1alpha1.Backend {
	t.Helper()
	b := &authenticatorv1alpha1.Backend{}
	if err := shared.k8sClient.Get(ctx, key, b); err != nil {
		t.Fatalf("getting Backend: %v", err)
	}
	return b
}

// condStatus returns the status of the named condition, or "" when absent.
func condStatus(b *authenticatorv1alpha1.Backend, condType string) metav1.ConditionStatus {
	c := meta.FindStatusCondition(b.Status.Conditions, condType)
	if c == nil {
		return ""
	}
	return c.Status
}

// condReason returns the reason of the named condition, or "" when absent.
func condReason(b *authenticatorv1alpha1.Backend, condType string) string {
	c := meta.FindStatusCondition(b.Status.Conditions, condType)
	if c == nil {
		return ""
	}
	return c.Reason
}

// TestReconcileReadyOnDiscovery asserts a Backend whose OIDC discovery succeeds
// and whose default group mapping compiles reaches Accepted/Programmed/Ready=True
// and is registered in the store keyed by its host.
func TestReconcileReadyOnDiscovery(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	r, store, _ := newReconciler(discoverOK)
	key := createBackend(ctx, t, makeBackend(ns, "backend-a", "api-a.example.test"))

	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	b := getBackend(ctx, t, key)
	for _, ct := range []string{ConditionAccepted, ConditionProgrammed, ConditionReady} {
		if got := condStatus(b, ct); got != metav1.ConditionTrue {
			t.Errorf("%s = %q, want True", ct, got)
		}
	}
	if got := condReason(b, ConditionReady); got != ReasonReconciled {
		t.Errorf("Ready reason = %q, want %q", got, ReasonReconciled)
	}
	if b.Status.ObservedGeneration != b.Generation {
		t.Errorf("observedGeneration = %d, want %d", b.Status.ObservedGeneration, b.Generation)
	}
	if _, ok := store.Get("api-a.example.test"); !ok {
		t.Errorf("store missing entry for host api-a.example.test")
	}
}

// claimsVerifier is a TokenVerifier returning a fixed claim set, so a reconcile
// test can drive the registered Store entry's Authenticator end-to-end and assert
// the resolved groups (e.g. that spec.oidc.groupsPrefix is applied) without a live
// issuer or a signed token.
type claimsVerifier struct{ claims map[string]any }

func (v claimsVerifier) Verify(context.Context, string) (*authenticator.VerifiedToken, error) {
	return &authenticator.VerifiedToken{Claims: v.claims}, nil
}

// TestReconcileGroupsPrefixApplied asserts a Backend setting spec.oidc.groupsPrefix
// (and no custom celExpression) becomes Ready and that its registered Store entry's
// Authenticator prefixes every group from the default groups-claim mapping —
// proving the inert API field shipped in the prior phase is now wired into the
// runtime default mapping.
func TestReconcileGroupsPrefixApplied(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	// A verifier returning a sub (the username claim) and a two-element groups
	// claim, so Authenticate resolves an identity whose groups are the prefixed
	// claim values.
	discover := func(context.Context, string, string, []byte) (authenticator.TokenVerifier, error) {
		return claimsVerifier{claims: map[string]any{
			"sub":    "alice",
			"groups": []any{"dev", "ops"},
		}}, nil
	}
	r, store, _ := newReconciler(discover)

	b := makeBackend(ns, "backend-prefix", "api-prefix.example.test")
	b.Spec.OIDC.GroupsPrefix = "oidc:"
	key := createBackend(ctx, t, b)

	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	got := getBackend(ctx, t, key)
	if status := condStatus(got, ConditionReady); status != metav1.ConditionTrue {
		t.Fatalf("Ready = %q, want True", status)
	}

	entry, ok := store.Get("api-prefix.example.test")
	if !ok {
		t.Fatalf("store missing entry for host api-prefix.example.test")
	}
	id, err := entry.Authenticator.Authenticate(ctx, "raw-token")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if want := []string{"oidc:dev", "oidc:ops"}; !reflect.DeepEqual(id.Groups, want) {
		t.Errorf("groups = %v, want %v (prefix not applied)", id.Groups, want)
	}
}

// TestReconcileUsernamePrefixApplied asserts a Backend setting spec.oidc.usernamePrefix
// becomes Ready and that its registered Store entry's Authenticator prepends the
// prefix to the username read from the username claim — proving the API field is
// wired into the runtime username resolution, independently of the groups prefix.
func TestReconcileUsernamePrefixApplied(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	discover := func(context.Context, string, string, []byte) (authenticator.TokenVerifier, error) {
		return claimsVerifier{claims: map[string]any{
			"sub":    "alice",
			"groups": []any{"dev", "ops"},
		}}, nil
	}
	r, store, _ := newReconciler(discover)

	b := makeBackend(ns, "backend-user-prefix", "api-user-prefix.example.test")
	b.Spec.OIDC.UsernamePrefix = "oidc:"
	key := createBackend(ctx, t, b)

	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	got := getBackend(ctx, t, key)
	if status := condStatus(got, ConditionReady); status != metav1.ConditionTrue {
		t.Fatalf("Ready = %q, want True", status)
	}

	entry, ok := store.Get("api-user-prefix.example.test")
	if !ok {
		t.Fatalf("store missing entry for host api-user-prefix.example.test")
	}
	id, err := entry.Authenticator.Authenticate(ctx, "raw-token")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if id.Username != "oidc:alice" {
		t.Errorf("username = %q, want oidc:alice (prefix not applied)", id.Username)
	}
	// The username prefix must not leak into the groups (no groupsPrefix set).
	if want := []string{"dev", "ops"}; !reflect.DeepEqual(id.Groups, want) {
		t.Errorf("groups = %v, want %v (username prefix must not affect groups)", id.Groups, want)
	}
}

// TestReconcileUIDAndExtraApplied asserts a Backend setting spec.oidc.uidClaim and
// spec.oidc.extra becomes Ready and that its registered Store entry's Authenticator
// resolves the UID and the extra value — proving the API fields are wired into the
// runtime identity resolution. The username is read from email, the UID
// from the stable sub claim, and the extra carries email.
func TestReconcileUIDAndExtraApplied(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	discover := func(context.Context, string, string, []byte) (authenticator.TokenVerifier, error) {
		return claimsVerifier{claims: map[string]any{
			"sub":    "uid-9",
			"email":  "alice@example.com",
			"groups": []any{"dev"},
		}}, nil
	}
	r, store, _ := newReconciler(discover)

	b := makeBackend(ns, "backend-uid-extra", "api-uid-extra.example.test")
	b.Spec.OIDC.UsernameClaim = "email"
	b.Spec.OIDC.UIDClaim = "sub"
	b.Spec.OIDC.Extra = []authenticatorv1alpha1.ExtraMapping{{Key: "email", ValueClaim: "email"}}
	key := createBackend(ctx, t, b)

	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	got := getBackend(ctx, t, key)
	if status := condStatus(got, ConditionReady); status != metav1.ConditionTrue {
		t.Fatalf("Ready = %q, want True", status)
	}

	entry, ok := store.Get("api-uid-extra.example.test")
	if !ok {
		t.Fatalf("store missing entry for host api-uid-extra.example.test")
	}
	id, err := entry.Authenticator.Authenticate(ctx, "raw-token")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if id.Username != "alice@example.com" {
		t.Errorf("username = %q, want alice@example.com", id.Username)
	}
	if id.UID != "uid-9" {
		t.Errorf("uid = %q, want uid-9 (uidClaim not wired)", id.UID)
	}
	if got, want := id.Extra["email"], "alice@example.com"; got != want {
		t.Errorf("extra[email] = %q, want %q (extra not wired)", got, want)
	}
}

// TestReconcileInvalidExtraKeyRejects asserts a Backend whose spec.oidc.extra names
// a key that is not a valid HTTP header token (it only satisfies the CRD MinLength)
// is rejected as an invalid spec (Accepted/Ready=False, reason InvalidSpec), never
// requeues with an error, and is not registered in the store.
func TestReconcileInvalidExtraKeyRejects(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	r, store, _ := newReconciler(discoverOK)
	b := makeBackend(ns, "backend-bad-extra", "api-bad-extra.example.test")
	b.Spec.OIDC.Extra = []authenticatorv1alpha1.ExtraMapping{{Key: "example.com:email", ValueClaim: "email"}}
	key := createBackend(ctx, t, b)

	res, err := reconcile(ctx, r, key)
	if err != nil {
		t.Fatalf("reconcile returned error for an invalid extra key (should not requeue): %v", err)
	}
	if res.RequeueAfter != 0 {
		t.Errorf("RequeueAfter = %v, want 0 for a terminal rejection", res.RequeueAfter)
	}

	got := getBackend(ctx, t, key)
	if s := condStatus(got, ConditionAccepted); s != metav1.ConditionFalse {
		t.Errorf("Accepted = %q, want False", s)
	}
	if reason := condReason(got, ConditionReady); reason != ReasonInvalidSpec {
		t.Errorf("Ready reason = %q, want %q", reason, ReasonInvalidSpec)
	}
	if store.Len() != 0 {
		t.Errorf("store has %d entries, want 0 for a rejected spec", store.Len())
	}
}

// TestReconcileImpersonationApplied asserts a Backend with a valid
// spec.impersonation (a group allowlist plus an impersonation extra mapping)
// becomes Ready and that its registered Store entry carries the resolved
// impersonation config: the group set for O(1) membership tests and the impersonationExtra
// mappings, with the Authenticator able to resolve them on the delegated branch.
func TestReconcileImpersonationApplied(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	discover := func(context.Context, string, string, []byte) (authenticator.TokenVerifier, error) {
		return claimsVerifier{claims: map[string]any{
			"sub":         "alice",
			"actor_email": "bob@example.com",
			"groups":      []any{"platform-admins"},
		}}, nil
	}
	r, store, _ := newReconciler(discover)

	b := makeBackend(ns, "backend-imp", "api-imp.example.test")
	b.Spec.OIDC.Extra = []authenticatorv1alpha1.ExtraMapping{{Key: "email", ValueClaim: "email"}}
	b.Spec.Impersonation = &authenticatorv1alpha1.ImpersonationConfig{
		Groups: []string{"platform-admins", "sre"},
		Extra:  []authenticatorv1alpha1.ExtraMapping{{Key: "actor-email", ValueClaim: "actor_email"}},
	}
	key := createBackend(ctx, t, b)

	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	got := getBackend(ctx, t, key)
	if status := condStatus(got, ConditionReady); status != metav1.ConditionTrue {
		t.Fatalf("Ready = %q, want True", status)
	}

	entry, ok := store.Get("api-imp.example.test")
	if !ok {
		t.Fatalf("store missing entry for host api-imp.example.test")
	}
	if entry.Impersonation == nil {
		t.Fatalf("entry.Impersonation is nil, want the resolved config")
	}
	for _, g := range []string{"platform-admins", "sre"} {
		if _, ok := entry.Impersonation.Groups[g]; !ok {
			t.Errorf("resolved impersonation groups missing %q; got %v", g, entry.Impersonation.Groups)
		}
	}
	if n := len(entry.Impersonation.Groups); n != 2 {
		t.Errorf("resolved impersonation groups size = %d, want 2", n)
	}
	if n := len(entry.Impersonation.Extra); n != 1 || entry.Impersonation.Extra[0].Key != "actor-email" {
		t.Errorf("resolved impersonation impersonationExtra = %v, want a single actor-email mapping", entry.Impersonation.Extra)
	}

	// The Authenticator resolves the impersonation extra claim on demand for the
	// delegated branch, separate from the oidc.extra namespace.
	id, err := entry.Authenticator.Authenticate(ctx, "raw-token")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	impersonationExtra, err := entry.Authenticator.ResolveImpersonationExtra(id)
	if err != nil {
		t.Fatalf("ResolveImpersonationExtra: %v", err)
	}
	if got, want := impersonationExtra["actor-email"], "bob@example.com"; got != want {
		t.Errorf("ImpersonationExtra[actor-email] = %q, want %q", got, want)
	}
}

// TestReconcileImpersonationNilEntryEmpty asserts a Backend without
// spec.impersonation reconciles Ready and its Store entry carries a nil resolved
// impersonation (feature off), so the plumbing is inert by default.
func TestReconcileImpersonationNilEntryEmpty(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	r, store, _ := newReconciler(discoverOK)
	key := createBackend(ctx, t, makeBackend(ns, "backend-imp-nil", "api-imp-nil.example.test"))

	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	got := getBackend(ctx, t, key)
	if status := condStatus(got, ConditionReady); status != metav1.ConditionTrue {
		t.Fatalf("Ready = %q, want True", status)
	}
	entry, ok := store.Get("api-imp-nil.example.test")
	if !ok {
		t.Fatalf("store missing entry for host api-imp-nil.example.test")
	}
	if entry.Impersonation != nil {
		t.Errorf("entry.Impersonation = %v, want nil when spec.impersonation is omitted", entry.Impersonation)
	}
}

// TestReconcileInvalidImpersonationExtraKeyRejects asserts a Backend whose
// spec.impersonation.extra names a non-canonical extra key is rejected as an
// invalid spec (Accepted/Ready=False, reason InvalidSpec), mirroring the
// spec.oidc.extra key check, and leaves nothing in the store.
func TestReconcileInvalidImpersonationExtraKeyRejects(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	r, store, _ := newReconciler(discoverOK)
	b := makeBackend(ns, "backend-bad-actor-extra", "api-bad-actor-extra.example.test")
	b.Spec.Impersonation = &authenticatorv1alpha1.ImpersonationConfig{
		Extra: []authenticatorv1alpha1.ExtraMapping{{Key: "Actor/Email", ValueClaim: "actor_email"}},
	}
	key := createBackend(ctx, t, b)

	res, err := reconcile(ctx, r, key)
	if err != nil {
		t.Fatalf("reconcile returned error for an invalid impersonation extra key (should not requeue): %v", err)
	}
	if res.RequeueAfter != 0 {
		t.Errorf("RequeueAfter = %v, want 0 for a terminal rejection", res.RequeueAfter)
	}

	got := getBackend(ctx, t, key)
	if s := condStatus(got, ConditionAccepted); s != metav1.ConditionFalse {
		t.Errorf("Accepted = %q, want False", s)
	}
	if reason := condReason(got, ConditionReady); reason != ReasonInvalidSpec {
		t.Errorf("Ready reason = %q, want %q", reason, ReasonInvalidSpec)
	}
	if store.Len() != 0 {
		t.Errorf("store has %d entries, want 0 for a rejected spec", store.Len())
	}
}

// TestReconcileImpersonationExtraKeyOverlapAccepted asserts a Backend whose
// spec.impersonation.extra key overlaps with a spec.oidc.extra key is accepted:
// the two fields are emitted in different modes, so an overlapping key is
// unambiguous.
func TestReconcileImpersonationExtraKeyOverlapAccepted(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	discover := func(context.Context, string, string, []byte) (authenticator.TokenVerifier, error) {
		return claimsVerifier{claims: map[string]any{
			"sub":         "alice",
			"email":       "alice@example.com",
			"actor_email": "actor@example.com",
			"groups":      []any{"platform-admins"},
		}}, nil
	}
	r, store, _ := newReconciler(discover)
	b := makeBackend(ns, "backend-extra-overlap", "api-extra-overlap.example.test")
	b.Spec.OIDC.Extra = []authenticatorv1alpha1.ExtraMapping{{Key: "email", ValueClaim: "email"}}
	b.Spec.Impersonation = &authenticatorv1alpha1.ImpersonationConfig{
		Extra: []authenticatorv1alpha1.ExtraMapping{{Key: "email", ValueClaim: "actor_email"}},
	}
	key := createBackend(ctx, t, b)

	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	got := getBackend(ctx, t, key)
	if s := condStatus(got, ConditionAccepted); s != metav1.ConditionTrue {
		t.Errorf("Accepted = %q, want True", s)
	}
	if s := condStatus(got, ConditionReady); s != metav1.ConditionTrue {
		t.Errorf("Ready = %q, want True", s)
	}

	entry, ok := store.Get("api-extra-overlap.example.test")
	if !ok {
		t.Fatalf("store missing entry for host api-extra-overlap.example.test")
	}
	id, err := entry.Authenticator.Authenticate(ctx, "raw-token")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if got, want := id.Extra["email"], "alice@example.com"; got != want {
		t.Errorf("oidc extra[email] = %q, want %q", got, want)
	}
	impersonationExtra, err := entry.Authenticator.ResolveImpersonationExtra(id)
	if err != nil {
		t.Fatalf("ResolveImpersonationExtra: %v", err)
	}
	if got, want := impersonationExtra["email"], "actor@example.com"; got != want {
		t.Errorf("impersonation extra[email] = %q, want %q", got, want)
	}
}

// TestReconcileInvalidCELRejects asserts a malformed group-mapping CEL expression
// rejects the spec (Accepted/Programmed/Ready=False, reason InvalidSpec), does not
// requeue with an error, and leaves nothing in the store.
func TestReconcileInvalidCELRejects(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	r, store, _ := newReconciler(discoverOK)
	b := makeBackend(ns, "backend-bad-cel", "api-bad.example.test")
	b.Spec.GroupMapping.CELExpression = `claims.groups[` // syntax error
	key := createBackend(ctx, t, b)

	res, err := reconcile(ctx, r, key)
	if err != nil {
		t.Fatalf("reconcile returned error for an invalid spec (should not requeue): %v", err)
	}
	if res.RequeueAfter != 0 {
		t.Errorf("RequeueAfter = %v, want 0 for a terminal rejection", res.RequeueAfter)
	}

	got := getBackend(ctx, t, key)
	if s := condStatus(got, ConditionAccepted); s != metav1.ConditionFalse {
		t.Errorf("Accepted = %q, want False", s)
	}
	if reason := condReason(got, ConditionReady); reason != ReasonInvalidSpec {
		t.Errorf("Ready reason = %q, want %q", reason, ReasonInvalidSpec)
	}
	if store.Len() != 0 {
		t.Errorf("store has %d entries, want 0 for a rejected spec", store.Len())
	}
}

// TestReconcileInvalidServerURLRejects asserts a Backend whose spec.server.url is
// not a valid http(s) URL (it only satisfies the CRD MinLength) is rejected as an
// invalid spec and never registered in the store.
func TestReconcileInvalidServerURLRejects(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	r, store, _ := newReconciler(discoverOK)
	b := makeBackend(ns, "backend-bad-url", "api-badurl.example.test")
	b.Spec.Server.URL = "not a url" // passes MinLength, not a real URL
	key := createBackend(ctx, t, b)

	res, err := reconcile(ctx, r, key)
	if err != nil {
		t.Fatalf("reconcile returned error for an invalid server URL (should not requeue): %v", err)
	}
	if res.RequeueAfter != 0 {
		t.Errorf("RequeueAfter = %v, want 0 for a terminal rejection", res.RequeueAfter)
	}

	got := getBackend(ctx, t, key)
	if s := condStatus(got, ConditionReady); s != metav1.ConditionFalse {
		t.Errorf("Ready = %q, want False", s)
	}
	if reason := condReason(got, ConditionReady); reason != ReasonInvalidSpec {
		t.Errorf("Ready reason = %q, want %q", reason, ReasonInvalidSpec)
	}
	if store.Len() != 0 {
		t.Errorf("store has %d entries, want 0 for a rejected spec", store.Len())
	}
}

// TestReconcileGroupsHeaderSeparatorDefaulted asserts a Backend that omits
// spec.groupsHeaderSeparator round-trips with the CRD default vertical pipe and
// its registered Store entry carries that default, so the Check path joins
// groups on "|" — the separator that keeps comma-bearing LDAP/AD distinguished
// names representable.
func TestReconcileGroupsHeaderSeparatorDefaulted(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	r, store, _ := newReconciler(discoverOK)
	key := createBackend(ctx, t, makeBackend(ns, "backend-sep-default", "api-sep-default.example.test"))

	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	b := getBackend(ctx, t, key)
	if got := b.Spec.GroupsHeaderSeparator; got != "|" {
		t.Errorf("spec.groupsHeaderSeparator = %q, want the CRD default \"|\"", got)
	}
	entry, ok := store.Get("api-sep-default.example.test")
	if !ok {
		t.Fatalf("store missing entry for host api-sep-default.example.test")
	}
	if got := entry.GroupsSeparator; got != "|" {
		t.Errorf("entry.GroupsSeparator = %q, want \"|\"", got)
	}
}

// TestReconcileCustomGroupsHeaderSeparator asserts a Backend configuring a
// non-default spec.groupsHeaderSeparator ("," here) becomes Ready and its
// registered Store entry carries the custom separator, so the Check path joins
// groups (and guards group names) on that character instead of the default "|".
func TestReconcileCustomGroupsHeaderSeparator(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	r, store, _ := newReconciler(discoverOK)
	b := makeBackend(ns, "backend-sep-comma", "api-sep-comma.example.test")
	b.Spec.GroupsHeaderSeparator = ","
	key := createBackend(ctx, t, b)

	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	got := getBackend(ctx, t, key)
	if s := condStatus(got, ConditionReady); s != metav1.ConditionTrue {
		t.Errorf("Ready = %q, want True", s)
	}
	entry, ok := store.Get("api-sep-comma.example.test")
	if !ok {
		t.Fatalf("store missing entry for host api-sep-comma.example.test")
	}
	if got := entry.GroupsSeparator; got != "," {
		t.Errorf("entry.GroupsSeparator = %q, want \",\"", got)
	}
}

// TestBackendGroupsHeaderSeparatorRejectsInvalid asserts the CRD pattern rejects
// a separator that is not exactly one printable, non-space ASCII character at
// admission: a multi-character value, an explicit empty string, and a space are
// all refused before the reconciler ever sees them (the reconciler re-validates
// defensively for CRs that bypassed admission).
func TestBackendGroupsHeaderSeparatorRejectsInvalid(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	for name, sep := range map[string]string{
		"multi-char": "||",
		"empty":      "",
		"space":      " ",
	} {
		t.Run(name, func(t *testing.T) {
			b := makeBackend(ns, "backend-sep-bad-"+name, "api-sep-bad.example.test")
			b.Spec.GroupsHeaderSeparator = sep
			// An empty string is indistinguishable from an omitted field after
			// omitempty serialization, so it takes the CRD default instead of
			// failing the pattern; assert the defaulted round-trip for that case.
			err := shared.k8sClient.Create(ctx, b)
			if sep == "" {
				if err != nil {
					t.Fatalf("creating Backend with omitted separator: %v", err)
				}
				if got := getBackend(ctx, t, client.ObjectKeyFromObject(b)).Spec.GroupsHeaderSeparator; got != "|" {
					t.Errorf("spec.groupsHeaderSeparator = %q, want defaulted \"|\"", got)
				}
				return
			}
			if err == nil {
				t.Errorf("creating Backend with groupsHeaderSeparator %q succeeded, want admission rejection", sep)
			}
		})
	}
}

// TestReconcileDiscoveryFailureNotReady asserts a Backend whose OIDC discovery
// fails is marked Programmed/Ready=False (reason DiscoveryFailed), requeues with
// an error, and is not registered in the store. Accepted stays True (the spec was
// understood; only discovery failed).
func TestReconcileDiscoveryFailureNotReady(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	discoverFail := func(context.Context, string, string, []byte) (authenticator.TokenVerifier, error) {
		return nil, fmt.Errorf("issuer unreachable")
	}
	r, store, _ := newReconciler(discoverFail)
	key := createBackend(ctx, t, makeBackend(ns, "backend-disc-fail", "api-fail.example.test"))

	if _, err := reconcile(ctx, r, key); err == nil {
		t.Fatalf("reconcile = nil error, want a requeue error on discovery failure")
	}

	b := getBackend(ctx, t, key)
	if s := condStatus(b, ConditionAccepted); s != metav1.ConditionTrue {
		t.Errorf("Accepted = %q, want True (spec understood)", s)
	}
	if s := condStatus(b, ConditionReady); s != metav1.ConditionFalse {
		t.Errorf("Ready = %q, want False", s)
	}
	if reason := condReason(b, ConditionReady); reason != ReasonDiscoveryFailed {
		t.Errorf("Ready reason = %q, want %q", reason, ReasonDiscoveryFailed)
	}
	if store.Len() != 0 {
		t.Errorf("store has %d entries, want 0 for an unready backend", store.Len())
	}
}

// TestReconcileDeleteRemovesFromStore asserts that once a ready Backend is deleted
// and reconciled, its store entry is removed by object key (the not-found Get path
// cannot read spec.host).
func TestReconcileDeleteRemovesFromStore(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	r, store, _ := newReconciler(discoverOK)
	key := createBackend(ctx, t, makeBackend(ns, "backend-del", "api-del.example.test"))

	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if store.Len() != 1 {
		t.Fatalf("store has %d entries before delete, want 1", store.Len())
	}

	if err := shared.k8sClient.Delete(ctx, getBackend(ctx, t, key)); err != nil {
		t.Fatalf("deleting Backend: %v", err)
	}
	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("reconcile after delete: %v", err)
	}
	if store.Len() != 0 {
		t.Errorf("store has %d entries after delete, want 0", store.Len())
	}
}

// TestReconcileHostConflictDeterministic asserts that when two Backends declare
// the same spec.host, the lexicographically-smallest object key owns the store
// entry regardless of reconcile order, and the loser reports
// Ready=False/HostConflict. This is the order-independent convergence Codex's
// round-3 finding asked for: the same owner is chosen whichever Backend reconciles
// first.
func TestReconcileHostConflictDeterministic(t *testing.T) {
	const host = "shared.example.test"

	// keyA = "<ns>/backend-host-a" sorts before keyB = "<ns>/backend-host-b".
	t.Run("smaller reconciles first", func(t *testing.T) {
		ctx := context.Background()
		ns := makeNamespace(ctx, t)
		r, store, _ := newReconciler(discoverOK)

		keyA := createBackend(ctx, t, makeBackend(ns, "backend-host-a", host))
		if _, err := reconcile(ctx, r, keyA); err != nil {
			t.Fatalf("reconcile A: %v", err)
		}
		keyB := createBackend(ctx, t, makeBackend(ns, "backend-host-b", host))
		if _, err := reconcile(ctx, r, keyB); err == nil {
			t.Fatalf("reconcile B = nil error, want a requeue error on host conflict")
		}

		assertOwner(t, store, host, keyA.String())
		if reason := condReason(getBackend(ctx, t, keyB), ConditionReady); reason != ReasonHostConflict {
			t.Errorf("B Ready reason = %q, want %q", reason, ReasonHostConflict)
		}
	})

	// Reverse order: the larger key reconciles first but must yield to the smaller.
	t.Run("larger reconciles first", func(t *testing.T) {
		ctx := context.Background()
		ns := makeNamespace(ctx, t)
		r, store, _ := newReconciler(discoverOK)

		keyB := createBackend(ctx, t, makeBackend(ns, "backend-host-b", host))
		if _, err := reconcile(ctx, r, keyB); err != nil {
			t.Fatalf("reconcile B: %v", err)
		}
		keyA := createBackend(ctx, t, makeBackend(ns, "backend-host-a", host))
		// A is smaller, so it seizes ownership and reconciles cleanly.
		if _, err := reconcile(ctx, r, keyA); err != nil {
			t.Fatalf("reconcile A (should seize ownership): %v", err)
		}

		assertOwner(t, store, host, keyA.String())
		// Re-reconciling B now finds the host owned by the smaller A → conflict.
		if _, err := reconcile(ctx, r, keyB); err == nil {
			t.Fatalf("re-reconcile B = nil error, want a host-conflict requeue error")
		}
		if reason := condReason(getBackend(ctx, t, keyB), ConditionReady); reason != ReasonHostConflict {
			t.Errorf("B Ready reason = %q, want %q", reason, ReasonHostConflict)
		}
	})
}

// TestReconcileHostConflictLoserRecoversAfterWinnerDeleted asserts the
// HostConflict loser becomes Ready once the winning Backend is deleted and the
// loser re-reconciles — the host is freed, so the loser now wins it.
func TestReconcileHostConflictLoserRecoversAfterWinnerDeleted(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)
	const host = "shared-recover.example.test"

	r, store, _ := newReconciler(discoverOK)

	keyA := createBackend(ctx, t, makeBackend(ns, "backend-host-a", host)) // winner (smaller)
	if _, err := reconcile(ctx, r, keyA); err != nil {
		t.Fatalf("reconcile A: %v", err)
	}
	keyB := createBackend(ctx, t, makeBackend(ns, "backend-host-b", host)) // loser (larger)
	if _, err := reconcile(ctx, r, keyB); err == nil {
		t.Fatalf("reconcile B = nil error, want host-conflict requeue")
	}
	if reason := condReason(getBackend(ctx, t, keyB), ConditionReady); reason != ReasonHostConflict {
		t.Fatalf("B Ready reason = %q, want %q", reason, ReasonHostConflict)
	}

	// Delete the winner A and reconcile it (frees the host from the store).
	if err := shared.k8sClient.Delete(ctx, getBackend(ctx, t, keyA)); err != nil {
		t.Fatalf("deleting A: %v", err)
	}
	if _, err := reconcile(ctx, r, keyA); err != nil {
		t.Fatalf("reconcile A after delete: %v", err)
	}

	// B re-reconciles and now wins the freed host.
	if _, err := reconcile(ctx, r, keyB); err != nil {
		t.Fatalf("reconcile B after winner deleted: %v", err)
	}
	if s := condStatus(getBackend(ctx, t, keyB), ConditionReady); s != metav1.ConditionTrue {
		t.Errorf("B Ready = %q, want True after winner deleted", s)
	}
	assertOwner(t, store, host, keyB.String())
}

// TestReconcileStaticJWKSReadyOffline asserts a Backend carrying a valid static
// JWKS reaches Ready=True without any OIDC discovery: the injected Discover func
// fails if invoked, proving the static path skips it. The entry registers in the
// store keyed by host exactly as the discovery path does.
func TestReconcileStaticJWKSReadyOffline(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	var discoverCalled bool
	r, store, _ := newReconciler(discoverFailing(&discoverCalled))

	b := makeBackend(ns, "backend-static", "api-static.example.test")
	b.Spec.OIDC.JWKS = validJWKS(t)
	key := createBackend(ctx, t, b)

	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if discoverCalled {
		t.Fatalf("Discover was called for a static-JWKS Backend; discovery must be skipped")
	}

	got := getBackend(ctx, t, key)
	for _, ct := range []string{ConditionAccepted, ConditionProgrammed, ConditionReady} {
		if s := condStatus(got, ct); s != metav1.ConditionTrue {
			t.Errorf("%s = %q, want True", ct, s)
		}
	}
	if reason := condReason(got, ConditionReady); reason != ReasonReconciled {
		t.Errorf("Ready reason = %q, want %q", reason, ReasonReconciled)
	}
	if _, ok := store.Get("api-static.example.test"); !ok {
		t.Errorf("store missing entry for host api-static.example.test")
	}
}

// TestReconcileMalformedStaticJWKSRejects asserts a Backend whose spec.oidc.jwks
// is unparseable is rejected as an invalid spec (Accepted/Ready=False, reason
// InvalidSpec) — not a transient DiscoveryFailed — never requeues with an error,
// leaves nothing in the store, and never calls Discover.
func TestReconcileMalformedStaticJWKSRejects(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	var discoverCalled bool
	r, store, _ := newReconciler(discoverFailing(&discoverCalled))

	b := makeBackend(ns, "backend-bad-jwks", "api-badjwks.example.test")
	b.Spec.OIDC.JWKS = []byte("not json")
	key := createBackend(ctx, t, b)

	res, err := reconcile(ctx, r, key)
	if err != nil {
		t.Fatalf("reconcile returned error for an invalid JWKS (should not requeue): %v", err)
	}
	if res.RequeueAfter != 0 {
		t.Errorf("RequeueAfter = %v, want 0 for a terminal rejection", res.RequeueAfter)
	}
	if discoverCalled {
		t.Fatalf("Discover was called for a static-JWKS Backend; discovery must be skipped")
	}

	got := getBackend(ctx, t, key)
	if s := condStatus(got, ConditionAccepted); s != metav1.ConditionFalse {
		t.Errorf("Accepted = %q, want False", s)
	}
	if reason := condReason(got, ConditionReady); reason != ReasonInvalidSpec {
		t.Errorf("Ready reason = %q, want %q", reason, ReasonInvalidSpec)
	}
	if store.Len() != 0 {
		t.Errorf("store has %d entries, want 0 for a rejected spec", store.Len())
	}
}

// assertOwner fails the test unless host is owned by wantOwner in the store.
func assertOwner(t *testing.T, store *authenticator.Store, host, wantOwner string) {
	t.Helper()
	if owner, ok := store.Owner(host); !ok || owner != wantOwner {
		t.Errorf("store owner of %q = %q (ok=%v), want %q", host, owner, ok, wantOwner)
	}
}

// TestReconcileIsIdempotent asserts a second reconcile of an unchanged ready
// Backend is a no-op (no error, no requeue, store unchanged).
func TestReconcileIsIdempotent(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	r, store, _ := newReconciler(discoverOK)
	key := createBackend(ctx, t, makeBackend(ns, "backend-idem", "api-idem.example.test"))

	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("first reconcile: %v", err)
	}
	gen1 := getBackend(ctx, t, key).Status.ObservedGeneration

	res, err := reconcile(ctx, r, key)
	if err != nil {
		t.Fatalf("second reconcile: %v", err)
	}
	if res.RequeueAfter != 0 {
		t.Errorf("second reconcile RequeueAfter = %v, want 0", res.RequeueAfter)
	}
	if gen2 := getBackend(ctx, t, key).Status.ObservedGeneration; gen2 != gen1 {
		t.Errorf("observedGeneration changed on a steady-state reconcile: %d -> %d", gen1, gen2)
	}
	if store.Len() != 1 {
		t.Errorf("store has %d entries, want 1", store.Len())
	}
}

// TestBackendCredentialRefMutualExclusion asserts the CRD CEL validation rule
// (x-kubernetes-validations on BackendSpec) rejects a Backend that sets BOTH
// credentialsSecretRef and serviceAccountRef, and accepts a Backend that sets
// only one, or neither. The rejection is enforced by the API server at admission
// time, so the assertion is on the Create error, not the reconciler.
func TestBackendCredentialRefMutualExclusion(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	secretRef := &authenticatorv1alpha1.SecretReference{Name: "custom-creds"}
	saRef := &authenticatorv1alpha1.ServiceAccountReference{Name: "custom-impersonator"}

	cases := []struct {
		name       string
		secretRef  *authenticatorv1alpha1.SecretReference
		saRef      *authenticatorv1alpha1.ServiceAccountReference
		wantReject bool
	}{
		{name: "both-rejected", secretRef: secretRef, saRef: saRef, wantReject: true},
		{name: "only-credentialsSecretRef", secretRef: secretRef, wantReject: false},
		{name: "only-serviceAccountRef", saRef: saRef, wantReject: false},
		{name: "neither", wantReject: false},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := makeBackend(ns, fmt.Sprintf("mutex-%d", i), fmt.Sprintf("api-mutex-%d.example.test", i))
			b.Spec.CredentialsSecretRef = tc.secretRef
			b.Spec.ServiceAccountRef = tc.saRef

			err := shared.k8sClient.Create(ctx, b)
			if tc.wantReject {
				if err == nil {
					t.Fatalf("Create accepted a Backend setting both credentialsSecretRef and serviceAccountRef; want CEL rejection")
				}
				return
			}
			if err != nil {
				t.Fatalf("Create rejected a valid Backend (%s): %v", tc.name, err)
			}
			t.Cleanup(func() { _ = shared.k8sClient.Delete(context.Background(), b) })
		})
	}
}

// TestBackendGroupsPrefixMutualExclusion asserts the CRD CEL validation rule
// (x-kubernetes-validations on BackendSpec) rejects a Backend that sets BOTH
// oidc.groupsPrefix and groupMapping.celExpression, and admits a Backend that
// sets only oidc.groupsPrefix (which round-trips). The rejection is enforced by
// the API server at admission time, so the assertion is on the Create
// error, not the reconciler.
func TestBackendGroupsPrefixMutualExclusion(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	cases := []struct {
		name          string
		groupsPrefix  string
		celExpression string
		wantReject    bool
	}{
		{name: "both-rejected", groupsPrefix: "oidc:", celExpression: "claims.groups", wantReject: true},
		{name: "only-groupsPrefix", groupsPrefix: "oidc:", wantReject: false},
		{name: "only-celExpression", celExpression: "claims.groups", wantReject: false},
		{name: "neither", wantReject: false},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := makeBackend(ns, fmt.Sprintf("gp-mutex-%d", i), fmt.Sprintf("api-gp-mutex-%d.example.test", i))
			b.Spec.OIDC.GroupsPrefix = tc.groupsPrefix
			b.Spec.GroupMapping.CELExpression = tc.celExpression

			err := shared.k8sClient.Create(ctx, b)
			if tc.wantReject {
				if err == nil {
					t.Fatalf("Create accepted a Backend setting both oidc.groupsPrefix and groupMapping.celExpression; want CEL rejection")
				}
				return
			}
			if err != nil {
				t.Fatalf("Create rejected a valid Backend (%s): %v", tc.name, err)
			}
			t.Cleanup(func() { _ = shared.k8sClient.Delete(context.Background(), b) })

			// The only-groupsPrefix case must round-trip the field through the API server.
			if tc.groupsPrefix != "" {
				got := getBackend(ctx, t, client.ObjectKeyFromObject(b))
				if got.Spec.OIDC.GroupsPrefix != tc.groupsPrefix {
					t.Errorf("oidc.groupsPrefix = %q, want %q after round-trip", got.Spec.OIDC.GroupsPrefix, tc.groupsPrefix)
				}
			}
		})
	}
}

// TestBackendExtraListMapKey asserts the CRD's listType=map / listMapKey=key on
// spec.oidc.extra: the API server rejects two entries sharing the same key at
// admission, and admits (and round-trips) a list of unique keys.
func TestBackendExtraListMapKey(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	// Duplicate keys are rejected by the API server (set-based list uniqueness).
	dup := makeBackend(ns, "extra-dup", "api-extra-dup.example.test")
	dup.Spec.OIDC.Extra = []authenticatorv1alpha1.ExtraMapping{
		{Key: "email", ValueClaim: "email"},
		{Key: "email", ValueClaim: "mail"},
	}
	if err := shared.k8sClient.Create(ctx, dup); err == nil {
		_ = shared.k8sClient.Delete(context.Background(), dup)
		t.Fatalf("Create accepted a Backend with duplicate spec.oidc.extra keys; want listMapKey rejection")
	}

	// Unique keys are admitted and round-trip through the API server.
	uniq := makeBackend(ns, "extra-uniq", "api-extra-uniq.example.test")
	uniq.Spec.OIDC.UIDClaim = "sub"
	uniq.Spec.OIDC.Extra = []authenticatorv1alpha1.ExtraMapping{
		{Key: "email", ValueClaim: "email"},
		{Key: "tenant", ValueClaim: "tenant_id"},
	}
	if err := shared.k8sClient.Create(ctx, uniq); err != nil {
		t.Fatalf("Create rejected a Backend with unique extra keys: %v", err)
	}
	t.Cleanup(func() { _ = shared.k8sClient.Delete(context.Background(), uniq) })

	got := getBackend(ctx, t, client.ObjectKeyFromObject(uniq))
	if got.Spec.OIDC.UIDClaim != "sub" {
		t.Errorf("oidc.uidClaim = %q, want sub after round-trip", got.Spec.OIDC.UIDClaim)
	}
	if len(got.Spec.OIDC.Extra) != 2 {
		t.Fatalf("oidc.extra len = %d, want 2 after round-trip", len(got.Spec.OIDC.Extra))
	}
}

// TestBackendGroupsPrefixRejectsExplicitEmpty asserts the CRD MinLength=1 rule
// rejects a Backend that sets oidc.groupsPrefix to an explicit empty string. The
// typed client drops "" via omitempty, so this uses an unstructured object to
// send the literal empty value a raw JSON/YAML client would, proving the
// validation guards the wire format rather than just the Go zero value.
func TestBackendGroupsPrefixRejectsExplicitEmpty(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "authenticator.holos.run/v1alpha1",
		"kind":       "Backend",
		"metadata": map[string]any{
			"name":      "gp-empty",
			"namespace": ns,
		},
		"spec": map[string]any{
			"host":   "api-gp-empty.example.test",
			"server": map[string]any{"url": "https://api.example.test:6443"},
			"oidc": map[string]any{
				"issuerURL":    "https://issuer.example.test/realms/holos",
				"clientID":     "holos-authenticator",
				"groupsPrefix": "",
			},
		},
	}}
	u.SetGroupVersionKind(schema.GroupVersionKind{
		Group: "authenticator.holos.run", Version: "v1alpha1", Kind: "Backend",
	})

	err := shared.k8sClient.Create(ctx, u)
	if err == nil {
		_ = shared.k8sClient.Delete(context.Background(), u)
		t.Fatalf("Create accepted a Backend with an explicit empty oidc.groupsPrefix; want MinLength rejection")
	}
}

// TestBackendUsernamePrefixRejectsExplicitEmpty asserts the CRD MinLength=1 rule
// rejects a Backend that sets oidc.usernamePrefix to an explicit empty string,
// mirroring the groupsPrefix rule — omit the field to prepend nothing rather than
// carry an ambiguous no-op. The typed client drops "" via omitempty, so this uses
// an unstructured object to send the literal empty value a raw JSON/YAML client
// would.
func TestBackendUsernamePrefixRejectsExplicitEmpty(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "authenticator.holos.run/v1alpha1",
		"kind":       "Backend",
		"metadata": map[string]any{
			"name":      "up-empty",
			"namespace": ns,
		},
		"spec": map[string]any{
			"host":   "api-up-empty.example.test",
			"server": map[string]any{"url": "https://api.example.test:6443"},
			"oidc": map[string]any{
				"issuerURL":      "https://issuer.example.test/realms/holos",
				"clientID":       "holos-authenticator",
				"usernamePrefix": "",
			},
		},
	}}
	u.SetGroupVersionKind(schema.GroupVersionKind{
		Group: "authenticator.holos.run", Version: "v1alpha1", Kind: "Backend",
	})

	err := shared.k8sClient.Create(ctx, u)
	if err == nil {
		_ = shared.k8sClient.Delete(context.Background(), u)
		t.Fatalf("Create accepted a Backend with an explicit empty oidc.usernamePrefix; want MinLength rejection")
	}
}

// TestBackendUsernamePrefixRoundTrips asserts the CRD admits a Backend setting
// oidc.usernamePrefix (it has no mutual-exclusion constraint — the username is a
// direct claim read, not a CEL mapping) and that the value round-trips through the
// API server.
func TestBackendUsernamePrefixRoundTrips(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	b := makeBackend(ns, "up-roundtrip", "api-up-roundtrip.example.test")
	b.Spec.OIDC.UsernamePrefix = "oidc:"
	key := createBackend(ctx, t, b)

	got := getBackend(ctx, t, key)
	if got.Spec.OIDC.UsernamePrefix != "oidc:" {
		t.Errorf("oidc.usernamePrefix = %q, want oidc: after round-trip", got.Spec.OIDC.UsernamePrefix)
	}
}

// TestBackendGroupsPrefixWithExplicitEmptyCEL asserts the CRD admits a Backend
// setting oidc.groupsPrefix while sending an explicit empty groupMapping.celExpression
// is rejected by MinLength=1 on celExpression — so the groupsPrefix↔celExpression
// has() mutual-exclusion rule never fires spuriously on the default-mapping
// wire-format case. The typed client drops "" via
// omitempty, so this uses an unstructured object to send the literal empty value.
func TestBackendGroupsPrefixWithExplicitEmptyCEL(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	newBackend := func(name string, oidc, groupMapping map[string]any) *unstructured.Unstructured {
		u := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "authenticator.holos.run/v1alpha1",
			"kind":       "Backend",
			"metadata":   map[string]any{"name": name, "namespace": ns},
			"spec": map[string]any{
				"host":         "api-" + name + ".example.test",
				"server":       map[string]any{"url": "https://api.example.test:6443"},
				"oidc":         oidc,
				"groupMapping": groupMapping,
			},
		}}
		u.SetGroupVersionKind(schema.GroupVersionKind{
			Group: "authenticator.holos.run", Version: "v1alpha1", Kind: "Backend",
		})
		return u
	}

	baseOIDC := func() map[string]any {
		return map[string]any{
			"issuerURL":    "https://issuer.example.test/realms/holos",
			"clientID":     "holos-authenticator",
			"groupsPrefix": "oidc:",
		}
	}

	// Explicit empty celExpression is rejected by MinLength=1 (omit it for the
	// default mapping) — so the has() mutual-exclusion check never sees a present
	// but empty celExpression alongside groupsPrefix.
	bad := newBackend("gp-empty-cel", baseOIDC(), map[string]any{"celExpression": ""})
	if err := shared.k8sClient.Create(ctx, bad); err == nil {
		_ = shared.k8sClient.Delete(context.Background(), bad)
		t.Fatalf("Create accepted a Backend with an explicit empty groupMapping.celExpression; want MinLength rejection")
	}

	// Omitting celExpression entirely (the default mapping) is admitted alongside groupsPrefix.
	good := newBackend("gp-default-mapping", baseOIDC(), map[string]any{})
	if err := shared.k8sClient.Create(ctx, good); err != nil {
		t.Fatalf("Create rejected a Backend with groupsPrefix and the default (omitted) celExpression: %v", err)
	}
	t.Cleanup(func() { _ = shared.k8sClient.Delete(context.Background(), good) })
}

// TestBackendServiceAccountRefDefaults asserts the CRD applies the
// ServiceAccountReference defaults — name holos-authenticator-impersonator and
// expirationSeconds 3600 — when a Backend sets serviceAccountRef with those
// subfields omitted.
func TestBackendServiceAccountRefDefaults(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	b := makeBackend(ns, "sa-defaults", "api-sa-defaults.example.test")
	// An empty ServiceAccountReference: the CRD should default name and
	// expirationSeconds.
	b.Spec.ServiceAccountRef = &authenticatorv1alpha1.ServiceAccountReference{}
	key := createBackend(ctx, t, b)
	t.Cleanup(func() { _ = shared.k8sClient.Delete(context.Background(), b) })

	got := getBackend(ctx, t, key)
	saRef := got.Spec.ServiceAccountRef
	if saRef == nil {
		t.Fatalf("serviceAccountRef is nil after create")
	}
	if saRef.Name != authenticatorv1alpha1.DefaultImpersonatorServiceAccountName {
		t.Errorf("serviceAccountRef.name = %q, want %q", saRef.Name, authenticatorv1alpha1.DefaultImpersonatorServiceAccountName)
	}
	if saRef.ExpirationSeconds == nil {
		t.Fatalf("serviceAccountRef.expirationSeconds is nil, want defaulted 3600")
	}
	if *saRef.ExpirationSeconds != 3600 {
		t.Errorf("serviceAccountRef.expirationSeconds = %d, want 3600", *saRef.ExpirationSeconds)
	}
}

// TestReconcileRecordsServiceAccountRef asserts that reconciling a Backend whose
// spec sets serviceAccountRef records the resolved ref (normalized with its
// defaults) on the Store Entry the Check path reads, and leaves CredentialsSecretRef
// at its zero value. It is the reconciler half of the Check path's
// serviceAccountRef credential source.
func TestReconcileRecordsServiceAccountRef(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	r, store, _ := newReconciler(discoverOK)
	b := makeBackend(ns, "sa-record", "api-sa-record.example.test")
	// Set only the name and audience; expirationSeconds is defaulted by the CRD.
	b.Spec.ServiceAccountRef = &authenticatorv1alpha1.ServiceAccountReference{
		Name:     "custom-impersonator",
		Audience: "https://kubernetes.default.svc",
	}
	key := createBackend(ctx, t, b)
	t.Cleanup(func() { _ = shared.k8sClient.Delete(context.Background(), b) })

	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	entry, ok := store.Get("api-sa-record.example.test")
	if !ok {
		t.Fatalf("store missing entry for host api-sa-record.example.test")
	}
	if entry.ServiceAccountRef == nil {
		t.Fatalf("entry.ServiceAccountRef is nil; want the recorded ref")
	}
	if got := entry.ServiceAccountRef.Name; got != "custom-impersonator" {
		t.Errorf("entry.ServiceAccountRef.Name = %q, want %q", got, "custom-impersonator")
	}
	if got := entry.ServiceAccountRef.Audience; got != "https://kubernetes.default.svc" {
		t.Errorf("entry.ServiceAccountRef.Audience = %q, want %q", got, "https://kubernetes.default.svc")
	}
	if entry.ServiceAccountRef.ExpirationSeconds == nil || *entry.ServiceAccountRef.ExpirationSeconds != 3600 {
		t.Errorf("entry.ServiceAccountRef.ExpirationSeconds = %v, want 3600", entry.ServiceAccountRef.ExpirationSeconds)
	}
	if entry.CredentialsSecretRef != (authenticatorv1alpha1.SecretReference{}) {
		t.Errorf("entry.CredentialsSecretRef = %+v, want zero value", entry.CredentialsSecretRef)
	}
}

// TestReconcileNormalizesServiceAccountRefDefaults asserts the reconciler applies
// the ServiceAccountReference defaults defensively when building the Entry even if
// the spec's subfields are unset — so the Check path's TokenManager always receives
// a fully-resolved name and expiration. (The CRD also defaults these; this guards
// the Entry path independently.)
func TestReconcileNormalizesServiceAccountRefDefaults(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	r, store, _ := newReconciler(discoverOK)
	b := makeBackend(ns, "sa-normalize", "api-sa-normalize.example.test")
	b.Spec.ServiceAccountRef = &authenticatorv1alpha1.ServiceAccountReference{}
	key := createBackend(ctx, t, b)
	t.Cleanup(func() { _ = shared.k8sClient.Delete(context.Background(), b) })

	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	entry, ok := store.Get("api-sa-normalize.example.test")
	if !ok {
		t.Fatalf("store missing entry")
	}
	saRef := entry.ServiceAccountRef
	if saRef == nil {
		t.Fatalf("entry.ServiceAccountRef is nil")
	}
	if saRef.Name != authenticatorv1alpha1.DefaultImpersonatorServiceAccountName {
		t.Errorf("entry SA name = %q, want %q", saRef.Name, authenticatorv1alpha1.DefaultImpersonatorServiceAccountName)
	}
	if saRef.ExpirationSeconds == nil || *saRef.ExpirationSeconds != 3600 {
		t.Errorf("entry SA expirationSeconds = %v, want 3600", saRef.ExpirationSeconds)
	}
}

// TestReconcileGroupFilterApplied asserts a Backend setting
// spec.groupMapping.anyOf becomes Ready and that its registered Store entry
// carries an active GroupFilter which the entry's Authenticator applies: a token
// carrying an extra group has that group dropped (reported on
// Identity.DroppedGroups) while the allowlisted groups are kept — the
// drop-not-deny contract wired end to end from the CR to the runtime identity.
func TestReconcileGroupFilterApplied(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	discover := func(context.Context, string, string, []byte) (authenticator.TokenVerifier, error) {
		return claimsVerifier{claims: map[string]any{
			"sub":    "bob",
			"groups": []any{"/authenticated", "/projects/evil/roles/owner", "/platform/kubernetes/cluster-viewers"},
		}}, nil
	}
	r, store, _ := newReconciler(discover)

	b := makeBackend(ns, "backend-filter", "api-filter.example.test")
	b.Spec.GroupMapping.AnyOf = []string{"/authenticated", "/platform/kubernetes/cluster-viewers"}
	key := createBackend(ctx, t, b)

	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	got := getBackend(ctx, t, key)
	if status := condStatus(got, ConditionReady); status != metav1.ConditionTrue {
		t.Fatalf("Ready = %q, want True", status)
	}

	entry, ok := store.Get("api-filter.example.test")
	if !ok {
		t.Fatalf("store missing entry for host api-filter.example.test")
	}
	if !entry.GroupFilter.Active() {
		t.Fatalf("entry.GroupFilter is inactive, want the resolved anyOf filter")
	}
	id, err := entry.Authenticator.Authenticate(ctx, "raw-token")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if want := []string{"/authenticated", "/platform/kubernetes/cluster-viewers"}; !reflect.DeepEqual(id.Groups, want) {
		t.Errorf("Groups = %v, want %v", id.Groups, want)
	}
	if want := []string{"/projects/evil/roles/owner"}; !reflect.DeepEqual(id.DroppedGroups, want) {
		t.Errorf("DroppedGroups = %v, want %v", id.DroppedGroups, want)
	}
}

// TestReconcileNoGroupFilterEntryNil asserts a Backend configuring neither anyOf
// nor noneOf reconciles Ready with a nil GroupFilter on its entry — every mapped
// group is forwarded, the backward-compatible default.
func TestReconcileNoGroupFilterEntryNil(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	r, store, _ := newReconciler(discoverOK)
	key := createBackend(ctx, t, makeBackend(ns, "backend-nofilter", "api-nofilter.example.test"))
	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	entry, ok := store.Get("api-nofilter.example.test")
	if !ok {
		t.Fatalf("store missing entry")
	}
	if entry.GroupFilter != nil {
		t.Errorf("entry.GroupFilter = %#v, want nil when neither anyOf nor noneOf is set", entry.GroupFilter)
	}
}

// TestReconcileInvalidGroupFilterEntryRejects asserts an anyOf/noneOf entry that
// contains the active groups-header separator or has leading/trailing whitespace
// is rejected as an invalid spec (Accepted=False, ReasonInvalidSpec, no store
// entry, no requeue): the Check path refuses to forward a mapped group of that
// shape (a fail-closed 403), and because the filter runs before that guard a
// noneOf entry naming it would turn the refusal into a silent drop. The separator
// case follows the Backend's own spec.groupsHeaderSeparator, not a hardcoded pipe.
func TestReconcileInvalidGroupFilterEntryRejects(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	tests := []struct {
		name   string
		sep    string
		anyOf  []string
		noneOf []string
	}{
		{name: "anyOf entry with default separator", anyOf: []string{"/authenticated", "dev|ops"}},
		{name: "noneOf entry with default separator", noneOf: []string{"dev|ops"}},
		{name: "anyOf entry with custom separator", sep: ",", anyOf: []string{"a,b"}},
		{name: "anyOf entry with leading whitespace", anyOf: []string{" /authenticated"}},
		{name: "noneOf entry with trailing whitespace", noneOf: []string{"/authenticated "}},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, store, _ := newReconciler(discoverOK)
			b := makeBackend(ns, fmt.Sprintf("backend-badfilter-%d", i), fmt.Sprintf("api-badfilter-%d.example.test", i))
			if tc.sep != "" {
				b.Spec.GroupsHeaderSeparator = tc.sep
			}
			b.Spec.GroupMapping.AnyOf = tc.anyOf
			b.Spec.GroupMapping.NoneOf = tc.noneOf
			key := createBackend(ctx, t, b)

			res, err := reconcile(ctx, r, key)
			if err != nil {
				t.Fatalf("reconcile returned error for an invalid filter entry (should not requeue): %v", err)
			}
			if res.RequeueAfter != 0 {
				t.Errorf("RequeueAfter = %v, want 0 for a terminal rejection", res.RequeueAfter)
			}
			got := getBackend(ctx, t, key)
			if s := condStatus(got, ConditionAccepted); s != metav1.ConditionFalse {
				t.Errorf("Accepted = %q, want False", s)
			}
			if reason := condReason(got, ConditionReady); reason != ReasonInvalidSpec {
				t.Errorf("Ready reason = %q, want %q", reason, ReasonInvalidSpec)
			}
			if store.Len() != 0 {
				t.Errorf("store has %d entries, want 0 for a rejected spec", store.Len())
			}
		})
	}
}

// TestReconcileCommaFilterEntryAcceptedUnderDefaultSeparator asserts a filter
// entry containing a comma is accepted under the default pipe separator — the
// LDAP/AD distinguished-name case the pipe default exists for — so the
// reconcile-time shape check keys on the ACTIVE separator only.
func TestReconcileCommaFilterEntryAcceptedUnderDefaultSeparator(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	r, _, _ := newReconciler(discoverOK)
	b := makeBackend(ns, "backend-dn-filter", "api-dn-filter.example.test")
	b.Spec.GroupMapping.AnyOf = []string{"cn=bob,o=example"}
	key := createBackend(ctx, t, b)
	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if status := condStatus(getBackend(ctx, t, key), ConditionReady); status != metav1.ConditionTrue {
		t.Fatalf("Ready = %q, want True for a comma-bearing entry under the default pipe separator", status)
	}
}

// TestBackendGroupFilterCRDBounds asserts the CRD schema on
// spec.groupMapping.anyOf / noneOf at admission: duplicates are rejected
// (listType=set), an empty entry is rejected (items MinLength=1), an entry over
// 1024 characters is rejected (items MaxLength), more than 256 entries are
// rejected (MaxItems), and a valid list round-trips — with celExpression and with
// oidc.groupsPrefix, since the filter has no mutual exclusion with either.
func TestBackendGroupFilterCRDBounds(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	tooMany := make([]string, 257)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("group-%d", i)
	}
	tests := []struct {
		name    string
		mutate  func(*authenticatorv1alpha1.Backend)
		wantErr bool
	}{
		{name: "anyOf duplicates rejected", mutate: func(b *authenticatorv1alpha1.Backend) { b.Spec.GroupMapping.AnyOf = []string{"a", "a"} }, wantErr: true},
		{name: "noneOf duplicates rejected", mutate: func(b *authenticatorv1alpha1.Backend) { b.Spec.GroupMapping.NoneOf = []string{"a", "a"} }, wantErr: true},
		{name: "anyOf empty entry rejected", mutate: func(b *authenticatorv1alpha1.Backend) { b.Spec.GroupMapping.AnyOf = []string{""} }, wantErr: true},
		{name: "noneOf empty entry rejected", mutate: func(b *authenticatorv1alpha1.Backend) { b.Spec.GroupMapping.NoneOf = []string{""} }, wantErr: true},
		{name: "anyOf over-long entry rejected", mutate: func(b *authenticatorv1alpha1.Backend) {
			b.Spec.GroupMapping.AnyOf = []string{strings.Repeat("g", 1025)}
		}, wantErr: true},
		{name: "anyOf too many entries rejected", mutate: func(b *authenticatorv1alpha1.Backend) { b.Spec.GroupMapping.AnyOf = tooMany }, wantErr: true},
		{name: "noneOf too many entries rejected", mutate: func(b *authenticatorv1alpha1.Backend) { b.Spec.GroupMapping.NoneOf = tooMany }, wantErr: true},
		{name: "valid lists accepted", mutate: func(b *authenticatorv1alpha1.Backend) {
			b.Spec.GroupMapping.AnyOf = []string{"/authenticated", strings.Repeat("g", 1024)}
			b.Spec.GroupMapping.NoneOf = []string{"system:masters"}
		}},
		{name: "composes with celExpression", mutate: func(b *authenticatorv1alpha1.Backend) {
			b.Spec.GroupMapping.CELExpression = `claims["groups"]`
			b.Spec.GroupMapping.AnyOf = []string{"/authenticated"}
		}},
		{name: "composes with oidc.groupsPrefix", mutate: func(b *authenticatorv1alpha1.Backend) {
			b.Spec.OIDC.GroupsPrefix = "oidc:"
			b.Spec.GroupMapping.NoneOf = []string{"oidc:system:masters"}
		}},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := makeBackend(ns, fmt.Sprintf("backend-filter-crd-%d", i), fmt.Sprintf("api-filter-crd-%d.example.test", i))
			tc.mutate(b)
			err := shared.k8sClient.Create(ctx, b)
			if tc.wantErr && err == nil {
				t.Fatalf("Create accepted the Backend; want a CRD schema rejection")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("Create rejected a valid Backend: %v", err)
			}
			if err == nil {
				got := getBackend(ctx, t, client.ObjectKeyFromObject(b))
				if !reflect.DeepEqual(got.Spec.GroupMapping.AnyOf, b.Spec.GroupMapping.AnyOf) || !reflect.DeepEqual(got.Spec.GroupMapping.NoneOf, b.Spec.GroupMapping.NoneOf) {
					t.Errorf("round-trip: anyOf/noneOf = %v/%v, want %v/%v", got.Spec.GroupMapping.AnyOf, got.Spec.GroupMapping.NoneOf, b.Spec.GroupMapping.AnyOf, b.Spec.GroupMapping.NoneOf)
				}
			}
		})
	}
}

// TestBackendRequirePrefixValidation asserts the CRD CEL rules on BackendSpec:
// spec.requirePrefix needs both oidc.usernamePrefix and oidc.groupsPrefix, and
// is refused together with spec.impersonation, even an empty one.
func TestBackendRequirePrefixValidation(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	cases := []struct {
		name           string
		requirePrefix  bool
		usernamePrefix string
		groupsPrefix   string
		impersonation  *authenticatorv1alpha1.ImpersonationConfig
		wantReject     bool
	}{
		{name: "both-prefixes", requirePrefix: true, usernamePrefix: "oidc:", groupsPrefix: "oidc:"},
		{name: "no-username-prefix", requirePrefix: true, groupsPrefix: "oidc:", wantReject: true},
		{name: "no-groups-prefix", requirePrefix: true, usernamePrefix: "oidc:", wantReject: true},
		{name: "no-prefixes", requirePrefix: true, wantReject: true},
		{
			name: "with-impersonation", requirePrefix: true, usernamePrefix: "oidc:", groupsPrefix: "oidc:",
			impersonation: &authenticatorv1alpha1.ImpersonationConfig{Groups: []string{"oidc:admins"}}, wantReject: true,
		},
		{
			name: "with-empty-impersonation", requirePrefix: true, usernamePrefix: "oidc:", groupsPrefix: "oidc:",
			impersonation: &authenticatorv1alpha1.ImpersonationConfig{}, wantReject: true,
		},
		{
			name:          "impersonation-without-requirePrefix",
			impersonation: &authenticatorv1alpha1.ImpersonationConfig{Groups: []string{"admins"}},
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := makeBackend(ns, fmt.Sprintf("require-prefix-%d", i), fmt.Sprintf("api-require-prefix-%d.example.test", i))
			b.Spec.RequirePrefix = tc.requirePrefix
			b.Spec.OIDC.UsernamePrefix = tc.usernamePrefix
			b.Spec.OIDC.GroupsPrefix = tc.groupsPrefix
			b.Spec.Impersonation = tc.impersonation

			err := shared.k8sClient.Create(ctx, b)
			if tc.wantReject {
				if err == nil {
					_ = shared.k8sClient.Delete(context.Background(), b)
					t.Fatalf("Create accepted an invalid Backend (%s); want CEL rejection", tc.name)
				}
				return
			}
			if err != nil {
				t.Fatalf("Create rejected a valid Backend (%s): %v", tc.name, err)
			}
			t.Cleanup(func() { _ = shared.k8sClient.Delete(context.Background(), b) })
			got := getBackend(ctx, t, client.ObjectKeyFromObject(b))
			if got.Spec.RequirePrefix != tc.requirePrefix {
				t.Errorf("requirePrefix = %v, want %v after round-trip", got.Spec.RequirePrefix, tc.requirePrefix)
			}
		})
	}
}

// TestReconcileIdentityOptionsApplied asserts a Backend setting
// spec.oidc.requireEmailVerified, lowercaseUsername, lowercaseGroups and
// spec.requirePrefix becomes Ready and that its Store entry's Authenticator
// applies them: names are lowercased before the prefix, and an unverified
// email is denied.
func TestReconcileIdentityOptionsApplied(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	verifier := &claimsVerifier{claims: map[string]any{
		"email":          "Alice@Example.com",
		"email_verified": true,
		"groups":         []any{"Dev", "ops"},
	}}
	discover := func(context.Context, string, string, []byte) (authenticator.TokenVerifier, error) {
		return verifier, nil
	}
	r, store, _ := newReconciler(discover)

	b := makeBackend(ns, "backend-identity", "api-identity.example.test")
	b.Spec.OIDC.UsernameClaim = "email"
	b.Spec.OIDC.UsernamePrefix = "oidc:"
	b.Spec.OIDC.GroupsPrefix = "oidc:"
	b.Spec.OIDC.RequireEmailVerified = true
	b.Spec.OIDC.LowercaseUsername = true
	b.Spec.OIDC.LowercaseGroups = true
	b.Spec.RequirePrefix = true
	key := createBackend(ctx, t, b)

	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if status := condStatus(getBackend(ctx, t, key), ConditionReady); status != metav1.ConditionTrue {
		t.Fatalf("Ready = %q, want True", status)
	}

	entry, ok := store.Get("api-identity.example.test")
	if !ok {
		t.Fatalf("store missing entry for host api-identity.example.test")
	}
	if !entry.Authenticator.RequirePrefix() {
		t.Errorf("Authenticator.RequirePrefix() = false, want true")
	}
	id, err := entry.Authenticator.Authenticate(ctx, "raw-token")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if id.Username != "oidc:alice@example.com" {
		t.Errorf("username = %q, want oidc:alice@example.com", id.Username)
	}
	if want := []string{"oidc:dev", "oidc:ops"}; !reflect.DeepEqual(id.Groups, want) {
		t.Errorf("groups = %v, want %v", id.Groups, want)
	}

	verifier.claims["email_verified"] = false
	if id, err := entry.Authenticator.Authenticate(ctx, "raw-token"); err == nil {
		t.Errorf("Authenticate with email_verified=false = %+v, want an error", id)
	}
}

// TestValidateRequirePrefix covers the reconciler's own check of
// spec.requirePrefix, which rejects (Accepted=False) a spec that bypassed the
// CRD's CEL rules.
func TestValidateRequirePrefix(t *testing.T) {
	valid := func() authenticatorv1alpha1.BackendSpec {
		return authenticatorv1alpha1.BackendSpec{
			RequirePrefix: true,
			OIDC: authenticatorv1alpha1.OIDCConfig{
				UsernamePrefix: "oidc:",
				GroupsPrefix:   "oidc:",
			},
		}
	}
	tests := []struct {
		name    string
		mutate  func(*authenticatorv1alpha1.BackendSpec)
		wantErr bool
	}{
		{name: "valid", mutate: func(*authenticatorv1alpha1.BackendSpec) {}},
		{name: "not required", mutate: func(s *authenticatorv1alpha1.BackendSpec) {
			*s = authenticatorv1alpha1.BackendSpec{Impersonation: &authenticatorv1alpha1.ImpersonationConfig{}}
		}},
		{name: "no username prefix", mutate: func(s *authenticatorv1alpha1.BackendSpec) { s.OIDC.UsernamePrefix = "" }, wantErr: true},
		{name: "no groups prefix", mutate: func(s *authenticatorv1alpha1.BackendSpec) { s.OIDC.GroupsPrefix = "" }, wantErr: true},
		{name: "username prefix without colon", mutate: func(s *authenticatorv1alpha1.BackendSpec) { s.OIDC.UsernamePrefix = "s" }, wantErr: true},
		{name: "groups prefix without colon", mutate: func(s *authenticatorv1alpha1.BackendSpec) { s.OIDC.GroupsPrefix = "oidc" }, wantErr: true},
		{name: "username prefix system", mutate: func(s *authenticatorv1alpha1.BackendSpec) { s.OIDC.UsernamePrefix = "system:" }, wantErr: true},
		{name: "groups prefix system serviceaccount", mutate: func(s *authenticatorv1alpha1.BackendSpec) {
			s.OIDC.GroupsPrefix = "system:serviceaccount:kube-system:"
		}, wantErr: true},
		{name: "CEL expression", mutate: func(s *authenticatorv1alpha1.BackendSpec) {
			s.GroupMapping.CELExpression = `claims["groups"]`
		}, wantErr: true},
		{name: "impersonation", mutate: func(s *authenticatorv1alpha1.BackendSpec) {
			s.Impersonation = &authenticatorv1alpha1.ImpersonationConfig{}
		}, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spec := valid()
			tc.mutate(&spec)
			err := validateRequirePrefix(&spec)
			if gotErr := err != nil; gotErr != tc.wantErr {
				t.Errorf("validateRequirePrefix error = %v, want error %v", err, tc.wantErr)
			}
		})
	}
}

// TestBackendRequiredClaimsCRD asserts the CRD admits spec.oidc.requiredClaims
// and refuses a claim named twice, an empty value list and a duplicate value.
func TestBackendRequiredClaimsCRD(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	bad := map[string][]authenticatorv1alpha1.RequiredClaim{
		"dup-claim": {
			{Claim: "holos_purpose", Values: []string{"a"}},
			{Claim: "holos_purpose", Values: []string{"b"}},
		},
		"no-values":  {{Claim: "holos_purpose"}},
		"dup-value":  {{Claim: "holos_purpose", Values: []string{"a", "a"}}},
		"empty-name": {{Claim: "", Values: []string{"a"}}},
	}
	for name, rules := range bad {
		b := makeBackend(ns, "required-"+name, "api-required-"+name+".example.test")
		b.Spec.OIDC.RequiredClaims = rules
		if err := shared.k8sClient.Create(ctx, b); err == nil {
			_ = shared.k8sClient.Delete(context.Background(), b)
			t.Errorf("Create accepted spec.oidc.requiredClaims %s: %+v", name, rules)
		}
	}

	ok := makeBackend(ns, "required-ok", "api-required-ok.example.test")
	ok.Spec.OIDC.RequiredClaims = []authenticatorv1alpha1.RequiredClaim{
		{Claim: "holos_purpose", Values: []string{"contract-write", "contract-delete"}},
	}
	key := createBackend(ctx, t, ok)
	got := getBackend(ctx, t, key)
	if !reflect.DeepEqual(got.Spec.OIDC.RequiredClaims, ok.Spec.OIDC.RequiredClaims) {
		t.Errorf("requiredClaims = %+v after round-trip, want %+v", got.Spec.OIDC.RequiredClaims, ok.Spec.OIDC.RequiredClaims)
	}
}

// TestReconcileRequiredClaimsApplied asserts the reconciler hands
// spec.oidc.requiredClaims and a domain-qualified extra key to the
// Authenticator it stores: a token of an accepted purpose authenticates with
// the extra, and a token of another purpose is refused with its reason.
func TestReconcileRequiredClaimsApplied(t *testing.T) {
	ctx := context.Background()
	ns := makeNamespace(ctx, t)

	verifier := &claimsVerifier{claims: map[string]any{
		"email":          "alice@example.com",
		"email_verified": true,
		"holos_purpose":  "contract-write",
		"holos_project":  "checkout",
	}}
	discover := func(context.Context, string, string, []byte) (authenticator.TokenVerifier, error) {
		return verifier, nil
	}
	r, store, _ := newReconciler(discover)

	b := makeBackend(ns, "backend-required", "api-required.example.test")
	b.Spec.OIDC.UsernameClaim = "email"
	b.Spec.OIDC.RequireEmailVerified = true
	b.Spec.OIDC.RequiredClaims = []authenticatorv1alpha1.RequiredClaim{
		{Claim: "holos_purpose", Values: []string{"contract-write", "contract-delete"}},
	}
	b.Spec.OIDC.Extra = []authenticatorv1alpha1.ExtraMapping{{Key: "delegated.holos.run/project", ValueClaim: "holos_project"}}
	key := createBackend(ctx, t, b)

	if _, err := reconcile(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if status := condStatus(getBackend(ctx, t, key), ConditionReady); status != metav1.ConditionTrue {
		t.Fatalf("Ready = %q, want True", status)
	}
	entry, ok := store.Get("api-required.example.test")
	if !ok {
		t.Fatalf("store missing entry for host api-required.example.test")
	}
	id, err := entry.Authenticator.Authenticate(ctx, "raw-token")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if got := id.Extra["delegated.holos.run/project"]; got != "checkout" {
		t.Errorf("extra delegated.holos.run/project = %q, want checkout", got)
	}

	verifier.claims["holos_purpose"] = "first-write"
	_, err = entry.Authenticator.Authenticate(ctx, "raw-token")
	if got := authenticator.RefusalReason(err); err == nil || got != authenticator.ReasonRequiredClaim {
		t.Errorf("Authenticate with another purpose = %v (reason %q), want a %q refusal", err, got, authenticator.ReasonRequiredClaim)
	}
}
