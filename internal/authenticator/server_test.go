package authenticator

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/go-logr/logr"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	authenticatorv1alpha1 "go.holos.run/authenticator/api/authenticator/v1alpha1"
)

const testNamespace = "holos-authenticator"

// newTestAuthenticator builds an Authenticator whose verifier is a fake returning
// the given claims (so no live issuer is needed) and whose group mapping is the
// default groups-claim mapping. usernameClaim selects the username claim.
func newTestAuthenticator(t *testing.T, claims map[string]any, usernameClaim string) *Authenticator {
	t.Helper()
	mapper, err := NewGroupMapper(DefaultGroupExpression("groups"))
	if err != nil {
		t.Fatalf("NewGroupMapper: %v", err)
	}
	return NewAuthenticator(&fakeVerifier{claims: claims}, mapper, Options{UsernameClaim: usernameClaim})
}

// newFailingAuthenticator builds an Authenticator whose verifier always fails,
// modeling an invalid/expired/wrong-audience token.
func newFailingAuthenticator(t *testing.T) *Authenticator {
	t.Helper()
	mapper, err := NewGroupMapper(DefaultGroupExpression("groups"))
	if err != nil {
		t.Fatalf("NewGroupMapper: %v", err)
	}
	return NewAuthenticator(&fakeVerifier{err: fmt.Errorf("token expired")}, mapper, Options{UsernameClaim: "sub"})
}

// secretReader returns a non-caching client.Reader backed by the given objects,
// modeling the manager's APIReader for credential Secret resolution.
func secretReader(t *testing.T, objs ...client.Object) client.Reader {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatalf("add scheme: %v", err)
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
}

// credentialSecret builds the impersonator credential Secret in the authorizer's
// namespace with the given token under the conventional "token" key.
func credentialSecret(name, token string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace},
		Data:       map[string][]byte{credentialKeyToken: []byte(token)},
	}
}

// fakeMintClient is a minimal client.Client whose token sub-resource Create either
// populates the TokenRequest status with a fixed token (modeling a successful
// TokenRequest mint) or returns err (modeling a mint failure), without a live API
// server. Only SubResource("token").Create is exercised by the SA-path Check
// tests; every other method panics so an unexpected call is caught loudly.
type fakeMintClient struct {
	client.Client
	token string
	err   error
}

func (c *fakeMintClient) SubResource(string) client.SubResourceClient {
	return &fakeMintSubResource{parent: c}
}

type fakeMintSubResource struct {
	client.SubResourceClient
	parent *fakeMintClient
}

func (s *fakeMintSubResource) Create(_ context.Context, _ client.Object, sub client.Object, _ ...client.SubResourceCreateOption) error {
	if s.parent.err != nil {
		return s.parent.err
	}
	tr, ok := sub.(*authenticationv1.TokenRequest)
	if !ok {
		return fmt.Errorf("fakeMintClient: unexpected sub-resource type %T", sub)
	}
	tr.Status.Token = s.parent.token
	tr.Status.ExpirationTimestamp = metav1.NewTime(time.Now().Add(time.Hour))
	return nil
}

// serveCheck starts srv over an in-memory bufconn listener and returns a connected
// Authorization client. The listener, server, and connection are torn down via
// t.Cleanup.
func serveCheck(t *testing.T, srv *CheckServer) authv3.AuthorizationClient {
	t.Helper()
	const bufSize = 1024 * 1024
	lis := bufconn.Listen(bufSize)

	gsrv := grpc.NewServer()
	authv3.RegisterAuthorizationServer(gsrv, srv)
	go func() {
		if err := gsrv.Serve(lis); err != nil {
			t.Errorf("serve bufconn: %v", err)
		}
	}()
	t.Cleanup(gsrv.Stop)

	dialer := func(context.Context, string) (net.Conn, error) { return lis.Dial() }
	conn, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithContextDialer(dialer),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("dial bufconn: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return authv3.NewAuthorizationClient(conn)
}

// checkRequest builds a CheckRequest with the given Host and request headers.
// Header keys are lowercased to match how Envoy presents them in the ext_authz
// Headers map.
func checkRequest(host string, headers map[string]string) *authv3.CheckRequest {
	return &authv3.CheckRequest{
		Attributes: &authv3.AttributeContext{
			Request: &authv3.AttributeContext_Request{
				Http: &authv3.AttributeContext_HttpRequest{
					Host:    host,
					Headers: headers,
				},
			},
		},
	}
}

// TestCheckAllowSetsImpersonationHeaders is the happy path: a known host, a valid
// token, and a resolvable credential. It asserts the OK response sets
// Impersonate-User (overwrite), a single pipe-joined groups header (overwrite,
// default x-impersonate-groups), and the impersonator token as
// Authorization (overwrite, which replaces the caller's token in place — so
// HeadersToRemove is empty).
func TestCheckAllowSetsImpersonationHeaders(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:                 host,
		Authenticator:        newTestAuthenticator(t, map[string]any{"sub": "alice", "groups": []any{"dev", "ops"}}, "sub"),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
	})
	reader := secretReader(t, credentialSecret("creds", "impersonator-token"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{
		"authorization": "Bearer caller-token",
	}))

	if got, want := codes.Code(resp.GetStatus().GetCode()), codes.OK; got != want {
		t.Fatalf("status code = %v, want %v", got, want)
	}
	ok := resp.GetOkResponse()
	if ok == nil {
		t.Fatalf("expected an OkResponse, got %T", resp.GetHttpResponse())
	}

	// Exact header-option set: Impersonate-User overwrite, the pipe-joined groups
	// header (overwrite, default name), Authorization overwrite with the impersonator
	// token.
	want := []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "alice"),
		overwriteHeader(defaultGroupsHeader, "dev|ops"),
		overwriteHeader(headerAuthorization, "Bearer impersonator-token"),
	}
	assertHeaderOptions(t, ok.GetHeaders(), want)

	// The caller's original Authorization is replaced in place by the overwrite
	// above, so nothing is listed in headers_to_remove — listing it there would
	// risk removing the impersonator token on the undocumented apply-order path
	// where removals run after sets.
	if got := ok.GetHeadersToRemove(); len(got) != 0 {
		t.Errorf("headers_to_remove = %v, want empty", got)
	}
}

// TestCheckAllowNoGroups asserts a valid token with no groups claim still allows
// and emits no Impersonate-Group headers (empty groups are not an error).
func TestCheckAllowNoGroups(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:                 host,
		Authenticator:        newTestAuthenticator(t, map[string]any{"sub": "bob"}, "sub"),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
	})
	reader := secretReader(t, credentialSecret("creds", "imp"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer t"}))
	if got, want := codes.Code(resp.GetStatus().GetCode()), codes.OK; got != want {
		t.Fatalf("status code = %v, want %v", got, want)
	}
	want := []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "bob"),
		overwriteHeader(headerAuthorization, "Bearer imp"),
	}
	assertHeaderOptions(t, resp.GetOkResponse().GetHeaders(), want)
}

// TestCheckAllowSetsUIDAndExtraHeaders is the end-to-end happy path for the UID and
// extra mappings: a backend configured with a UID claim and an extra
// mapping returns Impersonate-Uid and Impersonate-Extra-<key> alongside the username,
// groups, and impersonator Authorization. The username is read from email, the UID
// from sub (a stable identifier), and the extra carries email.
func TestCheckAllowSetsUIDAndExtraHeaders(t *testing.T) {
	const host = "api.example.com"
	mapper, err := NewGroupMapper(DefaultGroupExpression("groups"))
	if err != nil {
		t.Fatalf("NewGroupMapper: %v", err)
	}
	claims := map[string]any{
		"sub":    "uid-123",
		"email":  "alice@example.com",
		"groups": []any{"dev"},
	}
	auth := NewAuthenticator(&fakeVerifier{claims: claims}, mapper, Options{
		UsernameClaim: "email",
		UIDClaim:      "sub",
		Extra:         []authenticatorv1alpha1.ExtraMapping{{Key: "email", ValueClaim: "email"}},
	})

	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:                 host,
		Authenticator:        auth,
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
	})
	reader := secretReader(t, credentialSecret("creds", "impersonator-token"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer caller-token"}))
	if got, want := codes.Code(resp.GetStatus().GetCode()), codes.OK; got != want {
		t.Fatalf("status code = %v, want %v", got, want)
	}
	assertHeaderOptions(t, resp.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "alice@example.com"),
		overwriteHeader(headerImpersonateUID, "uid-123"),
		overwriteHeader(defaultGroupsHeader, "dev"),
		overwriteHeader(headerImpersonateExtraPrefix+"email", "alice@example.com"),
		overwriteHeader(headerAuthorization, "Bearer impersonator-token"),
	})
}

// TestOkResponseGroupsHeaderIsJoinedOverwrite pins the groups-header fix: the mapped
// groups are emitted as a SINGLE separator-joined value under the configured
// groups header, with the OVERWRITE (set) action and no append bool — never as
// repeated Impersonate-Group append options. An append header is dropped by Envoy's
// ext_authz path when the request does not already carry it (the inbound request
// never carries Impersonate-Group), so a set into a distinct header is what
// survives to the paired Lua split filter.
func TestOkResponseGroupsHeaderIsJoinedOverwrite(t *testing.T) {
	s := &CheckServer{groupsHeader: "x-custom-groups", log: logr.Discard()}
	resp := s.okResponse(&Identity{Username: "alice", Groups: []string{"dev", "ops"}}, DefaultGroupsSeparator, "tok")

	assertHeaderOptions(t, resp.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "alice"),
		overwriteHeader("x-custom-groups", "dev|ops"),
		overwriteHeader(headerAuthorization, "Bearer tok"),
	})

	// The groups header must use the overwrite/set action with no append bool, so
	// Envoy adds it unconditionally (setCopy) rather than dropping it (the append
	// path applies only when the header already exists).
	groups := resp.GetOkResponse().GetHeaders()[1]
	if got, want := groups.GetAppendAction(), corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD; got != want {
		t.Errorf("groups header append action = %v, want %v", got, want)
	}
	if got := groups.GetAppend().GetValue(); got != false { //nolint:staticcheck // SA1019: ext_authz reads the deprecated append bool
		t.Errorf("groups header append bool = %v, want false (set, not append)", got)
	}
}

// TestOkResponseGroupsHeaderDefaultName asserts a CheckServer with no configured
// groups header falls back to the default x-impersonate-groups name (AC #2).
func TestOkResponseGroupsHeaderDefaultName(t *testing.T) {
	s := &CheckServer{log: logr.Discard()}
	resp := s.okResponse(&Identity{Username: "alice", Groups: []string{"dev"}}, DefaultGroupsSeparator, "tok")
	assertHeaderOptions(t, resp.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "alice"),
		overwriteHeader("x-impersonate-groups", "dev"),
		overwriteHeader(headerAuthorization, "Bearer tok"),
	})
}

// TestOkResponseSetsUIDAndExtraHeaders asserts the OK response sets Impersonate-Uid
// (when a UID is resolved) and one Impersonate-Extra-<key> header per extra mapping,
// both single-valued overwrite/set headers like Impersonate-User. The full
// header-option slice is asserted in order: user, uid, groups, the extra headers in
// lexical key order, then Authorization.
func TestOkResponseSetsUIDAndExtraHeaders(t *testing.T) {
	s := &CheckServer{log: logr.Discard()}
	resp := s.okResponse(&Identity{
		Username: "alice@example.com",
		UID:      "uid-123",
		Groups:   []string{"dev", "ops"},
		// Deliberately out of lexical order to prove the emission is sorted.
		Extra: map[string]string{"tenant": "acme", "email": "alice@example.com"},
	}, DefaultGroupsSeparator, "tok")

	assertHeaderOptions(t, resp.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "alice@example.com"),
		overwriteHeader(headerImpersonateUID, "uid-123"),
		overwriteHeader(defaultGroupsHeader, "dev|ops"),
		overwriteHeader(headerImpersonateExtraPrefix+"email", "alice@example.com"),
		overwriteHeader(headerImpersonateExtraPrefix+"tenant", "acme"),
		overwriteHeader(headerAuthorization, "Bearer tok"),
	})

	// The UID header uses the overwrite/set action (no append bool) so Envoy adds it
	// unconditionally, exactly like Impersonate-User — single-valued, no Lua split.
	uid := resp.GetOkResponse().GetHeaders()[1]
	if got, want := uid.GetAppendAction(), corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD; got != want {
		t.Errorf("uid header append action = %v, want %v", got, want)
	}
	if got := uid.GetAppend().GetValue(); got != false { //nolint:staticcheck // SA1019: ext_authz reads the deprecated append bool
		t.Errorf("uid header append bool = %v, want false (set, not append)", got)
	}
}

// TestOkResponseOmitsUIDAndExtraWhenUnset asserts a backend with no UID claim and no
// extra mappings emits neither Impersonate-Uid nor any Impersonate-Extra-* header —
// the backward-compatible default (only user, groups, Authorization).
func TestOkResponseOmitsUIDAndExtraWhenUnset(t *testing.T) {
	s := &CheckServer{log: logr.Discard()}
	resp := s.okResponse(&Identity{Username: "alice", Groups: []string{"dev"}}, DefaultGroupsSeparator, "tok")
	assertHeaderOptions(t, resp.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "alice"),
		overwriteHeader(defaultGroupsHeader, "dev"),
		overwriteHeader(headerAuthorization, "Bearer tok"),
	})
}

// TestExtraHeaderName asserts a '/' in an extra key is written as %2F in the
// header name, which the API server percent-unescapes back to '/', and that a key
// without one is emitted verbatim.
func TestExtraHeaderName(t *testing.T) {
	for key, want := range map[string]string{
		"email":                          "Impersonate-Extra-email",
		"delegated.holos.run/project":    "Impersonate-Extra-delegated.holos.run%2Fproject",
		"delegated.holos.run/request-id": "Impersonate-Extra-delegated.holos.run%2Frequest-id",
		"a/b/c":                          "Impersonate-Extra-a%2Fb%2Fc",
	} {
		if got := extraHeaderName(key); got != want {
			t.Errorf("extraHeaderName(%q) = %q, want %q", key, got, want)
		}
		unescaped, err := url.PathUnescape(strings.TrimPrefix(strings.ToLower(extraHeaderName(key)), "impersonate-extra-"))
		if err != nil || unescaped != key {
			t.Errorf("the API server would read %q as %q (%v), want %q", extraHeaderName(key), unescaped, err, key)
		}
	}
}

// TestValidateExtraKey asserts the extra-key validation the reconciler uses: a
// canonical (lowercase, no '%') HTTP header token passes, with '/' allowed for a
// domain-qualified key, and an empty key, an uppercase key, a key containing '%',
// or one with other non-token characters (space, colon) is rejected — so the emitted Impersonate-Extra-<key> header
// round-trips to the same extra key after the API server lowercases and
// percent-unescapes the suffix (and the case-sensitive listMapKey uniqueness stays
// aligned with the API server's lowercased keys).
func TestValidateExtraKey(t *testing.T) {
	valid := []string{"email", "example.com-email", "tenant_id", "scopes.v1", "example.com/email"}
	for _, in := range valid {
		t.Run("valid/"+in, func(t *testing.T) {
			if err := ValidateExtraKey(in); err != nil {
				t.Errorf("ValidateExtraKey(%q) returned error: %v", in, err)
			}
		})
	}
	invalid := map[string]string{
		"empty":     "",
		"uppercase": "Email",       // API server lowercases — would not round-trip
		"percent":   "tenant%2fid", // API server percent-unescapes — would decode to a different key
		"space":     "ex ample",
		"colon":     "ex:ample",
	}
	for name, in := range invalid {
		t.Run("invalid/"+name, func(t *testing.T) {
			if err := ValidateExtraKey(in); err == nil {
				t.Errorf("ValidateExtraKey(%q) = nil, want an error", in)
			}
		})
	}
}

// TestValidateGroupsHeader asserts the --impersonate-groups-header validation: valid names are canonicalized to lowercase, and an empty name, a name
// with non-token characters, the Authorization header, or any Impersonate-* header
// is rejected — the misconfigurations that would break the authorizer's security
// model.
func TestValidateGroupsHeader(t *testing.T) {
	valid := map[string]string{
		"default":           "x-impersonate-groups",
		"uppercase":         "X-Impersonate-Groups",
		"mixed-case canon":  "X-Custom-Groups",
		"token punctuation": "x-groups_v1.0",
	}
	for name, in := range valid {
		t.Run("valid/"+name, func(t *testing.T) {
			got, err := ValidateGroupsHeader(in)
			if err != nil {
				t.Fatalf("ValidateGroupsHeader(%q) returned error: %v", in, err)
			}
			if want := strings.ToLower(in); got != want {
				t.Errorf("ValidateGroupsHeader(%q) = %q, want %q (canonical lowercase)", in, got, want)
			}
		})
	}

	invalid := map[string]string{
		"empty":              "",
		"space":              "x impersonate groups",
		"colon":              "x:groups",
		"authorization":      "Authorization",
		"impersonate-group":  "Impersonate-Group",
		"impersonate-prefix": "Impersonate-Extra-scopes",
	}
	for name, in := range invalid {
		t.Run("invalid/"+name, func(t *testing.T) {
			if got, err := ValidateGroupsHeader(in); err == nil {
				t.Errorf("ValidateGroupsHeader(%q) = %q, nil; want an error", in, got)
			}
		})
	}
}

// TestCheckDeniesUnsafeGroup asserts a request whose mapped groups include a value
// that is unsafe under the separator-joined groups encoding is denied fail-closed
// (HTTP 403). Groups are returned as a single separator-joined groups header
// (default "|") which the paired Lua filter splits back on the separator and trims
// of surrounding whitespace; a value holding the separator ("dev|system:masters")
// would fan out into multiple impersonated groups, and surrounding whitespace
// (" system:masters") would be trimmed into the bare group — both must be
// rejected, not impersonated.
func TestCheckDeniesUnsafeGroup(t *testing.T) {
	const host = "api.example.com"
	cases := map[string][]any{
		"pipe":            {"dev|system:masters", "ops"},
		"leading-space":   {" system:masters", "ops"},
		"trailing-space":  {"system:masters ", "ops"},
		"leading-tab":     {"\tsystem:masters", "ops"},
		"whitespace-only": {"  ", "ops"},
	}
	for name, groups := range cases {
		t.Run(name, func(t *testing.T) {
			store := NewStore()
			store.Set(testNamespace+"/backend", &Entry{
				Host:                 host,
				Authenticator:        newTestAuthenticator(t, map[string]any{"sub": "alice", "groups": groups}, "sub"),
				CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
			})
			reader := secretReader(t, credentialSecret("creds", "imp"))
			client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

			resp := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer good"}))
			assertDenied(t, resp, typev3.StatusCode_Forbidden)
		})
	}
}

// TestCheckDefaultGroupsSeparatorAllowsCommaBearingGroup asserts the default
// vertical-pipe separator carries a group whose name legitimately contains a
// comma — the LDAP/AD-style DN "cn=bob,o=example" — without the unsafe-group
// guard denying it: the groups are joined on "|", so the paired Lua split filter
// (splitting on "|") cannot fan the DN into multiple groups. This is the reason
// the default is a pipe rather than a comma.
func TestCheckDefaultGroupsSeparatorAllowsCommaBearingGroup(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:                 host,
		Authenticator:        newTestAuthenticator(t, map[string]any{"sub": "alice", "groups": []any{"cn=bob,o=example", "ops"}}, "sub"),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
	})
	reader := secretReader(t, credentialSecret("creds", "impersonator-token"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{
		"authorization": "Bearer caller-token",
	}))
	if got, want := codes.Code(resp.GetStatus().GetCode()), codes.OK; got != want {
		t.Fatalf("status code = %v, want %v", got, want)
	}
	assertHeaderOptions(t, resp.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "alice"),
		overwriteHeader(defaultGroupsHeader, "cn=bob,o=example|ops"),
		overwriteHeader(headerAuthorization, "Bearer impersonator-token"),
	})
}

// TestCheckCustomGroupsSeparator asserts the guard and the join both follow a
// configured non-default separator: with Entry.GroupsSeparator ",", groups are
// joined on the comma, and a mapped group containing a comma (safe under the
// default pipe) is denied fail-closed instead — the guard, the join, and the
// split filter are a matched set keyed on the active separator.
func TestCheckCustomGroupsSeparator(t *testing.T) {
	const host = "api.example.com"
	newEntry := func(groups []any) *Entry {
		return &Entry{
			Host:                 host,
			Authenticator:        newTestAuthenticator(t, map[string]any{"sub": "alice", "groups": groups}, "sub"),
			CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
			GroupsSeparator:      ",",
		}
	}

	t.Run("joins-on-comma", func(t *testing.T) {
		store := NewStore()
		store.Set(testNamespace+"/backend", newEntry([]any{"dev", "ops"}))
		reader := secretReader(t, credentialSecret("creds", "impersonator-token"))
		client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

		resp := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer good"}))
		if got, want := codes.Code(resp.GetStatus().GetCode()), codes.OK; got != want {
			t.Fatalf("status code = %v, want %v", got, want)
		}
		assertHeaderOptions(t, resp.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
			overwriteHeader(headerImpersonateUser, "alice"),
			overwriteHeader(defaultGroupsHeader, "dev,ops"),
			overwriteHeader(headerAuthorization, "Bearer impersonator-token"),
		})
	})

	t.Run("denies-separator-bearing-group", func(t *testing.T) {
		store := NewStore()
		store.Set(testNamespace+"/backend", newEntry([]any{"cn=bob,o=example"}))
		reader := secretReader(t, credentialSecret("creds", "imp"))
		client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

		resp := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer good"}))
		assertDenied(t, resp, typev3.StatusCode_Forbidden)
	})
}

// TestValidateGroupsSeparator asserts the separator validation the reconciler
// uses: any single printable, non-space ASCII character passes (comma and the
// conventional vertical pipe included), while an empty value, a multi-character
// value, whitespace, a control byte, and a non-ASCII character are rejected.
func TestValidateGroupsSeparator(t *testing.T) {
	for _, in := range []string{",", "|", ";", "~", "!"} {
		t.Run("valid/"+in, func(t *testing.T) {
			if err := ValidateGroupsSeparator(in); err != nil {
				t.Errorf("ValidateGroupsSeparator(%q) returned error: %v", in, err)
			}
		})
	}
	invalid := map[string]string{
		"empty":       "",
		"multi-char":  "||",
		"space":       " ",
		"tab":         "\t",
		"control":     "\x00",
		"non-ascii":   "•",
		"del":         "\x7f",
		"trailing-ws": ", ",
	}
	for name, in := range invalid {
		t.Run("invalid/"+name, func(t *testing.T) {
			if err := ValidateGroupsSeparator(in); err == nil {
				t.Errorf("ValidateGroupsSeparator(%q) = nil, want error", in)
			}
		})
	}
}

// TestCheckInboundImpersonationHeaderDenies asserts that on a backend with delegated
// impersonation DISABLED (spec.impersonation nil — the default), a request carrying
// any client-supplied Impersonate-* header is denied fail-closed (HTTP 403), closing
// the header-smuggling / confused-deputy hole: the authorizer injects
// the backend's privileged credential downstream, so a smuggled
// Impersonate-Group: system:masters must never survive to the API server. Each
// impersonation-header variant is rejected, even when an otherwise-valid bearer
// token is present. (When spec.impersonation IS set, an inbound Impersonate-*
// header other than Impersonate-Extra-* switches to delegated mode for an
// authorized actor — see the TestCheckDelegatedMode* cases; the nil-impersonation
// denial here is the backward-compatible default.)
func TestCheckInboundImpersonationHeaderDenies(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:                 host,
		Authenticator:        newTestAuthenticator(t, map[string]any{"sub": "alice"}, "sub"),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
		// Impersonation is nil ⇒ delegated impersonation disabled.
	})
	reader := secretReader(t, credentialSecret("creds", "imp"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	// Envoy lowercases header keys in the ext_authz Headers map.
	smuggled := []string{
		"impersonate-user",
		"impersonate-group",
		"impersonate-uid",
		"impersonate-extra-scopes",
	}
	for _, name := range smuggled {
		t.Run(name, func(t *testing.T) {
			resp := mustCheck(t, client, checkRequest(host, map[string]string{
				"authorization": "Bearer good",
				name:            "system:masters",
			}))
			assertDenied(t, resp, typev3.StatusCode_Forbidden)
		})
	}
}

// TestCheckInboundGroupsHeaderDenies asserts that a request carrying a
// client-supplied copy of the configured groups header (default
// x-impersonate-groups, and a custom name) is denied fail-closed (HTTP 403),
// closing the smuggling vector the Lua reject filter also guards: the
// split Lua turns that header's comma list into Impersonate-Group lines, so a
// client value (e.g. x-impersonate-groups: system:masters) must never survive — and
// a request mapping to zero groups emits no groups header to overwrite it.
func TestCheckInboundGroupsHeaderDenies(t *testing.T) {
	const host = "api.example.com"
	cases := map[string]struct {
		groupsHeader string
		inbound      string
	}{
		"default header": {groupsHeader: "", inbound: "x-impersonate-groups"},
		"custom header":  {groupsHeader: "x-custom-groups", inbound: "x-custom-groups"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			store := NewStore()
			store.Set(testNamespace+"/backend", &Entry{
				Host:                 host,
				Authenticator:        newTestAuthenticator(t, map[string]any{"sub": "alice"}, "sub"),
				CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
			})
			reader := secretReader(t, credentialSecret("creds", "imp"))
			client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, tc.groupsHeader, logr.Discard()))

			resp := mustCheck(t, client, checkRequest(host, map[string]string{
				"authorization": "Bearer good",
				tc.inbound:      "system:masters",
			}))
			assertDenied(t, resp, typev3.StatusCode_Forbidden)
		})
	}
}

// TestCheckUnknownHostDenies asserts an unconfigured host is denied with HTTP 403.
func TestCheckUnknownHostDenies(t *testing.T) {
	client := serveCheck(t, NewCheckServer(NewStore(), secretReader(t), nil, testNamespace, "", logr.Discard()))

	resp := mustCheck(t, client, checkRequest("unknown.example.com", map[string]string{
		"authorization": "Bearer t",
	}))
	assertDenied(t, resp, typev3.StatusCode_Forbidden)
}

// TestRouteHost asserts the Host a request is routed by drops the scheme's
// default port and keeps any other.
func TestRouteHost(t *testing.T) {
	for _, tc := range []struct {
		host, scheme, want string
	}{
		{"k8s.example.com", "https", "k8s.example.com"},
		{"k8s.example.com:443", "https", "k8s.example.com"},
		{"k8s.example.com:443", "", "k8s.example.com"},
		{"k8s.example.com:80", "http", "k8s.example.com"},
		{"k8s.example.com:80", "https", "k8s.example.com:80"},
		{"k8s.example.com:443", "http", "k8s.example.com:443"},
		{"k8s.example.com:6443", "https", "k8s.example.com:6443"},
		{"[2001:db8::1]:443", "https", "[2001:db8::1]"},
		{"[2001:db8::1]", "https", "[2001:db8::1]"},
	} {
		if got := routeHost(tc.host, tc.scheme); got != tc.want {
			t.Errorf("routeHost(%q, %q) = %q, want %q", tc.host, tc.scheme, got, tc.want)
		}
	}
}

// TestCheckDefaultPortRoutesToBackend asserts a request whose Host carries the
// default port, as client-go's in-cluster configuration sends it, routes to the
// Backend for the bare host, and that another port does not.
func TestCheckDefaultPortRoutesToBackend(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:                 host,
		Authenticator:        newTestAuthenticator(t, map[string]any{"sub": "alice"}, "sub"),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
	})
	client := serveCheck(t, NewCheckServer(store, secretReader(t, credentialSecret("creds", "tok")), nil, testNamespace, "", logr.Discard()))

	req := checkRequest(host+":443", map[string]string{"authorization": "Bearer x"})
	req.GetAttributes().GetRequest().GetHttp().Scheme = "https"
	resp := mustCheck(t, client, req)
	if resp.GetOkResponse() == nil {
		t.Fatalf("Host %s:443: want OK, got %v", host, resp)
	}

	req = checkRequest(host+":8443", map[string]string{"authorization": "Bearer x"})
	req.GetAttributes().GetRequest().GetHttp().Scheme = "https"
	assertDenied(t, mustCheck(t, client, req), typev3.StatusCode_Forbidden)
}

// TestCheckMissingTokenDenies asserts a request with no bearer token is denied
// with HTTP 401 and a WWW-Authenticate challenge.
func TestCheckMissingTokenDenies(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:          host,
		Authenticator: newTestAuthenticator(t, map[string]any{"sub": "alice"}, "sub"),
	})
	client := serveCheck(t, NewCheckServer(store, secretReader(t), nil, testNamespace, "", logr.Discard()))

	// No Authorization header at all.
	resp := mustCheck(t, client, checkRequest(host, map[string]string{}))
	denied := assertDenied(t, resp, typev3.StatusCode_Unauthorized)

	want := []*corev3.HeaderValueOption{overwriteHeader(headerWWWAuthenticate, wwwAuthenticateBearer)}
	assertHeaderOptions(t, denied.GetHeaders(), want)
}

// TestCheckNonBearerTokenDenies asserts an Authorization header that is not a
// bearer credential is treated as a missing token (401).
func TestCheckNonBearerTokenDenies(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:          host,
		Authenticator: newTestAuthenticator(t, map[string]any{"sub": "alice"}, "sub"),
	})
	client := serveCheck(t, NewCheckServer(store, secretReader(t), nil, testNamespace, "", logr.Discard()))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{
		"authorization": "Basic dXNlcjpwYXNz",
	}))
	assertDenied(t, resp, typev3.StatusCode_Unauthorized)
}

// TestCheckInvalidTokenDenies asserts a token that fails OIDC verification is
// denied with HTTP 401.
func TestCheckInvalidTokenDenies(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:                 host,
		Authenticator:        newFailingAuthenticator(t),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
	})
	reader := secretReader(t, credentialSecret("creds", "imp"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer bad"}))
	assertDenied(t, resp, typev3.StatusCode_Unauthorized)
}

// TestCheckCredentialReadFailureDenies asserts that when the impersonator
// credential Secret is missing the request is denied fail-closed (HTTP 403),
// never allowed — even though the caller's token is valid.
func TestCheckCredentialReadFailureDenies(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:                 host,
		Authenticator:        newTestAuthenticator(t, map[string]any{"sub": "alice"}, "sub"),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "absent"},
	})
	// Reader has no Secret named "absent".
	client := serveCheck(t, NewCheckServer(store, secretReader(t), nil, testNamespace, "", logr.Discard()))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer good"}))
	assertDenied(t, resp, typev3.StatusCode_Forbidden)
}

// TestCheckMultipleBackendsRouteByHost asserts two backends with distinct hosts,
// OIDC identities, and credentials are served concurrently, each routed by Host.
func TestCheckMultipleBackendsRouteByHost(t *testing.T) {
	store := NewStore()
	store.Set(testNamespace+"/a", &Entry{
		Host:                 "a.example.com",
		Authenticator:        newTestAuthenticator(t, map[string]any{"sub": "alice", "groups": []any{"team-a"}}, "sub"),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds-a"},
	})
	store.Set(testNamespace+"/b", &Entry{
		Host:                 "b.example.com",
		Authenticator:        newTestAuthenticator(t, map[string]any{"sub": "bob", "groups": []any{"team-b"}}, "sub"),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds-b"},
	})
	reader := secretReader(t, credentialSecret("creds-a", "tok-a"), credentialSecret("creds-b", "tok-b"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	respA := mustCheck(t, client, checkRequest("a.example.com", map[string]string{"authorization": "Bearer x"}))
	assertHeaderOptions(t, respA.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "alice"),
		overwriteHeader(defaultGroupsHeader, "team-a"),
		overwriteHeader(headerAuthorization, "Bearer tok-a"),
	})

	respB := mustCheck(t, client, checkRequest("b.example.com", map[string]string{"authorization": "Bearer y"}))
	assertHeaderOptions(t, respB.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "bob"),
		overwriteHeader(defaultGroupsHeader, "team-b"),
		overwriteHeader(headerAuthorization, "Bearer tok-b"),
	})
}

// TestCheckCustomTokenKey asserts the credential Secret's token can be read from a
// non-default key named by spec.credentialsSecretRef.Key.
func TestCheckCustomTokenKey(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:                 host,
		Authenticator:        newTestAuthenticator(t, map[string]any{"sub": "alice"}, "sub"),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds", Key: "sa-token"},
	})
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "creds", Namespace: testNamespace},
		Data:       map[string][]byte{"sa-token": []byte("custom-key-token")},
	}
	client := serveCheck(t, NewCheckServer(store, secretReader(t, secret), nil, testNamespace, "", logr.Discard()))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer x"}))
	assertHeaderOptions(t, resp.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "alice"),
		overwriteHeader(headerAuthorization, "Bearer custom-key-token"),
	})
}

// TestCheckServiceAccountSourceMintsToken asserts that when a backend's Entry
// carries a ServiceAccountRef, the Check path resolves its impersonator credential
// by minting a token via the TokenManager (the serviceAccountRef source) rather
// than reading a credential Secret. The minted token is what is forwarded as the
// upstream Authorization.
func TestCheckServiceAccountSourceMintsToken(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:              host,
		Authenticator:     newTestAuthenticator(t, map[string]any{"sub": "alice", "groups": []any{"dev"}}, "sub"),
		ServiceAccountRef: &authenticatorv1alpha1.ServiceAccountReference{Name: "impersonator", ExpirationSeconds: ptrInt64(3600)},
	})

	// A reader with NO Secret proves the SA path is taken: a Secret read would fail.
	srv := &CheckServer{
		store:        store,
		reader:       secretReader(t),
		tokenManager: NewTokenManager(&fakeMintClient{token: "minted-sa-token"}, testNamespace),
		namespace:    testNamespace,
		log:          logr.Discard(),
	}
	client := serveCheck(t, srv)

	resp := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer caller"}))
	if got, want := codes.Code(resp.GetStatus().GetCode()), codes.OK; got != want {
		t.Fatalf("status code = %v, want %v", got, want)
	}
	assertHeaderOptions(t, resp.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "alice"),
		overwriteHeader(defaultGroupsHeader, "dev"),
		overwriteHeader(headerAuthorization, "Bearer minted-sa-token"),
	})
}

// TestCheckServiceAccountPreferredOverSecret asserts that if an Entry somehow
// carries BOTH a ServiceAccountRef and a CredentialsSecretRef (the CRD CEL rule
// rejects this, but the Check path defends it at runtime), the ServiceAccount
// source wins deterministically — the minted token is forwarded, not the Secret's.
func TestCheckServiceAccountPreferredOverSecret(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:                 host,
		Authenticator:        newTestAuthenticator(t, map[string]any{"sub": "alice"}, "sub"),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
		ServiceAccountRef:    &authenticatorv1alpha1.ServiceAccountReference{Name: "impersonator", ExpirationSeconds: ptrInt64(3600)},
	})
	reader := secretReader(t, credentialSecret("creds", "secret-token"))
	srv := &CheckServer{
		store:        store,
		reader:       reader,
		tokenManager: NewTokenManager(&fakeMintClient{token: "minted-sa-token"}, testNamespace),
		namespace:    testNamespace,
		log:          logr.Discard(),
	}
	client := serveCheck(t, srv)

	resp := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer caller"}))
	assertHeaderOptions(t, resp.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "alice"),
		overwriteHeader(headerAuthorization, "Bearer minted-sa-token"),
	})
}

// TestCheckServiceAccountMintFailureDenies asserts a TokenRequest mint failure on
// the serviceAccountRef path denies fail-closed (HTTP 403), exactly as a missing
// credential Secret does — the caller is authenticated but the authorizer cannot
// mint the impersonator credential.
func TestCheckServiceAccountMintFailureDenies(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:              host,
		Authenticator:     newTestAuthenticator(t, map[string]any{"sub": "alice"}, "sub"),
		ServiceAccountRef: &authenticatorv1alpha1.ServiceAccountReference{Name: "impersonator", ExpirationSeconds: ptrInt64(3600)},
	})
	srv := &CheckServer{
		store:        store,
		reader:       secretReader(t),
		tokenManager: NewTokenManager(&fakeMintClient{err: fmt.Errorf("forbidden")}, testNamespace),
		namespace:    testNamespace,
		log:          logr.Discard(),
	}
	client := serveCheck(t, srv)

	resp := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer caller"}))
	assertDenied(t, resp, typev3.StatusCode_Forbidden)
}

// TestCheckServiceAccountNoTokenManagerDenies asserts that a ServiceAccount-backed
// backend served by a CheckServer with no TokenManager (no writable client wired)
// denies fail-closed rather than panicking — the resolveCredential nil-manager
// guard.
func TestCheckServiceAccountNoTokenManagerDenies(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:              host,
		Authenticator:     newTestAuthenticator(t, map[string]any{"sub": "alice"}, "sub"),
		ServiceAccountRef: &authenticatorv1alpha1.ServiceAccountReference{Name: "impersonator", ExpirationSeconds: ptrInt64(3600)},
	})
	// nil writer ⇒ no TokenManager.
	client := serveCheck(t, NewCheckServer(store, secretReader(t), nil, testNamespace, "", logr.Discard()))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer caller"}))
	assertDenied(t, resp, typev3.StatusCode_Forbidden)
}

// ptrInt64 returns a pointer to v, for the ServiceAccountReference.ExpirationSeconds
// pointer field in test fixtures.
func ptrInt64(v int64) *int64 { return &v }

// newImpersonationAuthenticator builds an Authenticator whose verifier returns the
// given claims, mapping the "groups" claim to Kubernetes groups (self mode) and
// carrying the given impersonation extra mappings for delegated-mode resolution —
// the delegated-impersonation fixtures need both the actor's groups (to gate
// authz) and its impersonationExtra (stamped into actor headers).
func newImpersonationAuthenticator(t *testing.T, claims map[string]any, usernameClaim string, impersonationExtra []authenticatorv1alpha1.ExtraMapping) *Authenticator {
	t.Helper()
	return newExtraAuthenticator(t, claims, usernameClaim, nil, impersonationExtra)
}

func newExtraAuthenticator(t *testing.T, claims map[string]any, usernameClaim string, oidcExtra, impersonationExtra []authenticatorv1alpha1.ExtraMapping) *Authenticator {
	t.Helper()
	mapper, err := NewGroupMapper(DefaultGroupExpression("groups"))
	if err != nil {
		t.Fatalf("NewGroupMapper: %v", err)
	}
	return NewAuthenticator(&fakeVerifier{claims: claims}, mapper, Options{UsernameClaim: usernameClaim, Extra: oidcExtra, ImpersonationExtra: impersonationExtra})
}

// resolvedImpersonation builds a *ResolvedImpersonation for the Entry from an
// allowlisted group set and impersonation extra mappings, mirroring what the reconciler
// stores.
func resolvedImpersonation(groups []string, impersonationExtra []authenticatorv1alpha1.ExtraMapping) *ResolvedImpersonation {
	set := make(map[string]struct{}, len(groups))
	for _, g := range groups {
		set[g] = struct{}{}
	}
	return &ResolvedImpersonation{Groups: set, Extra: impersonationExtra}
}

// impersonationExtraEmailUID is the impersonation extra mapping used across the delegated tests: the
// actor's email and sub are stamped into Impersonate-Extra-actor-email /
// Impersonate-Extra-actor-uid headers in delegated mode.
var impersonationExtraEmailUID = []authenticatorv1alpha1.ExtraMapping{
	{Key: "actor-email", ValueClaim: "email"},
	{Key: "actor-uid", ValueClaim: "sub"},
}

// TestCheckSelfModeEmitsOIDCExtraOnly asserts self mode emits the derived identity
// plus spec.oidc.extra only. spec.impersonation.extra is delegated-mode-only and
// must not be stamped on self-mode responses.
func TestCheckSelfModeEmitsOIDCExtraOnly(t *testing.T) {
	const host = "api.example.com"
	oidcExtra := []authenticatorv1alpha1.ExtraMapping{{Key: "email", ValueClaim: "email"}}
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host: host,
		Authenticator: newExtraAuthenticator(t, map[string]any{
			"sub": "alice", "email": "alice@example.com", "groups": []any{"platform-admins"},
		}, "sub", oidcExtra, impersonationExtraEmailUID),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
		Impersonation:        resolvedImpersonation([]string{"platform-admins"}, impersonationExtraEmailUID),
	})
	reader := secretReader(t, credentialSecret("creds", "impersonator-token"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer caller"}))
	if got, want := codes.Code(resp.GetStatus().GetCode()), codes.OK; got != want {
		t.Fatalf("status code = %v, want %v", got, want)
	}
	// Derived user + groups, then the OIDC extra header, then Authorization. The
	// configured impersonation extras are absent in self mode.
	assertHeaderOptions(t, resp.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "alice"),
		overwriteHeader(defaultGroupsHeader, "platform-admins"),
		overwriteHeader(headerImpersonateExtraPrefix+"email", "alice@example.com"),
		overwriteHeader(headerAuthorization, "Bearer impersonator-token"),
	})
}

// TestCheckDelegatedModeAuthorizedActor asserts case (b): an authorized actor (mapped
// groups intersect spec.impersonation.groups) supplying Impersonate-User and two
// --as-group values (arriving Envoy-comma-joined) is served in delegated mode. The
// actor-supplied target user passes through verbatim, the groups round-trip through
// the pipe-joined groups header, the actor identity is stamped into
// spec.impersonation.extra headers, the DERIVED actor identity (its own
// user/groups/spec.oidc.extra) is absent, and Authorization carries the
// impersonator token.
func TestCheckDelegatedModeAuthorizedActor(t *testing.T) {
	const host = "api.example.com"
	oidcExtra := []authenticatorv1alpha1.ExtraMapping{{Key: "email", ValueClaim: "email"}}
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host: host,
		Authenticator: newExtraAuthenticator(t, map[string]any{
			"sub": "actor-sub", "email": "actor@example.com", "groups": []any{"platform-admins"},
		}, "sub", oidcExtra, impersonationExtraEmailUID),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
		Impersonation:        resolvedImpersonation([]string{"platform-admins"}, impersonationExtraEmailUID),
	})
	reader := secretReader(t, credentialSecret("creds", "impersonator-token"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{
		"authorization":     "Bearer caller",
		"impersonate-user":  "target-user",
		"impersonate-group": "dev,ops", // two --as-group values, Envoy-comma-joined
	}))
	if got, want := codes.Code(resp.GetStatus().GetCode()), codes.OK; got != want {
		t.Fatalf("status code = %v, want %v", got, want)
	}
	// Passed-through target user, the passthrough groups via the groups header, the
	// actor-identity extras (lexical order), then Authorization. The actor's OWN
	// derived user ("actor-sub"), groups ("platform-admins"), and spec.oidc.extra
	// must NOT appear.
	assertHeaderOptions(t, resp.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "target-user"),
		overwriteHeader(defaultGroupsHeader, "dev|ops"),
		overwriteHeader(headerImpersonateExtraPrefix+"actor-email", "actor@example.com"),
		overwriteHeader(headerImpersonateExtraPrefix+"actor-uid", "actor-sub"),
		overwriteHeader(headerAuthorization, "Bearer impersonator-token"),
	})
	// The actor's raw inbound Impersonate-Group must be removed from the upstream
	// request: its groups were re-emitted via the groups header for the Lua split, and
	// the split filter does not remove the original Impersonate-Group, so leaving it
	// would let the API server see the stale composite "dev,ops" alongside the split
	// lines.
	if got, want := resp.GetOkResponse().GetHeadersToRemove(), []string{headerImpersonateGroup}; len(got) != len(want) || (len(got) == 1 && got[0] != want[0]) {
		t.Errorf("headers_to_remove = %v, want %v", got, want)
	}
}

// TestCheckDelegatedModeAuthorizedActorLogsAuditRecord asserts delegated-mode
// allows are logged at Info level, not only V(1), with the actor and target fields
// operators need for an authorizer-side audit trail.
func TestCheckDelegatedModeAuthorizedActorLogsAuditRecord(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host: host,
		Authenticator: newImpersonationAuthenticator(t, map[string]any{
			"sub": "actor-sub", "email": "actor@example.com", "groups": []any{"platform-admins", "auditors"},
		}, "sub", impersonationExtraEmailUID),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
		Impersonation:        resolvedImpersonation([]string{"platform-admins"}, impersonationExtraEmailUID),
	})
	reader := secretReader(t, credentialSecret("creds", "impersonator-token"))
	sink := newCaptureSink(false)
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.New(sink)))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{
		"authorization":     "Bearer caller-token",
		"impersonate-user":  "target-user",
		"impersonate-uid":   "target-uid",
		"impersonate-group": "dev,ops",
	}))
	if got, want := codes.Code(resp.GetStatus().GetCode()), codes.OK; got != want {
		t.Fatalf("status code = %v, want %v", got, want)
	}

	line := sink.find(t, "allowing request (delegated mode)")
	if got, want := line.kv["host"], host; got != want {
		t.Errorf("host = %v, want %v", got, want)
	}
	if got, want := line.kv["actor"], "actor-sub"; got != want {
		t.Errorf("actor = %v, want %v", got, want)
	}
	assertStringSliceField(t, line, "actorGroups", []string{"platform-admins", "auditors"})
	if got, want := line.kv["target"], "target-user"; got != want {
		t.Errorf("target = %v, want %v", got, want)
	}
	assertStringSliceField(t, line, "passthroughGroups", []string{"dev", "ops"})
	if got, want := line.kv["targetUIDSupplied"], true; got != want {
		t.Errorf("targetUIDSupplied = %v, want %v", got, want)
	}

	for _, entry := range sink.snapshot() {
		for key, value := range entry.kv {
			if s, ok := value.(string); ok && strings.Contains(s, "caller-token") {
				t.Errorf("log field %s leaks bearer token: %q", key, s)
			}
		}
	}
}

// TestCheckDelegatedModeNoGroupsNoRemoval asserts a delegated request with a target
// user but NO inbound Impersonate-Group does not populate headers_to_remove — there
// is no stale group header to strip, so the removal is emitted only when needed.
func TestCheckDelegatedModeNoGroupsNoRemoval(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host: host,
		Authenticator: newImpersonationAuthenticator(t, map[string]any{
			"sub": "actor-sub", "email": "actor@example.com", "groups": []any{"platform-admins"},
		}, "sub", impersonationExtraEmailUID),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
		Impersonation:        resolvedImpersonation([]string{"platform-admins"}, impersonationExtraEmailUID),
	})
	reader := secretReader(t, credentialSecret("creds", "impersonator-token"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{
		"authorization":    "Bearer caller",
		"impersonate-user": "target-user",
	}))
	if got, want := codes.Code(resp.GetStatus().GetCode()), codes.OK; got != want {
		t.Fatalf("status code = %v, want %v", got, want)
	}
	if got := resp.GetOkResponse().GetHeadersToRemove(); len(got) != 0 {
		t.Errorf("headers_to_remove = %v, want empty", got)
	}
}

// TestCheckDelegatedModeForwardsTargetUIDAndDeniesInboundExtra asserts the
// actor-supplied Impersonate-Uid is forwarded, but any inbound Impersonate-Extra-*
// target field is denied before delegated mode is allowed. Client-supplied extras
// are never forwarded.
func TestCheckDelegatedModeForwardsTargetUIDAndDeniesInboundExtra(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host: host,
		Authenticator: newImpersonationAuthenticator(t, map[string]any{
			"sub": "actor-sub", "email": "actor@example.com", "groups": []any{"platform-admins"},
		}, "sub", impersonationExtraEmailUID),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
		Impersonation:        resolvedImpersonation([]string{"platform-admins"}, impersonationExtraEmailUID),
	})
	reader := secretReader(t, credentialSecret("creds", "impersonator-token"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	uidOnly := mustCheck(t, client, checkRequest(host, map[string]string{
		"authorization":    "Bearer caller",
		"impersonate-user": "target-user",
		"impersonate-uid":  "target-uid",
	}))
	if got, want := codes.Code(uidOnly.GetStatus().GetCode()), codes.OK; got != want {
		t.Fatalf("status code = %v, want %v", got, want)
	}
	assertHeaderOptions(t, uidOnly.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "target-user"),
		overwriteHeader(headerImpersonateUID, "target-uid"),
		overwriteHeader(headerImpersonateExtraPrefix+"actor-email", "actor@example.com"),
		overwriteHeader(headerImpersonateExtraPrefix+"actor-uid", "actor-sub"),
		overwriteHeader(headerAuthorization, "Bearer impersonator-token"),
	})

	withExtra := mustCheck(t, client, checkRequest(host, map[string]string{
		"authorization":                "Bearer caller",
		"impersonate-user":             "target-user",
		"impersonate-uid":              "target-uid",
		"impersonate-extra-department": "sales",
	}))
	assertDenied(t, withExtra, typev3.StatusCode_Forbidden)
}

// TestCheckDelegatedModeUsesImpersonatorCredentialFromServiceAccount asserts case (b)
// on the serviceAccountRef credential source: delegated mode uses the same
// resolveCredential path as self mode, so the minted SA token is what backs the
// impersonation and is written to Authorization.
func TestCheckDelegatedModeUsesImpersonatorCredentialFromServiceAccount(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host: host,
		Authenticator: newImpersonationAuthenticator(t, map[string]any{
			"sub": "actor-sub", "email": "actor@example.com", "groups": []any{"platform-admins"},
		}, "sub", impersonationExtraEmailUID),
		ServiceAccountRef: &authenticatorv1alpha1.ServiceAccountReference{Name: "impersonator", ExpirationSeconds: ptrInt64(3600)},
		Impersonation:     resolvedImpersonation([]string{"platform-admins"}, impersonationExtraEmailUID),
	})
	srv := &CheckServer{
		store:        store,
		reader:       secretReader(t), // no Secret ⇒ proves the SA path is taken
		tokenManager: NewTokenManager(&fakeMintClient{token: "minted-sa-token"}, testNamespace),
		namespace:    testNamespace,
		log:          logr.Discard(),
	}
	client := serveCheck(t, srv)

	resp := mustCheck(t, client, checkRequest(host, map[string]string{
		"authorization":    "Bearer caller",
		"impersonate-user": "target-user",
	}))
	assertHeaderOptions(t, resp.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "target-user"),
		overwriteHeader(headerImpersonateExtraPrefix+"actor-email", "actor@example.com"),
		overwriteHeader(headerImpersonateExtraPrefix+"actor-uid", "actor-sub"),
		overwriteHeader(headerAuthorization, "Bearer minted-sa-token"),
	})
}

// TestCheckDelegatedModeUnauthorizedActorDenies asserts case (c): an actor whose
// mapped groups do NOT intersect spec.impersonation.groups is denied 403 when it
// supplies an Impersonate-* header — an unauthorized actor gains nothing.
func TestCheckDelegatedModeUnauthorizedActorDenies(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host: host,
		Authenticator: newImpersonationAuthenticator(t, map[string]any{
			"sub": "actor-sub", "email": "actor@example.com", "groups": []any{"unprivileged"},
		}, "sub", impersonationExtraEmailUID),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
		Impersonation:        resolvedImpersonation([]string{"platform-admins"}, impersonationExtraEmailUID),
	})
	reader := secretReader(t, credentialSecret("creds", "imp"))
	sink := newCaptureSink(false)
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.New(sink)))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{
		"authorization":     "Bearer caller",
		"impersonate-user":  "target-user",
		"impersonate-uid":   "target-uid",
		"impersonate-group": "dev,ops",
	}))
	assertDenied(t, resp, typev3.StatusCode_Forbidden)

	line := sink.find(t, "denying delegated-impersonation request: actor not authorized")
	if got, want := line.kv["reason"], "actor_not_authorized"; got != want {
		t.Errorf("reason = %v, want %v", got, want)
	}
	if got, want := line.kv["actor"], "actor-sub"; got != want {
		t.Errorf("actor = %v, want %v", got, want)
	}
	if got, want := line.kv["target"], "target-user"; got != want {
		t.Errorf("target = %v, want %v", got, want)
	}
	if got, want := line.kv["targetUID"], "target-uid"; got != want {
		t.Errorf("targetUID = %v, want %v", got, want)
	}
	assertStringSliceField(t, line, "passthroughGroups", []string{"dev", "ops"})
}

// TestCheckDelegatedModeNilImpersonationDenies asserts case (d): a Backend with
// spec.impersonation nil denies any inbound Impersonate-* header fail-closed exactly
// as before delegated impersonation existed — backward compatibility. Even a caller whose groups would be
// allowlisted by some other backend gets no delegated behavior here.
func TestCheckDelegatedModeNilImpersonationDenies(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:                 host,
		Authenticator:        newTestAuthenticator(t, map[string]any{"sub": "alice", "groups": []any{"platform-admins"}}, "sub"),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
		// Impersonation is nil ⇒ delegated impersonation disabled.
	})
	reader := secretReader(t, credentialSecret("creds", "imp"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	for _, name := range []string{"impersonate-user", "impersonate-group", "impersonate-uid", "impersonate-extra-scopes"} {
		t.Run(name, func(t *testing.T) {
			resp := mustCheck(t, client, checkRequest(host, map[string]string{
				"authorization": "Bearer caller",
				name:            "target",
			}))
			assertDenied(t, resp, typev3.StatusCode_Forbidden)
		})
	}
}

// TestCheckInboundImpersonationExtraHeaderDeniesBothModes asserts any inbound
// Impersonate-Extra-* header is rejected 403 in both self mode and delegated mode,
// regardless of whether its key is configured in spec.impersonation.extra.
func TestCheckInboundImpersonationExtraHeaderDeniesBothModes(t *testing.T) {
	const host = "api.example.com"
	newStore := func() *Store {
		store := NewStore()
		store.Set(testNamespace+"/backend", &Entry{
			Host: host,
			Authenticator: newImpersonationAuthenticator(t, map[string]any{
				"sub": "actor-sub", "email": "actor@example.com", "groups": []any{"platform-admins"},
			}, "sub", impersonationExtraEmailUID),
			CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
			Impersonation:        resolvedImpersonation([]string{"platform-admins"}, impersonationExtraEmailUID),
		})
		return store
	}
	cases := map[string]map[string]string{
		"self-mode-impersonation-configured": {
			"authorization":                 "Bearer caller",
			"impersonate-extra-actor-email": "spoofed@evil.example.com",
		},
		"delegated-mode-authorized-configured-key": {
			"authorization":               "Bearer caller",
			"impersonate-user":            "target-user",
			"impersonate-extra-actor-uid": "spoofed-uid",
		},
		"delegated-mode-authorized-unconfigured-key": {
			"authorization":                  "Bearer caller",
			"impersonate-user":               "target-user",
			"impersonate-extra-target-email": "target@example.com",
		},
	}
	for name, headers := range cases {
		t.Run(name, func(t *testing.T) {
			reader := secretReader(t, credentialSecret("creds", "imp"))
			client := serveCheck(t, NewCheckServer(newStore(), reader, nil, testNamespace, "", logr.Discard()))
			resp := mustCheck(t, client, checkRequest(host, headers))
			assertDenied(t, resp, typev3.StatusCode_Forbidden)
		})
	}
}

// TestCheckInboundImpersonationExtraHeaderDeniesNilImpersonation asserts the
// deny-all extras guard runs before mode selection even when spec.impersonation is
// nil, so an extras-only request is a clean inbound-header denial.
func TestCheckInboundImpersonationExtraHeaderDeniesNilImpersonation(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:                 host,
		Authenticator:        newTestAuthenticator(t, map[string]any{"sub": "alice"}, "sub"),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
	})
	reader := secretReader(t, credentialSecret("creds", "imp"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{
		"authorization":        "Bearer caller",
		"impersonate-extra-id": "spoofed",
	}))
	assertDenied(t, resp, typev3.StatusCode_Forbidden)
}

// TestCheckOverlappingOIDCAndImpersonationExtraKeysArePerMode asserts the same
// extra key can be configured in spec.oidc.extra and spec.impersonation.extra
// without ambiguity: self mode emits the OIDC value, delegated mode emits the
// actor impersonation value.
func TestCheckOverlappingOIDCAndImpersonationExtraKeysArePerMode(t *testing.T) {
	const host = "api.example.com"
	oidcExtra := []authenticatorv1alpha1.ExtraMapping{{Key: "email", ValueClaim: "email"}}
	impersonationExtra := []authenticatorv1alpha1.ExtraMapping{{Key: "email", ValueClaim: "actor_email"}}
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host: host,
		Authenticator: newExtraAuthenticator(t, map[string]any{
			"sub":         "actor-sub",
			"email":       "self@example.com",
			"actor_email": "actor@example.com",
			"groups":      []any{"platform-admins"},
		}, "sub", oidcExtra, impersonationExtra),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
		Impersonation:        resolvedImpersonation([]string{"platform-admins"}, impersonationExtra),
	})
	reader := secretReader(t, credentialSecret("creds", "impersonator-token"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	self := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer caller"}))
	assertHeaderOptions(t, self.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "actor-sub"),
		overwriteHeader(defaultGroupsHeader, "platform-admins"),
		overwriteHeader(headerImpersonateExtraPrefix+"email", "self@example.com"),
		overwriteHeader(headerAuthorization, "Bearer impersonator-token"),
	})

	delegated := mustCheck(t, client, checkRequest(host, map[string]string{
		"authorization":    "Bearer caller",
		"impersonate-user": "target-user",
	}))
	assertHeaderOptions(t, delegated.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "target-user"),
		overwriteHeader(headerImpersonateExtraPrefix+"email", "actor@example.com"),
		overwriteHeader(headerAuthorization, "Bearer impersonator-token"),
	})
}

// TestCheckImpersonationExtraMisconfigurationOnlyDeniesDelegatedMode asserts a
// present-but-non-string spec.impersonation.extra claim does not affect self mode,
// but denies an authorized delegated request fail-closed.
func TestCheckImpersonationExtraMisconfigurationOnlyDeniesDelegatedMode(t *testing.T) {
	const host = "api.example.com"
	impersonationExtra := []authenticatorv1alpha1.ExtraMapping{{Key: "actor-groups", ValueClaim: "groups"}}
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host: host,
		Authenticator: newExtraAuthenticator(t, map[string]any{
			"sub":    "actor-sub",
			"groups": []any{"platform-admins"},
		}, "sub", nil, impersonationExtra),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
		Impersonation:        resolvedImpersonation([]string{"platform-admins"}, impersonationExtra),
	})
	reader := secretReader(t, credentialSecret("creds", "impersonator-token"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	self := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer caller"}))
	if got, want := codes.Code(self.GetStatus().GetCode()), codes.OK; got != want {
		t.Fatalf("self-mode status code = %v, want %v", got, want)
	}
	assertHeaderOptions(t, self.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "actor-sub"),
		overwriteHeader(defaultGroupsHeader, "platform-admins"),
		overwriteHeader(headerAuthorization, "Bearer impersonator-token"),
	})

	delegated := mustCheck(t, client, checkRequest(host, map[string]string{
		"authorization":    "Bearer caller",
		"impersonate-user": "target-user",
	}))
	assertDenied(t, delegated, typev3.StatusCode_Forbidden)
}

// TestCheckDelegatedModeUnsafePassthroughGroupDenies asserts case (f): a delegated
// request whose actor-supplied groups contain an element unsafe under the
// separator-joined groups encoding (a surrounding-whitespace element here; the
// inbound Envoy comma-join has already split any comma) is denied 403, the same
// firstUnsafeGroup guard applied to derived groups. A literal comma inside a
// group value cannot be represented on the Envoy-comma-joined passthrough path.
func TestCheckDelegatedModeUnsafePassthroughGroupDenies(t *testing.T) {
	const host = "api.example.com"
	cases := map[string]string{
		// Envoy's inbound comma-join splits this into "dev" and " system:masters";
		// the split filter would trim the latter into the bare "system:masters".
		"leading-space": "dev, system:masters",
		// A trailing-space element is likewise unsafe after the inbound comma split.
		"trailing-space": "system:masters ,dev",
		// An element containing the active separator ("|" by default) would be
		// fanned into two groups by the split filter.
		"separator": "dev|system:masters,ops",
	}
	for name, inbound := range cases {
		t.Run(name, func(t *testing.T) {
			store := NewStore()
			store.Set(testNamespace+"/backend", &Entry{
				Host: host,
				Authenticator: newImpersonationAuthenticator(t, map[string]any{
					"sub": "actor-sub", "email": "actor@example.com", "groups": []any{"platform-admins"},
				}, "sub", impersonationExtraEmailUID),
				CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
				Impersonation:        resolvedImpersonation([]string{"platform-admins"}, impersonationExtraEmailUID),
			})
			reader := secretReader(t, credentialSecret("creds", "imp"))
			client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

			resp := mustCheck(t, client, checkRequest(host, map[string]string{
				"authorization":     "Bearer caller",
				"impersonate-user":  "target-user",
				"impersonate-group": inbound,
			}))
			assertDenied(t, resp, typev3.StatusCode_Forbidden)
		})
	}
}

// TestCheckDelegatedModeMultipleGroupsRoundTrip asserts case (g): multiple --as-group
// values arriving Envoy-comma-joined as one impersonate-group header are re-emitted as
// the single pipe-joined groups header, which the paired Lua split filter unpacks
// into one Impersonate-Group line per group. Three groups round-trip alongside the
// required target user (Kubernetes rejects group-only impersonation, so a target user
// is always present on a valid delegated request).
func TestCheckDelegatedModeMultipleGroupsRoundTrip(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host: host,
		Authenticator: newImpersonationAuthenticator(t, map[string]any{
			"sub": "actor-sub", "email": "actor@example.com", "groups": []any{"platform-admins"},
		}, "sub", impersonationExtraEmailUID),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
		Impersonation:        resolvedImpersonation([]string{"platform-admins"}, impersonationExtraEmailUID),
	})
	reader := secretReader(t, credentialSecret("creds", "impersonator-token"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{
		"authorization":     "Bearer caller",
		"impersonate-user":  "target-user",
		"impersonate-group": "dev,ops,sre",
	}))
	if got, want := codes.Code(resp.GetStatus().GetCode()), codes.OK; got != want {
		t.Fatalf("status code = %v, want %v", got, want)
	}
	// Target user, the three groups as one pipe-joined value, the actor extras,
	// then Authorization.
	assertHeaderOptions(t, resp.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "target-user"),
		overwriteHeader(defaultGroupsHeader, "dev|ops|sre"),
		overwriteHeader(headerImpersonateExtraPrefix+"actor-email", "actor@example.com"),
		overwriteHeader(headerImpersonateExtraPrefix+"actor-uid", "actor-sub"),
		overwriteHeader(headerAuthorization, "Bearer impersonator-token"),
	})
}

// TestCheckDelegatedModeCustomSeparatorRoundTrip asserts the passthrough groups
// are re-emitted joined on the backend's configured separator: the inbound
// impersonate-group value is always split on commas (Envoy's fixed
// duplicate-header join, independent of the configured separator), and the
// outbound groups header joins the recovered groups with Entry.GroupsSeparator
// (a custom "," here, distinct from the default "|") so the matching Lua split
// filter unpacks them correctly.
func TestCheckDelegatedModeCustomSeparatorRoundTrip(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host: host,
		Authenticator: newImpersonationAuthenticator(t, map[string]any{
			"sub": "actor-sub", "email": "actor@example.com", "groups": []any{"platform-admins"},
		}, "sub", impersonationExtraEmailUID),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
		GroupsSeparator:      ",",
		Impersonation:        resolvedImpersonation([]string{"platform-admins"}, impersonationExtraEmailUID),
	})
	reader := secretReader(t, credentialSecret("creds", "impersonator-token"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{
		"authorization":     "Bearer caller",
		"impersonate-user":  "target-user",
		"impersonate-group": "dev,ops",
	}))
	if got, want := codes.Code(resp.GetStatus().GetCode()), codes.OK; got != want {
		t.Fatalf("status code = %v, want %v", got, want)
	}
	assertHeaderOptions(t, resp.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "target-user"),
		overwriteHeader(defaultGroupsHeader, "dev,ops"),
		overwriteHeader(headerImpersonateExtraPrefix+"actor-email", "actor@example.com"),
		overwriteHeader(headerImpersonateExtraPrefix+"actor-uid", "actor-sub"),
		overwriteHeader(headerAuthorization, "Bearer impersonator-token"),
	})
}

// TestCheckDelegatedModeRequiresTargetUser asserts that an authorized actor supplying
// only groups/UID/extras but NO Impersonate-User is denied 403: Kubernetes rejects
// impersonation without a target user, so the authorizer must not emit an OK that
// swaps in the impersonator credential for a request that cannot succeed upstream
// (which would leave the impersonator ServiceAccount acting as itself).
func TestCheckDelegatedModeRequiresTargetUser(t *testing.T) {
	const host = "api.example.com"
	cases := map[string]map[string]string{
		"group-only": {"authorization": "Bearer caller", "impersonate-group": "dev,ops"},
		"uid-only":   {"authorization": "Bearer caller", "impersonate-uid": "target-uid"},
		"extra-only": {"authorization": "Bearer caller", "impersonate-extra-department": "sales"},
		"empty-user": {"authorization": "Bearer caller", "impersonate-user": "", "impersonate-group": "dev"},
	}
	for name, headers := range cases {
		t.Run(name, func(t *testing.T) {
			store := NewStore()
			store.Set(testNamespace+"/backend", &Entry{
				Host: host,
				Authenticator: newImpersonationAuthenticator(t, map[string]any{
					"sub": "actor-sub", "email": "actor@example.com", "groups": []any{"platform-admins"},
				}, "sub", impersonationExtraEmailUID),
				CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
				Impersonation:        resolvedImpersonation([]string{"platform-admins"}, impersonationExtraEmailUID),
			})
			reader := secretReader(t, credentialSecret("creds", "imp"))
			client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

			resp := mustCheck(t, client, checkRequest(host, headers))
			assertDenied(t, resp, typev3.StatusCode_Forbidden)
		})
	}
}

// TestCheckDelegatedModeUnrecognizedHeaderDenies asserts that an authorized actor
// supplying an unrecognized Impersonate-* header (one delegatedResponse does not
// forward, e.g. a typo'd "Impersonate-Foo") is denied 403 even alongside a valid
// target user — allowing it would flip to delegated mode yet drop the unrecognized
// header, and if it were the ONLY impersonation intent it would leave the
// impersonator SA acting as itself. Rejecting surfaces the misconfiguration.
func TestCheckDelegatedModeUnrecognizedHeaderDenies(t *testing.T) {
	const host = "api.example.com"
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host: host,
		Authenticator: newImpersonationAuthenticator(t, map[string]any{
			"sub": "actor-sub", "email": "actor@example.com", "groups": []any{"platform-admins"},
		}, "sub", impersonationExtraEmailUID),
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
		Impersonation:        resolvedImpersonation([]string{"platform-admins"}, impersonationExtraEmailUID),
	})
	reader := secretReader(t, credentialSecret("creds", "imp"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	// Both an unrecognized header alone and one alongside a valid target are denied.
	cases := map[string]map[string]string{
		"unrecognized-only": {
			"authorization":   "Bearer caller",
			"impersonate-foo": "bar",
		},
		"unrecognized-with-valid-target": {
			"authorization":    "Bearer caller",
			"impersonate-user": "target-user",
			"impersonate-foo":  "bar",
		},
	}
	for name, headers := range cases {
		t.Run(name, func(t *testing.T) {
			resp := mustCheck(t, client, checkRequest(host, headers))
			assertDenied(t, resp, typev3.StatusCode_Forbidden)
		})
	}
}

// TestGRPCServerStartStop runs the GRPCServer Runnable on a real loopback
// listener, dials it, calls Check, and then cancels the context to confirm Start
// returns cleanly on graceful shutdown — exercising the manager.Runnable adapter
// the manager drives via mgr.Add.
func TestGRPCServerStartStop(t *testing.T) {
	// Bind :0 to let the kernel choose a free port and inject the listener
	// directly. Injecting a pre-bound listener (rather than closing it and asking
	// Start to reopen the same address) closes the close-then-reopen window in
	// which another process could claim the port and make the test flaky.
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := lis.Addr().String()

	g := &GRPCServer{
		Listener: lis,
		Check:    NewCheckServer(NewStore(), secretReader(t), nil, testNamespace, "", logr.Discard()),
		Log:      logr.Discard(),
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- g.Start(ctx) }()

	conn, err := dialReady(t, addr)
	if err != nil {
		cancel()
		t.Fatalf("dial server: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	callCtx, callCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer callCancel()
	// An empty request has no host, so the server denies it; that is encoded in
	// the CheckResponse, not the RPC status, so any RPC error is a real wiring
	// failure.
	if _, err := authv3.NewAuthorizationClient(conn).Check(callCtx, &authv3.CheckRequest{}); err != nil {
		if status.Code(err) == codes.Unavailable {
			cancel()
			t.Fatalf("server unavailable: %v", err)
		}
		cancel()
		t.Fatalf("Check RPC: %v", err)
	}

	// Cancel the context and confirm Start returns without error (graceful stop).
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned error on shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return within 5s of context cancellation")
	}
}

// mustCheck calls Check and fails the test on an RPC error (the allow/deny
// decision is in the response, so any RPC error is a wiring failure).
func mustCheck(t *testing.T, client authv3.AuthorizationClient, req *authv3.CheckRequest) *authv3.CheckResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := client.Check(ctx, req)
	if err != nil {
		t.Fatalf("Check RPC: %v", err)
	}
	return resp
}

// assertDenied asserts resp is a Denied response with gRPC PermissionDenied and
// the given HTTP status, and returns the DeniedHttpResponse for further checks.
func assertDenied(t *testing.T, resp *authv3.CheckResponse, httpStatus typev3.StatusCode) *authv3.DeniedHttpResponse {
	t.Helper()
	if got, want := codes.Code(resp.GetStatus().GetCode()), codes.PermissionDenied; got != want {
		t.Errorf("status code = %v, want %v", got, want)
	}
	denied := resp.GetDeniedResponse()
	if denied == nil {
		t.Fatalf("expected a DeniedResponse, got %T", resp.GetHttpResponse())
	}
	if got := denied.GetStatus().GetCode(); got != httpStatus {
		t.Errorf("HTTP status = %v, want %v", got, httpStatus)
	}
	return denied
}

// assertHeaderOptions asserts got matches want exactly, in order, comparing each
// option's header name, value, append action, and the deprecated append bool. The
// append bool is what Envoy's ext_authz path actually reads to choose append vs.
// overwrite, so it is part of the contract, not incidental — every header the
// authorizer now emits uses the overwrite/set action with the bool unset.
func assertHeaderOptions(t *testing.T, got, want []*corev3.HeaderValueOption) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("header option count = %d, want %d\n got: %s\nwant: %s",
			len(got), len(want), formatOptions(got), formatOptions(want))
	}
	for i := range want {
		gh, wh := got[i].GetHeader(), want[i].GetHeader()
		if gh.GetKey() != wh.GetKey() || gh.GetValue() != wh.GetValue() {
			t.Errorf("header[%d] = %q:%q, want %q:%q", i,
				gh.GetKey(), gh.GetValue(), wh.GetKey(), wh.GetValue())
		}
		if got[i].GetAppendAction() != want[i].GetAppendAction() {
			t.Errorf("header[%d] %q append action = %v, want %v", i,
				gh.GetKey(), got[i].GetAppendAction(), want[i].GetAppendAction())
		}
		//nolint:staticcheck // SA1019: ext_authz reads the deprecated append bool
		gotAppend, wantAppend := got[i].GetAppend().GetValue(), want[i].GetAppend().GetValue()
		if gotAppend != wantAppend {
			t.Errorf("header[%d] %q append bool = %v, want %v", i,
				gh.GetKey(), gotAppend, wantAppend)
		}
	}
}

func formatOptions(opts []*corev3.HeaderValueOption) string {
	parts := make([]string, 0, len(opts))
	for _, o := range opts {
		parts = append(parts, fmt.Sprintf("%s=%q(%v)", o.GetHeader().GetKey(), o.GetHeader().GetValue(), o.GetAppendAction()))
	}
	return fmt.Sprintf("%v", parts)
}

// TestRedactHeaderValue asserts the Authorization value (the impersonator
// credential) is replaced with a length-only marker while every other header value
// is returned verbatim, and that the Authorization match is case-insensitive (Envoy
// lowercases header keys on the wire).
func TestRedactHeaderValue(t *testing.T) {
	cases := []struct {
		name, header, value, want string
	}{
		{"authorization redacted", headerAuthorization, "Bearer secret-token", "<redacted 19-byte credential>"},
		{"authorization case-insensitive", "authorization", "Bearer s", "<redacted 8-byte credential>"},
		{"impersonate user verbatim", headerImpersonateUser, "alice", "alice"},
		{"groups header verbatim", defaultGroupsHeader, "dev,ops", "dev,ops"},
		{"www-authenticate verbatim", headerWWWAuthenticate, wwwAuthenticateBearer, wwwAuthenticateBearer},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := redactHeaderValue(tc.header, tc.value); got != tc.want {
				t.Errorf("redactHeaderValue(%q, %q) = %q, want %q", tc.header, tc.value, got, tc.want)
			}
		})
	}
	// The redaction must never leak the credential itself.
	if got := redactHeaderValue(headerAuthorization, "Bearer super-secret"); strings.Contains(got, "super-secret") {
		t.Errorf("redacted Authorization value %q leaks the credential", got)
	}
}

// TestLogResponseHeadersLogsEachOkHeader asserts the debug hook emits one summary
// line plus one line per header an OK response carries, with each header's name,
// append action, and the deprecated append bool, and with the Authorization token
// redacted.
func TestLogResponseHeadersLogsEachOkHeader(t *testing.T) {
	sink := newCaptureSink(true)
	s := &CheckServer{log: logr.New(sink)}

	identity := &Identity{Username: "alice", Groups: []string{"dev", "ops"}}
	s.logResponseHeaders("api.example.com", s.okResponse(identity, DefaultGroupsSeparator, "impersonator-token"))

	summary := sink.find(t, "returning response headers to caller")
	if got, want := summary.kv["decision"], "ok"; got != want {
		t.Errorf("summary decision = %v, want %v", got, want)
	}
	if got, want := summary.kv["headerCount"], 3; got != want {
		t.Errorf("summary headerCount = %v, want %v", got, want)
	}

	headerLines := sink.findAll("response header")
	if got, want := len(headerLines), 3; got != want {
		t.Fatalf("response header line count = %d, want %d", got, want)
	}

	// Impersonate-User overwrite, the single pipe-joined groups header (overwrite,
	// append bool false), Authorization overwrite with the token redacted.
	wantLines := []struct {
		name, value  string
		appendBool   bool
		appendAction string
	}{
		{headerImpersonateUser, "alice", false, corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD.String()},
		{defaultGroupsHeader, "dev|ops", false, corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD.String()},
		{headerAuthorization, "<redacted 25-byte credential>", false, corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD.String()},
	}
	for i, want := range wantLines {
		line := headerLines[i]
		if got := line.kv["name"]; got != want.name {
			t.Errorf("header[%d] name = %v, want %v", i, got, want.name)
		}
		if got := line.kv["value"]; got != want.value {
			t.Errorf("header[%d] value = %v, want %v", i, got, want.value)
		}
		if got := line.kv["append"]; got != want.appendBool {
			t.Errorf("header[%d] append bool = %v, want %v", i, got, want.appendBool)
		}
		if got := line.kv["appendAction"]; got != want.appendAction {
			t.Errorf("header[%d] appendAction = %v, want %v", i, got, want.appendAction)
		}
	}

	// The bearer token must never appear in any logged value.
	for _, line := range headerLines {
		if v, ok := line.kv["value"].(string); ok && strings.Contains(v, "impersonator-token") {
			t.Errorf("logged header value %q leaks the impersonator token", v)
		}
	}
}

// TestLogResponseHeadersDeniedReportsStatus asserts a denied response logs the
// denied decision, the HTTP status the client receives, and any challenge header it
// carries.
func TestLogResponseHeadersDeniedReportsStatus(t *testing.T) {
	sink := newCaptureSink(true)
	s := &CheckServer{log: logr.New(sink)}

	resp := deniedResponse(
		typev3.StatusCode_Unauthorized,
		"missing bearer token",
		[]*corev3.HeaderValueOption{overwriteHeader(headerWWWAuthenticate, wwwAuthenticateBearer)},
	)
	s.logResponseHeaders("api.example.com", resp)

	summary := sink.find(t, "returning response headers to caller")
	if got, want := summary.kv["decision"], "denied"; got != want {
		t.Errorf("summary decision = %v, want %v", got, want)
	}
	if got, want := summary.kv["status"], typev3.StatusCode_Unauthorized.String(); got != want {
		t.Errorf("summary status = %v, want %v", got, want)
	}

	line := sink.find(t, "response header")
	if got, want := line.kv["name"], headerWWWAuthenticate; got != want {
		t.Errorf("header name = %v, want %v", got, want)
	}
}

// TestLogResponseHeadersDisabledNoOp asserts the hook emits nothing when V(1) debug
// logging is disabled, so it costs nothing on the normal path.
func TestLogResponseHeadersDisabledNoOp(t *testing.T) {
	sink := newCaptureSink(false)
	s := &CheckServer{log: logr.New(sink)}

	s.logResponseHeaders("api.example.com", s.okResponse(&Identity{Username: "alice"}, DefaultGroupsSeparator, "tok"))

	if got := len(sink.snapshot()); got != 0 {
		t.Errorf("logged %d entries with debug disabled, want 0", got)
	}
}

// captureEntry is one captured log line: its message and the key/value pairs
// flattened into a map for assertion.
type captureEntry struct {
	msg string
	kv  map[string]any
}

// captureSink is a logr.LogSink that records Info entries for assertion. enabled
// controls whether V(1) lines are emitted; V(0) Info is always enabled, modeling
// the default production log level.
type captureSink struct {
	mu      sync.Mutex
	enabled bool
	entries []captureEntry
}

func newCaptureSink(enabled bool) *captureSink { return &captureSink{enabled: enabled} }

func (s *captureSink) Init(logr.RuntimeInfo) {}

func (s *captureSink) Enabled(level int) bool {
	return level <= 0 || s.enabled
}

func (s *captureSink) Info(_ int, msg string, kv ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := make(map[string]any, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		key, _ := kv[i].(string)
		m[key] = kv[i+1]
	}
	s.entries = append(s.entries, captureEntry{msg: msg, kv: m})
}

func (s *captureSink) Error(error, string, ...any) {}

func (s *captureSink) WithValues(...any) logr.LogSink { return s }

func (s *captureSink) WithName(string) logr.LogSink { return s }

func (s *captureSink) snapshot() []captureEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]captureEntry(nil), s.entries...)
}

// find returns the first captured entry whose message equals msg, failing the test
// if none was recorded.
func (s *captureSink) find(t *testing.T, msg string) captureEntry {
	t.Helper()
	for _, e := range s.snapshot() {
		if e.msg == msg {
			return e
		}
	}
	t.Fatalf("no log entry with message %q", msg)
	return captureEntry{}
}

func assertStringSliceField(t *testing.T, entry captureEntry, key string, want []string) {
	t.Helper()
	got, ok := entry.kv[key].([]string)
	if !ok {
		t.Fatalf("%s = %T(%v), want []string", key, entry.kv[key], entry.kv[key])
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s = %v, want %v", key, got, want)
	}
}

// findAll returns every captured entry whose message equals msg, in order.
func (s *captureSink) findAll(msg string) []captureEntry {
	var out []captureEntry
	for _, e := range s.snapshot() {
		if e.msg == msg {
			out = append(out, e)
		}
	}
	return out
}

// dialReady creates a client for addr and actively waits for the connection to
// reach Ready, so the test does not race the server's Listen in Start. Because
// grpc.NewClient is lazy (it returns before any TCP connection is attempted),
// the readiness wait — Connect plus WaitForStateChange — is what proves the
// server is actually accepting connections, not merely that a client handle was
// allocated.
func dialReady(t *testing.T, addr string) (*grpc.ClientConn, error) {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn.Connect()
	for {
		s := conn.GetState()
		if s == connectivity.Ready {
			return conn, nil
		}
		if !conn.WaitForStateChange(ctx, s) {
			_ = conn.Close()
			return nil, fmt.Errorf("connection not Ready within timeout (last state %v): %w", s, ctx.Err())
		}
	}
}

// TestCheckSelfModeDropsFilteredGroups asserts the drop-not-deny contract of the
// Backend's group filter (spec.groupMapping.anyOf / noneOf) on the self-mode
// path: a token carrying a group the filter does not forward still gets an OK
// response, and the emitted groups header contains ONLY the kept groups — the
// dropped group appears nowhere in the response. This is the case that motivated
// the filter: the impersonator's RBAC names groups exactly and the API server
// requires every forwarded group to be permitted, so without the filter one extra
// group (a tenant-minted one, say) would have the API server refuse the request.
func TestCheckSelfModeDropsFilteredGroups(t *testing.T) {
	const host = "api.example.com"
	mapper, err := NewGroupMapper(DefaultGroupExpression("groups"))
	if err != nil {
		t.Fatalf("NewGroupMapper: %v", err)
	}
	claims := map[string]any{
		"sub":    "bob",
		"groups": []any{"/authenticated", "/projects/evil/roles/owner", "/platform/kubernetes/cluster-viewers"},
	}
	filter := NewGroupFilter([]string{"/authenticated", "/platform/kubernetes/cluster-viewers"}, nil)
	auth := NewAuthenticator(&fakeVerifier{claims: claims}, mapper, Options{UsernameClaim: "sub", Filter: filter})

	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:                 host,
		Authenticator:        auth,
		GroupFilter:          filter,
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
	})
	reader := secretReader(t, credentialSecret("creds", "imp"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer t"}))
	if got, want := codes.Code(resp.GetStatus().GetCode()), codes.OK; got != want {
		t.Fatalf("status code = %v, want %v (a dropped group must not deny the request)", got, want)
	}
	want := []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "bob"),
		overwriteHeader(defaultGroupsHeader, "/authenticated|/platform/kubernetes/cluster-viewers"),
		overwriteHeader(headerAuthorization, "Bearer imp"),
	}
	assertHeaderOptions(t, resp.GetOkResponse().GetHeaders(), want)
	for _, h := range resp.GetOkResponse().GetHeaders() {
		if strings.Contains(h.GetHeader().GetValue(), "/projects/evil/roles/owner") {
			t.Errorf("dropped group leaked into response header %s=%q", h.GetHeader().GetKey(), h.GetHeader().GetValue())
		}
	}
}

// TestCheckSelfModeFilterDropsEverything asserts that a filter which drops every
// mapped group still allows the request, now with no groups at all (exactly the
// shape of a token with no groups claim): drop-not-deny holds even at the limit,
// because Kubernetes RBAC is additive and a groupless request can only do less.
func TestCheckSelfModeFilterDropsEverything(t *testing.T) {
	const host = "api.example.com"
	mapper, err := NewGroupMapper(DefaultGroupExpression("groups"))
	if err != nil {
		t.Fatalf("NewGroupMapper: %v", err)
	}
	auth := NewAuthenticator(&fakeVerifier{claims: map[string]any{"sub": "bob", "groups": []any{"dev"}}}, mapper, Options{UsernameClaim: "sub", Filter: NewGroupFilter(nil, []string{"dev"})})
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:                 host,
		Authenticator:        auth,
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
	})
	reader := secretReader(t, credentialSecret("creds", "imp"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer t"}))
	if got, want := codes.Code(resp.GetStatus().GetCode()), codes.OK; got != want {
		t.Fatalf("status code = %v, want %v", got, want)
	}
	want := []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "bob"),
		overwriteHeader(headerAuthorization, "Bearer imp"),
	}
	assertHeaderOptions(t, resp.GetOkResponse().GetHeaders(), want)
}

// TestCheckDelegatedModeFilterRunsBeforeAllowlist asserts the group filter is
// applied to the ACTOR's mapped groups BEFORE the spec.impersonation.groups
// intersection: an actor whose only allowlisted group is dropped by the filter is
// denied delegated impersonation (the filter defines the actor's effective
// groups), while an actor whose allowlisted group survives the filter is
// authorized as before.
func TestCheckDelegatedModeFilterRunsBeforeAllowlist(t *testing.T) {
	const host = "api.example.com"
	newEntry := func(filter *GroupFilter) *Entry {
		mapper, err := NewGroupMapper(DefaultGroupExpression("groups"))
		if err != nil {
			t.Fatalf("NewGroupMapper: %v", err)
		}
		auth := NewAuthenticator(&fakeVerifier{claims: map[string]any{
			"sub": "actor-sub", "groups": []any{"platform-admins", "dev"},
		}}, mapper, Options{UsernameClaim: "sub", Filter: filter})
		return &Entry{
			Host:                 host,
			Authenticator:        auth,
			GroupFilter:          filter,
			CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
			Impersonation:        resolvedImpersonation([]string{"platform-admins"}, nil),
		}
	}
	tests := []struct {
		name     string
		filter   *GroupFilter
		wantCode codes.Code
	}{
		{name: "allowlisted group dropped by noneOf denies", filter: NewGroupFilter(nil, []string{"platform-admins"}), wantCode: codes.PermissionDenied},
		{name: "allowlisted group absent from anyOf denies", filter: NewGroupFilter([]string{"dev"}, nil), wantCode: codes.PermissionDenied},
		{name: "allowlisted group kept by anyOf authorizes", filter: NewGroupFilter([]string{"platform-admins"}, nil), wantCode: codes.OK},
		{name: "no filter authorizes", filter: nil, wantCode: codes.OK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := NewStore()
			store.Set(testNamespace+"/backend", newEntry(tc.filter))
			reader := secretReader(t, credentialSecret("creds", "impersonator-token"))
			client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))
			resp := mustCheck(t, client, checkRequest(host, map[string]string{
				"authorization":    "Bearer caller",
				"impersonate-user": "target-user",
			}))
			if got := codes.Code(resp.GetStatus().GetCode()); got != tc.wantCode {
				t.Fatalf("status code = %v, want %v", got, tc.wantCode)
			}
		})
	}
}

// TestCheckSelfModeLogsDroppedGroups asserts a self-mode drop is recorded at Info
// level (not only V(1)) with the fields an operator needs to answer "why is my
// access missing": the host, the user, the dropped group names, and the groups
// that were forwarded — and that the V(1) allow line carries the dropped count.
func TestCheckSelfModeLogsDroppedGroups(t *testing.T) {
	const host = "api.example.com"
	mapper, err := NewGroupMapper(DefaultGroupExpression("groups"))
	if err != nil {
		t.Fatalf("NewGroupMapper: %v", err)
	}
	auth := NewAuthenticator(&fakeVerifier{claims: map[string]any{
		"sub": "bob", "groups": []any{"/authenticated", "/projects/evil/roles/owner", "/projects/p/custodians/viewer"},
	}}, mapper, Options{UsernameClaim: "sub", Filter: NewGroupFilter([]string{"/authenticated"}, nil)})
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:                 host,
		Authenticator:        auth,
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
	})
	reader := secretReader(t, credentialSecret("creds", "imp"))
	sink := newCaptureSink(false)
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.New(sink)))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer caller-token"}))
	if got, want := codes.Code(resp.GetStatus().GetCode()), codes.OK; got != want {
		t.Fatalf("status code = %v, want %v", got, want)
	}

	line := sink.find(t, "dropped mapped groups not permitted by the backend's group filter")
	if got, want := line.kv["host"], host; got != want {
		t.Errorf("host = %v, want %v", got, want)
	}
	if got, want := line.kv["user"], "bob"; got != want {
		t.Errorf("user = %v, want %v", got, want)
	}
	if got, want := line.kv["mode"], "self"; got != want {
		t.Errorf("mode = %v, want %v", got, want)
	}
	assertStringSliceField(t, line, "droppedGroups", []string{"/projects/evil/roles/owner", "/projects/p/custodians/viewer"})
	assertStringSliceField(t, line, "groups", []string{"/authenticated"})
	for _, entry := range sink.snapshot() {
		for key, value := range entry.kv {
			if s, ok := value.(string); ok && strings.Contains(s, "caller-token") {
				t.Errorf("log field %s leaks bearer token: %q", key, s)
			}
		}
	}
}

// TestCheckSelfModeNoDropNoLog asserts the drop line is not emitted when the
// filter removes nothing — the common case must not add a log line per request.
func TestCheckSelfModeNoDropNoLog(t *testing.T) {
	const host = "api.example.com"
	mapper, err := NewGroupMapper(DefaultGroupExpression("groups"))
	if err != nil {
		t.Fatalf("NewGroupMapper: %v", err)
	}
	auth := NewAuthenticator(&fakeVerifier{claims: map[string]any{"sub": "bob", "groups": []any{"/authenticated"}}}, mapper, Options{UsernameClaim: "sub", Filter: NewGroupFilter([]string{"/authenticated"}, nil)})
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:                 host,
		Authenticator:        auth,
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
	})
	reader := secretReader(t, credentialSecret("creds", "imp"))
	sink := newCaptureSink(false)
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.New(sink)))

	if resp := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer t"})); codes.Code(resp.GetStatus().GetCode()) != codes.OK {
		t.Fatalf("status code = %v, want OK", codes.Code(resp.GetStatus().GetCode()))
	}
	for _, entry := range sink.snapshot() {
		if strings.Contains(entry.msg, "dropped mapped groups") {
			t.Errorf("drop line emitted although nothing was dropped: %+v", entry)
		}
	}
}

// TestCheckRequireEmailVerifiedDenies asserts a Backend with
// spec.oidc.requireEmailVerified denies, 401, a token whose email_verified claim
// is not the boolean true, and allows one whose claim is true.
func TestCheckRequireEmailVerifiedDenies(t *testing.T) {
	const host = "api.example.com"
	tests := []struct {
		name          string
		emailVerified any
		wantOK        bool
	}{
		{name: "true", emailVerified: true, wantOK: true},
		{name: "false", emailVerified: false},
		{name: "string true", emailVerified: "true"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mapper, err := NewGroupMapper(DefaultGroupExpression("groups"))
			if err != nil {
				t.Fatalf("NewGroupMapper: %v", err)
			}
			auth := NewAuthenticator(&fakeVerifier{claims: map[string]any{
				"email": "alice@example.com", "email_verified": tc.emailVerified,
			}}, mapper, Options{UsernameClaim: "email", UsernamePrefix: "oidc:", RequireEmailVerified: true})
			store := NewStore()
			store.Set(testNamespace+"/backend", &Entry{
				Host:                 host,
				Authenticator:        auth,
				CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
			})
			reader := secretReader(t, credentialSecret("creds", "impersonator-token"))
			client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

			resp := mustCheck(t, client, checkRequest(host, map[string]string{
				"authorization": "Bearer caller-token",
			}))
			if !tc.wantOK {
				assertDenied(t, resp, typev3.StatusCode_Unauthorized)
				return
			}
			if got, want := codes.Code(resp.GetStatus().GetCode()), codes.OK; got != want {
				t.Fatalf("status code = %v, want %v", got, want)
			}
			assertHeaderOptions(t, resp.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
				overwriteHeader(headerImpersonateUser, "oidc:alice@example.com"),
				overwriteHeader(headerAuthorization, "Bearer impersonator-token"),
			})
		})
	}
}

// TestCheckRequirePrefixDeniesTokenWithoutPrefixes asserts a Backend with
// spec.requirePrefix whose Authenticator lacks a groups prefix denies every
// request, 401, rather than forwarding an unprefixed name.
func TestCheckRequirePrefixDeniesTokenWithoutPrefixes(t *testing.T) {
	const host = "api.example.com"
	mapper, err := NewGroupMapper(DefaultGroupExpression("groups"))
	if err != nil {
		t.Fatalf("NewGroupMapper: %v", err)
	}
	auth := NewAuthenticator(&fakeVerifier{claims: map[string]any{
		"sub": "alice", "groups": []any{"system:masters"},
	}}, mapper, Options{UsernameClaim: "sub", UsernamePrefix: "oidc:", RequirePrefix: true})
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:                 host,
		Authenticator:        auth,
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
	})
	reader := secretReader(t, credentialSecret("creds", "imp"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{
		"authorization": "Bearer caller",
	}))
	assertDenied(t, resp, typev3.StatusCode_Unauthorized)
}

// TestCheckRequirePrefixDeniesDelegatedMode asserts an Entry whose
// Authenticator requires prefixes denies delegated impersonation, 403, even
// when it also carries spec.impersonation and the actor is on its allowlist:
// the target named on the inbound headers was not derived by the authorizer.
func TestCheckRequirePrefixDeniesDelegatedMode(t *testing.T) {
	const host = "api.example.com"
	mapper, err := NewGroupMapper(DefaultGroupExpression("groups"))
	if err != nil {
		t.Fatalf("NewGroupMapper: %v", err)
	}
	auth := NewAuthenticator(&fakeVerifier{claims: map[string]any{
		"sub": "actor", "groups": []any{"platform-admins"},
	}}, mapper, Options{UsernameClaim: "sub", UsernamePrefix: "oidc:", GroupsPrefix: "oidc:", RequirePrefix: true})
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:                 host,
		Authenticator:        auth,
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
		Impersonation:        resolvedImpersonation([]string{"oidc:platform-admins"}, nil),
	})
	reader := secretReader(t, credentialSecret("creds", "imp"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{
		"authorization":    "Bearer caller",
		"impersonate-user": "system:admin",
	}))
	assertDenied(t, resp, typev3.StatusCode_Forbidden)

	// Self mode still works for the same Entry.
	resp = mustCheck(t, client, checkRequest(host, map[string]string{
		"authorization": "Bearer caller",
	}))
	if got, want := codes.Code(resp.GetStatus().GetCode()), codes.OK; got != want {
		t.Fatalf("self mode status code = %v, want %v", got, want)
	}
}
