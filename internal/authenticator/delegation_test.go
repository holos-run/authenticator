package authenticator

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	"google.golang.org/grpc/codes"

	authenticatorv1alpha1 "go.holos.run/authenticator/api/authenticator/v1alpha1"
)

// The tests in this file model the delegation record the Holos Console signs
// and the two Backends that accept it: one for delegated writes and one for
// first writes. They use the record's claim names and values as literals, so
// the authenticator keeps no dependency on the record's Go package.
const (
	recordAudience  = "organizations/example/clusters/demo"
	recordKID       = "test-delegation-key"
	purposeClaim    = "holos_purpose"
	ownerGroup      = "/projects/checkout/roles/owner"
	claimersGroup   = "/projects/claimers"
	extraKeyProject = "delegated.holos.run/project"
)

// writesRule and firstWriteRule are the purpose rules of the two Backends.
var (
	writesRule     = authenticatorv1alpha1.RequiredClaim{Claim: purposeClaim, Values: []string{"contract-write", "contract-delete"}}
	firstWriteRule = authenticatorv1alpha1.RequiredClaim{Claim: purposeClaim, Values: []string{"first-write"}}
)

// recordClaims returns the claims of a delegation record of the given purpose
// and group, issued by issuer, valid at now.
func recordClaims(issuer, purpose, group string, now time.Time) map[string]any {
	return map[string]any{
		"iss":              issuer,
		"aud":              recordAudience,
		"sub":              "user_01EXAMPLE",
		"email":            "alice@example.com",
		"email_verified":   true,
		"groups":           []string{group},
		"holos_purpose":    purpose,
		"holos_project":    "checkout",
		"holos_placement":  "default",
		"holos_api_group":  "example.holos.run",
		"holos_kind":       "Database",
		"holos_name":       "orders",
		"holos_request_id": "00000000-0000-4000-8000-000000000001",
		"jti":              "00000000-0000-4000-8000-000000000001",
		"iat":              now.Add(-time.Second).Unix(),
		"exp":              now.Add(10 * time.Minute).Unix(),
	}
}

// delegatedBackend builds an Authenticator configured as the distro
// configures a delegated Backend: email username, verified email, oidc:
// prefixes, the purpose rule, a group allowlist and the record's object as
// extras.
func delegatedBackend(t *testing.T, verifier TokenVerifier, rule authenticatorv1alpha1.RequiredClaim, anyOf []string) *Authenticator {
	t.Helper()
	mapper, err := NewGroupMapper(DefaultGroupExpression("groups"))
	if err != nil {
		t.Fatalf("NewGroupMapper: %v", err)
	}
	return NewAuthenticator(verifier, mapper, Options{
		UsernameClaim:        "email",
		UsernamePrefix:       "oidc:",
		GroupsPrefix:         "oidc:",
		RequireEmailVerified: true,
		RequirePrefix:        true,
		RequiredClaims:       []authenticatorv1alpha1.RequiredClaim{rule},
		Filter:               NewGroupFilter(anyOf, nil),
		Extra: []authenticatorv1alpha1.ExtraMapping{
			{Key: extraKeyProject, ValueClaim: "holos_project"},
			{Key: "delegated.holos.run/kind", ValueClaim: "holos_kind"},
			{Key: "delegated.holos.run/name", ValueClaim: "holos_name"},
			{Key: "delegated.holos.run/request-id", ValueClaim: "holos_request_id"},
		},
	})
}

// newEd25519 returns an Ed25519 key pair and the JWKS that publishes it the
// way the console does: OKP, alg EdDSA, use sig, with a kid.
func newEd25519(t *testing.T) (ed25519.PrivateKey, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating Ed25519 key: %v", err)
	}
	return priv, marshalJWKS(t, jose.JSONWebKey{Key: pub, KeyID: recordKID, Algorithm: string(jose.EdDSA), Use: "sig"})
}

// TestRequiredClaims covers each shape of a required claim.
func TestRequiredClaims(t *testing.T) {
	rules := []authenticatorv1alpha1.RequiredClaim{writesRule, {Claim: "tenant", Values: []string{"a"}}}
	tests := []struct {
		name    string
		claims  map[string]any
		wantErr string
	}{
		{name: "every claim allowed", claims: map[string]any{purposeClaim: "contract-delete", "tenant": "a"}},
		{name: "value not allowed", claims: map[string]any{purposeClaim: "first-write", "tenant": "a"}, wantErr: `"holos_purpose" is "first-write"`},
		{name: "missing", claims: map[string]any{"tenant": "a"}, wantErr: `missing the required "holos_purpose"`},
		{name: "null", claims: map[string]any{purposeClaim: nil, "tenant": "a"}, wantErr: "missing the required"},
		{name: "not a string", claims: map[string]any{purposeClaim: []any{"contract-write"}, "tenant": "a"}, wantErr: "not a string"},
		{name: "case differs", claims: map[string]any{purposeClaim: "Contract-Write", "tenant": "a"}, wantErr: "does not accept"},
		{name: "second rule fails", claims: map[string]any{purposeClaim: "contract-write", "tenant": "b"}, wantErr: `"tenant" is "b"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := requiredClaims(tc.claims, rules)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("requiredClaims: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("requiredClaims = %v, want an error containing %q", err, tc.wantErr)
			}
		})
	}
	if err := requiredClaims(map[string]any{}, nil); err != nil {
		t.Fatalf("requiredClaims with no rules = %v, want nil", err)
	}
}

// TestDelegationRecordBackends signs records with an Ed25519 key, discovers
// the issuer the way a Backend does, and checks that each Backend accepts only
// its own purposes and group, maps the object to extras, and refuses with a
// reason.
func TestDelegationRecordBackends(t *testing.T) {
	priv, jwks := newEd25519(t)
	srv, _ := mutableJWKSDiscoveryServer(t, []string{string(jose.EdDSA)}, jwks)
	verifier, err := DiscoverVerifier(context.Background(), srv.URL, recordAudience, nil)
	if err != nil {
		t.Fatalf("DiscoverVerifier: %v", err)
	}
	writes := delegatedBackend(t, verifier, writesRule, []string{"oidc:" + ownerGroup})
	first := delegatedBackend(t, verifier, firstWriteRule, []string{"oidc:" + claimersGroup})
	now := time.Now()
	sign := func(claims map[string]any) string {
		return signWithKID(t, priv, jose.EdDSA, recordKID, claims)
	}

	t.Run("writes accepts a contract write", func(t *testing.T) {
		id, err := writes.Authenticate(context.Background(), sign(recordClaims(srv.URL, "contract-write", ownerGroup, now)))
		if err != nil {
			t.Fatalf("Authenticate: %v", err)
		}
		if id.Username != "oidc:alice@example.com" {
			t.Errorf("username = %q", id.Username)
		}
		if !reflect.DeepEqual(id.Groups, []string{"oidc:" + ownerGroup}) {
			t.Errorf("groups = %v", id.Groups)
		}
		want := map[string]string{
			extraKeyProject:                  "checkout",
			"delegated.holos.run/kind":       "Database",
			"delegated.holos.run/name":       "orders",
			"delegated.holos.run/request-id": "00000000-0000-4000-8000-000000000001",
		}
		if !reflect.DeepEqual(id.Extra, want) {
			t.Errorf("extra = %v, want %v", id.Extra, want)
		}
	})

	t.Run("writes accepts a contract delete", func(t *testing.T) {
		if _, err := writes.Authenticate(context.Background(), sign(recordClaims(srv.URL, "contract-delete", ownerGroup, now))); err != nil {
			t.Fatalf("Authenticate: %v", err)
		}
	})

	t.Run("first write accepts a first write", func(t *testing.T) {
		id, err := first.Authenticate(context.Background(), sign(recordClaims(srv.URL, "first-write", claimersGroup, now)))
		if err != nil {
			t.Fatalf("Authenticate: %v", err)
		}
		if !reflect.DeepEqual(id.Groups, []string{"oidc:" + claimersGroup}) {
			t.Errorf("groups = %v", id.Groups)
		}
	})

	t.Run("the writes group is dropped at the first-write backend", func(t *testing.T) {
		// A first-write record never carries an owner group, but if one did the
		// allowlist would forward nothing beyond the claimers group.
		id, err := first.Authenticate(context.Background(), sign(recordClaims(srv.URL, "first-write", ownerGroup, now)))
		if err != nil {
			t.Fatalf("Authenticate: %v", err)
		}
		if len(id.Groups) != 0 || !reflect.DeepEqual(id.DroppedGroups, []string{"oidc:" + ownerGroup}) {
			t.Errorf("groups = %v, dropped = %v", id.Groups, id.DroppedGroups)
		}
	})

	refusals := []struct {
		name   string
		auth   *Authenticator
		token  func() string
		reason string
	}{
		{
			name:   "first write refused at writes",
			auth:   writes,
			token:  func() string { return sign(recordClaims(srv.URL, "first-write", claimersGroup, now)) },
			reason: ReasonRequiredClaim,
		},
		{
			name:   "owner change refused at writes",
			auth:   writes,
			token:  func() string { return sign(recordClaims(srv.URL, "owner-change", ownerGroup, now)) },
			reason: ReasonRequiredClaim,
		},
		{
			name:   "contract write refused at first write",
			auth:   first,
			token:  func() string { return sign(recordClaims(srv.URL, "contract-write", ownerGroup, now)) },
			reason: ReasonRequiredClaim,
		},
		{
			name: "no purpose refused",
			auth: writes,
			token: func() string {
				c := recordClaims(srv.URL, "contract-write", ownerGroup, now)
				delete(c, purposeClaim)
				return sign(c)
			},
			reason: ReasonRequiredClaim,
		},
		{
			name: "unverified email refused",
			auth: writes,
			token: func() string {
				c := recordClaims(srv.URL, "contract-write", ownerGroup, now)
				c["email_verified"] = false
				return sign(c)
			},
			reason: ReasonEmailNotVerified,
		},
		{
			name: "expired refused",
			auth: writes,
			token: func() string {
				c := recordClaims(srv.URL, "contract-write", ownerGroup, now.Add(-time.Hour))
				return sign(c)
			},
			reason: ReasonTokenExpired,
		},
		{
			name: "another cluster refused",
			auth: writes,
			token: func() string {
				c := recordClaims(srv.URL, "contract-write", ownerGroup, now)
				c["aud"] = "organizations/example/clusters/other"
				return sign(c)
			},
			reason: ReasonWrongAudience,
		},
		{
			name: "another issuer refused",
			auth: writes,
			token: func() string {
				return sign(recordClaims("https://console.example.test", "contract-write", ownerGroup, now))
			},
			reason: ReasonWrongIssuer,
		},
		{
			name: "another key refused",
			auth: writes,
			token: func() string {
				other, _ := newEd25519(t)
				return signWithKID(t, other, jose.EdDSA, recordKID, recordClaims(srv.URL, "contract-write", ownerGroup, now))
			},
			reason: ReasonBadSignature,
		},
		{
			name:   "garbage refused",
			auth:   writes,
			token:  func() string { return "not-a-jwt" },
			reason: ReasonMalformedToken,
		},
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			id, err := tc.auth.Authenticate(context.Background(), tc.token())
			if err == nil {
				t.Fatalf("Authenticate = %+v, want a refusal", id)
			}
			if got := RefusalReason(err); got != tc.reason {
				t.Fatalf("RefusalReason = %q, want %q (error: %v)", got, tc.reason, err)
			}
		})
	}
}

// TestRefusalReasonUnknown asserts an error with no reason reads as
// invalid_token, and that the wrapped error stays reachable.
func TestRefusalReasonUnknown(t *testing.T) {
	if got := RefusalReason(errors.New("boom")); got != ReasonInvalidToken {
		t.Fatalf("RefusalReason = %q, want %q", got, ReasonInvalidToken)
	}
	inner := errors.New("inner")
	if err := refuse(ReasonGroupMapping, inner); !errors.Is(err, inner) {
		t.Fatalf("refuse does not unwrap to its error")
	}
}

// TestCheckLogsRefusalAtDefaultLevel asserts a refused token is a 401 and that
// the Check path logs why at the default level, without the token.
func TestCheckLogsRefusalAtDefaultLevel(t *testing.T) {
	const host = "delegated-writes.example.com"
	var (
		mu    sync.Mutex
		lines []string
	)
	log := funcr.New(func(prefix, args string) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, args)
	}, funcr.Options{Verbosity: 0})

	claims := map[string]any{"email": "alice@example.com", "email_verified": true, purposeClaim: "owner-change"}
	mapper, err := NewGroupMapper(DefaultGroupExpression("groups"))
	if err != nil {
		t.Fatalf("NewGroupMapper: %v", err)
	}
	auth := NewAuthenticator(&fakeVerifier{claims: claims}, mapper, Options{
		UsernameClaim:  "email",
		RequiredClaims: []authenticatorv1alpha1.RequiredClaim{writesRule},
	})
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:                 host,
		Authenticator:        auth,
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
	})
	reader := secretReader(t, credentialSecret("creds", "imp"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", log))

	const token = "secret-record-value"
	resp := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer " + token}))
	if got, want := codes.Code(resp.GetStatus().GetCode()), codes.PermissionDenied; got != want {
		t.Fatalf("status code = %v, want %v", got, want)
	}
	if got := resp.GetDeniedResponse().GetStatus().GetCode().String(); got != "Unauthorized" {
		t.Fatalf("HTTP status = %s, want Unauthorized", got)
	}

	mu.Lock()
	defer mu.Unlock()
	all := strings.Join(lines, "\n")
	for _, want := range []string{
		`"msg"="denying request: token refused"`,
		fmt.Sprintf(`"host"=%q`, host),
		`"reason"="required_claim"`,
		`owner-change`,
	} {
		if !strings.Contains(all, want) {
			t.Errorf("log does not contain %s:\n%s", want, all)
		}
	}
	if strings.Contains(all, token) {
		t.Errorf("log contains the token:\n%s", all)
	}
}

// TestCheckDelegatedRecordHeaders asserts the Check path turns an accepted
// record into the person, their one group and the record's object as extras,
// each domain-qualified extra key carried with its '/' as %2F.
func TestCheckDelegatedRecordHeaders(t *testing.T) {
	const host = "delegated-writes.example.com"
	claims := recordClaims("https://console.example.test", "contract-write", ownerGroup, time.Now())
	claims["groups"] = []any{ownerGroup}
	auth := delegatedBackend(t, &fakeVerifier{claims: claims}, writesRule, []string{"oidc:" + ownerGroup})
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:                 host,
		Authenticator:        auth,
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
	})
	reader := secretReader(t, credentialSecret("creds", "imp"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", logr.Discard()))

	resp := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer record"}))
	if got, want := codes.Code(resp.GetStatus().GetCode()), codes.OK; got != want {
		t.Fatalf("status code = %v, want %v", got, want)
	}
	assertHeaderOptions(t, resp.GetOkResponse().GetHeaders(), []*corev3.HeaderValueOption{
		overwriteHeader(headerImpersonateUser, "oidc:alice@example.com"),
		overwriteHeader(defaultGroupsHeader, "oidc:"+ownerGroup),
		overwriteHeader("Impersonate-Extra-delegated.holos.run%2Fkind", "Database"),
		overwriteHeader("Impersonate-Extra-delegated.holos.run%2Fname", "orders"),
		overwriteHeader("Impersonate-Extra-delegated.holos.run%2Fproject", "checkout"),
		overwriteHeader("Impersonate-Extra-delegated.holos.run%2Frequest-id", "00000000-0000-4000-8000-000000000001"),
		overwriteHeader(headerAuthorization, "Bearer imp"),
	})
}

// TestClaimValuesRefuseControlCharacters asserts a username, UID or extra
// claim holding a control character or invalid UTF-8 is refused, since each
// becomes a header value, and that ordinary Unicode passes.
func TestClaimValuesRefuseControlCharacters(t *testing.T) {
	bad := map[string]string{
		"LF":        "orders\nImpersonate-Group: system:masters",
		"CR":        "orders\r",
		"NUL":       "orders\x00",
		"tab":       "orders\t",
		"DEL":       "orders\x7f",
		"C1":        "orders\u0085",
		"bad UTF-8": "orders\xff",
	}
	mapper, err := NewGroupMapper(DefaultGroupExpression("groups"))
	if err != nil {
		t.Fatalf("NewGroupMapper: %v", err)
	}
	for name, value := range bad {
		for _, field := range []string{"email", "sub", "holos_name"} {
			t.Run(name+"/"+field, func(t *testing.T) {
				claims := map[string]any{"email": "alice@example.com", "sub": "user_01", "holos_name": "orders"}
				claims[field] = value
				auth := NewAuthenticator(&fakeVerifier{claims: claims}, mapper, Options{
					UsernameClaim: "email",
					UIDClaim:      "sub",
					Extra:         []authenticatorv1alpha1.ExtraMapping{{Key: "delegated.holos.run/name", ValueClaim: "holos_name"}},
				})
				id, err := auth.Authenticate(context.Background(), "raw-token")
				if err == nil {
					t.Fatalf("Authenticate = %+v, want a refusal", id)
				}
				if !strings.Contains(err.Error(), field) {
					t.Errorf("error %q does not name the claim %q", err, field)
				}
			})
		}
	}
	claims := map[string]any{"email": "ålice@example.com", "sub": "user_01", "holos_name": "ördërs"}
	auth := NewAuthenticator(&fakeVerifier{claims: claims}, mapper, Options{
		UsernameClaim: "email",
		Extra:         []authenticatorv1alpha1.ExtraMapping{{Key: "name", ValueClaim: "holos_name"}},
	})
	if _, err := auth.Authenticate(context.Background(), "raw-token"); err != nil {
		t.Fatalf("Authenticate with Unicode letters: %v", err)
	}
}

// TestRefusalLimiter asserts the first refusal for a host is logged, later
// ones within refusalLogInterval are suppressed and counted, and the next line
// after the interval reports the count. Hosts are limited separately.
func TestRefusalLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := &refusalLimiter{now: func() time.Time { return now }}
	step := func(host string, wantOK bool, wantSuppressed int) {
		t.Helper()
		ok, suppressed := l.allow(host)
		if ok != wantOK || suppressed != wantSuppressed {
			t.Fatalf("allow(%q) at %v = %v, %d; want %v, %d", host, now.Unix(), ok, suppressed, wantOK, wantSuppressed)
		}
	}
	step("a", true, 0)
	step("a", false, 0)
	step("b", true, 0)
	now = now.Add(refusalLogInterval - time.Millisecond)
	step("a", false, 0)
	step("a", false, 0)
	now = now.Add(time.Millisecond)
	step("a", true, 3)
	step("a", false, 0)
	now = now.Add(refusalLogInterval)
	step("a", true, 1)
	step("b", true, 0)
}

// TestCheckRateLimitsRefusalLog asserts the Check path logs the first refusal
// for a host and suppresses the next within the interval, while every one is
// still a 401.
func TestCheckRateLimitsRefusalLog(t *testing.T) {
	const host = "delegated-writes.example.com"
	var (
		mu    sync.Mutex
		lines []string
	)
	log := funcr.New(func(_, args string) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, args)
	}, funcr.Options{})
	auth := NewAuthenticator(&fakeVerifier{err: errors.New("oidc: malformed jwt: boom")}, nil, Options{})
	store := NewStore()
	store.Set(testNamespace+"/backend", &Entry{
		Host:                 host,
		Authenticator:        auth,
		CredentialsSecretRef: authenticatorv1alpha1.SecretReference{Name: "creds"},
	})
	reader := secretReader(t, credentialSecret("creds", "imp"))
	client := serveCheck(t, NewCheckServer(store, reader, nil, testNamespace, "", log))
	for i := 0; i < 5; i++ {
		resp := mustCheck(t, client, checkRequest(host, map[string]string{"authorization": "Bearer x"}))
		if got := resp.GetDeniedResponse().GetStatus().GetCode().String(); got != "Unauthorized" {
			t.Fatalf("request %d: HTTP status = %s, want Unauthorized", i, got)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	n := 0
	for _, l := range lines {
		if strings.Contains(l, "token refused") {
			n++
			if !strings.Contains(l, `"reason"="malformed_token"`) || !strings.Contains(l, `"suppressed"=0`) {
				t.Errorf("refusal line = %s", l)
			}
		}
	}
	if n != 1 {
		t.Fatalf("logged %d refusal lines for 5 refusals within the interval, want 1:\n%s", n, strings.Join(lines, "\n"))
	}
}
