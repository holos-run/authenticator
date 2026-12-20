package delegated

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/time/rate"

	"github.com/holos-run/api/delegation"
	delegationv1 "github.com/holos-run/api/gen/holos/console/delegation/v1"
)

const (
	testAudience  = "organizations/acme/clusters/east"
	testRequestID = "6571f678-b799-4a9d-8b70-fe727403bb5e"
)

// console is a console's discovery document and key set, served over TLS,
// and the key it signs with.
type console struct {
	srv  *httptest.Server
	mu   sync.Mutex
	keys []jose.JSONWebKey
	hits int
}

func newKey(t *testing.T, kid string) jose.JSONWebKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return jose.JSONWebKey{Key: priv, KeyID: kid, Algorithm: string(jose.EdDSA), Use: "sig"}
}

func newConsole(t *testing.T, keys ...jose.JSONWebKey) *console {
	t.Helper()
	c := &console{keys: keys}
	c.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": c.srv.URL, "jwks_uri": c.srv.URL + "/jwks"})
		case "/jwks":
			c.hits++
			var set jose.JSONWebKeySet
			for _, k := range c.keys {
				set.Keys = append(set.Keys, k.Public())
			}
			_ = json.NewEncoder(w).Encode(set)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(c.srv.Close)
	return c
}

func (c *console) publish(k jose.JSONWebKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keys = append(c.keys, k)
}

// claims returns the claims of a record of purpose for the HolosAgent
// holos-agent of project alpha, or the root alpha for a first write.
func claims(p delegation.Purpose, issuer string, now time.Time) delegation.Claims {
	c := delegation.Claims{
		Issuer: issuer, Audience: testAudience,
		Subject: "user_01OWNER", Email: "owner@example.com", EmailVerified: true,
		Purpose: p,
		ObjectRef: delegation.ObjectRef{
			Project: "alpha", Placement: "east",
			APIGroup: "console.holos.run", Kind: "HolosAgent", Name: "holos-agent",
		},
		Groups: []string{delegation.OwnerGroup("alpha")},
	}
	if p == delegation.PurposeFirstWrite {
		c.Kind, c.Name = "ProjectRoot", "alpha"
		c.Groups = []string{delegation.ClaimersGroup}
	}
	c.SetRequestID(testRequestID)
	c.SetIssueTime(now)
	return c
}

func sign(t *testing.T, c delegation.Claims, k jose.JSONWebKey) string {
	t.Helper()
	s, err := delegation.Sign(c, k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func agent() map[string]any {
	return map[string]any{
		"apiVersion": "console.holos.run/v1alpha1", "kind": "HolosAgent",
		"metadata": map[string]any{"name": "holos-agent", "namespace": "alpha", "annotations": map[string]any{"a": "b"}},
		"spec":     map[string]any{},
	}
}

func root() map[string]any {
	return map[string]any{
		"apiVersion": "console.holos.run/v1alpha1", "kind": "ProjectRoot",
		"metadata": map[string]any{"name": "alpha", "namespace": "alpha"},
		"spec":     map[string]any{"owners": []any{"owner@example.com"}},
	}
}

var testKinds = []Kind{
	{Group: "console.holos.run", Version: "v1alpha1", Kind: "HolosAgent", Resource: "holosagents", Namespaced: true},
	{Group: "console.holos.run", Version: "v1alpha1", Kind: "ProjectRoot", Resource: "projectroots"},
}

// backend is a Backend: it records each request and answers with code and
// body.
type backend struct {
	srv  *httptest.Server
	mu   sync.Mutex
	reqs []recorded
	code int
	body string
}

type recorded struct {
	method, path, query, auth, contentType string
	body                                   []byte
}

func newBackend(t *testing.T) *backend {
	t.Helper()
	b := &backend{code: 200, body: "{}"}
	b.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		b.mu.Lock()
		defer b.mu.Unlock()
		b.reqs = append(b.reqs, recorded{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization"), r.Header.Get("Content-Type"), body})
		w.WriteHeader(b.code)
		_, _ = io.WriteString(w, b.body)
	}))
	t.Cleanup(b.srv.Close)
	return b
}

func (b *backend) answer(code int, body string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.code, b.body = code, body
}

func (b *backend) last(t *testing.T) recorded {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.reqs) == 0 {
		t.Fatal("the Backend got no request")
	}
	return b.reqs[len(b.reqs)-1]
}

func (b *backend) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.reqs)
}

type fixture struct {
	console       *console
	writes, first *backend
	client        *Client
	key           jose.JSONWebKey
	keys          *Keys
	now           time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{key: newKey(t, "console-1"), now: time.Now().Truncate(time.Second)}
	f.console = newConsole(t, f.key)
	f.writes, f.first = newBackend(t), newBackend(t)
	hc := f.console.srv.Client()
	f.keys = NewKeys(f.console.srv.URL, hc)
	cl, err := New(Config{
		Issuer: f.console.srv.URL, Audience: testAudience, Keys: f.keys,
		Backends: Backends{Writes: f.writes.srv.URL, FirstWrite: f.first.srv.URL},
		Kinds:    testKinds, HTTP: hc, Limiter: rate.NewLimiter(rate.Inf, 1),
		Now: func() time.Time { return f.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	f.client = cl
	return f
}

func wantAnswer(t *testing.T, a *delegationv1.Answer, state delegationv1.Answer_State, reason delegationv1.Answer_Reason) {
	t.Helper()
	if a.GetState() != state || a.GetReason() != reason {
		t.Fatalf("answer %v %v %q; want %v %v", a.GetState(), a.GetReason(), a.GetMessage(), state, reason)
	}
}

// TestPresent checks what the client sends for each purpose: an apply of a
// contract write, with the record as the bearer token, a fixed field
// manager and the request id stamped on the object; a create of a first
// write at the first-write Backend, with no namespace on the cluster-scoped
// root and no annotation; and a delete of a contract delete, with no body.
func TestPresent(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	record := sign(t, claims(delegation.PurposeContractWrite, f.console.srv.URL, f.now), f.key)
	a := f.client.Present(ctx, record, agent())
	wantAnswer(t, a, delegationv1.Answer_STATE_APPLIED, delegationv1.Answer_REASON_UNSPECIFIED)
	if a.GetRequestId() != testRequestID || a.GetPurpose() != delegationv1.Purpose_PURPOSE_CONTRACT_WRITE || a.GetObject().GetName() != "holos-agent" {
		t.Fatalf("answer = %v", a)
	}
	r := f.writes.last(t)
	if r.method != http.MethodPatch || r.path != "/apis/console.holos.run/v1alpha1/namespaces/alpha/holosagents/holos-agent" ||
		r.query != "fieldManager=holos-broker&force=true" || r.auth != "Bearer "+record || r.contentType != "application/apply-patch+yaml" {
		t.Fatalf("contract write sent %+v", r)
	}
	var sent map[string]any
	if err := json.Unmarshal(r.body, &sent); err != nil {
		t.Fatal(err)
	}
	ann := sent["metadata"].(map[string]any)["annotations"].(map[string]any)
	if ann[RequestIDAnnotation] != testRequestID || ann["a"] != "b" {
		t.Fatalf("annotations sent %v", ann)
	}
	if _, ok := agent()["metadata"].(map[string]any)["annotations"].(map[string]any)[RequestIDAnnotation]; ok {
		t.Fatal("the caller's instance was changed")
	}

	record = sign(t, claims(delegation.PurposeFirstWrite, f.console.srv.URL, f.now), f.key)
	wantAnswer(t, f.client.Present(ctx, record, root()), delegationv1.Answer_STATE_APPLIED, delegationv1.Answer_REASON_UNSPECIFIED)
	r = f.first.last(t)
	if r.method != http.MethodPost || r.path != "/apis/console.holos.run/v1alpha1/projectroots" || r.query != "fieldManager=holos-broker" || r.contentType != "application/json" {
		t.Fatalf("first write sent %+v", r)
	}
	if err := json.Unmarshal(r.body, &sent); err != nil {
		t.Fatal(err)
	}
	meta := sent["metadata"].(map[string]any)
	if _, ok := meta["namespace"]; ok {
		t.Fatalf("a cluster-scoped root sent with a namespace: %v", meta)
	}
	if _, ok := meta["annotations"]; ok {
		t.Fatalf("a root sent with annotations: %v", meta)
	}

	record = sign(t, claims(delegation.PurposeContractDelete, f.console.srv.URL, f.now), f.key)
	wantAnswer(t, f.client.Present(ctx, record, nil), delegationv1.Answer_STATE_APPLIED, delegationv1.Answer_REASON_UNSPECIFIED)
	r = f.writes.last(t)
	if r.method != http.MethodDelete || r.path != "/apis/console.holos.run/v1alpha1/namespaces/alpha/holosagents/holos-agent" || len(r.body) != 0 || r.query != "" {
		t.Fatalf("contract delete sent %+v", r)
	}
}

// TestRefusedBeforeSending checks that a record or an instance the client
// can tell is wrong is refused with a precise reason, and nothing is sent.
func TestRefusedBeforeSending(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	other := newKey(t, "not-the-consoles")
	good := func(p delegation.Purpose) delegation.Claims { return claims(p, f.console.srv.URL, f.now) }
	for _, tt := range []struct {
		name     string
		record   func() string
		instance map[string]any
		reason   delegationv1.Answer_Reason
	}{
		{"another cluster's record", func() string {
			c := good(delegation.PurposeContractWrite)
			c.Audience = "organizations/acme/clusters/west"
			return sign(t, c, f.key)
		}, agent(), delegationv1.Answer_REASON_WRONG_AUDIENCE},
		{"an expired record", func() string {
			c := good(delegation.PurposeContractWrite)
			c.SetIssueTime(f.now.Add(-delegation.Lifetime - time.Minute))
			return sign(t, c, f.key)
		}, agent(), delegationv1.Answer_REASON_RECORD_EXPIRED},
		{"a key not in the key set", func() string { return sign(t, good(delegation.PurposeContractWrite), other) }, agent(), delegationv1.Answer_REASON_BAD_SIGNATURE},
		{"another console's record", func() string {
			c := good(delegation.PurposeContractWrite)
			c.Issuer = "https://console.example.com"
			return sign(t, c, f.key)
		}, agent(), delegationv1.Answer_REASON_WRONG_ISSUER},
		{"an instance of another name", func() string { return sign(t, good(delegation.PurposeContractWrite), f.key) }, func() map[string]any {
			o := agent()
			o["metadata"].(map[string]any)["name"] = "other"
			return o
		}(), delegationv1.Answer_REASON_OBJECT_MISMATCH},
		{"an instance in another namespace", func() string { return sign(t, good(delegation.PurposeContractWrite), f.key) }, func() map[string]any {
			o := agent()
			o["metadata"].(map[string]any)["namespace"] = "beta"
			return o
		}(), delegationv1.Answer_REASON_OBJECT_MISMATCH},
		{"a write with no instance", func() string { return sign(t, good(delegation.PurposeContractWrite), f.key) }, nil, delegationv1.Answer_REASON_PURPOSE_MISMATCH},
		{"a delete with an instance", func() string { return sign(t, good(delegation.PurposeContractDelete), f.key) }, agent(), delegationv1.Answer_REASON_PURPOSE_MISMATCH},
		{"an owner change", func() string {
			c := good(delegation.PurposeOwnerChange)
			c.APIGroup, c.Kind, c.Name, c.Groups = "", "", "", nil
			c.Owners, c.OwnersGeneration = []string{"owner@example.com"}, 1
			return sign(t, c, f.key)
		}, nil, delegationv1.Answer_REASON_PURPOSE_MISMATCH},
		{"a kind the broker does not write", func() string {
			c := good(delegation.PurposeContractWrite)
			c.Kind = "Widget"
			return sign(t, c, f.key)
		}, func() map[string]any {
			o := agent()
			o["kind"] = "Widget"
			return o
		}(), delegationv1.Answer_REASON_INVALID_INSTANCE},
		{"not a record", func() string { return "not.a.record" }, agent(), delegationv1.Answer_REASON_BAD_SIGNATURE},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := f.writes.count() + f.first.count()
			a := f.client.Present(ctx, tt.record(), tt.instance)
			wantAnswer(t, a, delegationv1.Answer_STATE_REFUSED, tt.reason)
			if got := f.writes.count() + f.first.count(); got != before {
				t.Fatalf("sent %d requests for a record refused before sending", got-before)
			}
		})
	}
	// A record that does not verify still names its request.
	a := f.client.Present(ctx, sign(t, good(delegation.PurposeContractWrite), other), agent())
	if a.GetRequestId() != testRequestID {
		t.Fatalf("the answer of an unverified record names request %q", a.GetRequestId())
	}
}

// TestOutcomes checks the answer the client gives for each answer of the
// Backend, telling the authenticator's 401, the API server's 403 and an
// admission refusal apart.
func TestOutcomes(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	write := sign(t, claims(delegation.PurposeContractWrite, f.console.srv.URL, f.now), f.key)
	del := sign(t, claims(delegation.PurposeContractDelete, f.console.srv.URL, f.now), f.key)
	first := sign(t, claims(delegation.PurposeFirstWrite, f.console.srv.URL, f.now), f.key)
	vap := `{"kind":"Status","code":403,"reason":"Forbidden","message":"holosagents.console.holos.run \"holos-agent\" is forbidden: ValidatingAdmissionPolicy 'project-root-pairing' with binding 'project-root-pairing' denied request: pairing: oidc:owner@example.com is not an owner"}`
	for _, tt := range []struct {
		name     string
		record   string
		instance map[string]any
		backend  *backend
		code     int
		body     string
		state    delegationv1.Answer_State
		reason   delegationv1.Answer_Reason
	}{
		{"the authenticator refuses", write, agent(), f.writes, 401, `{"message":"Unauthorized"}`, delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_AUTHENTICATOR_REFUSED},
		{"RBAC refuses", write, agent(), f.writes, 403, `{"kind":"Status","code":403,"reason":"Forbidden","message":"configmaps is forbidden: User cannot impersonate-on:user-info:patch"}`, delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_FORBIDDEN},
		{"a policy refuses", write, agent(), f.writes, 403, vap, delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_ADMISSION_REFUSED},
		{"a policy finds it invalid", write, agent(), f.writes, 422, `{"code":422,"reason":"Invalid","message":"ValidatingAdmissionPolicy 'x' denied request"}`, delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_ADMISSION_REFUSED},
		{"a webhook refuses", write, agent(), f.writes, 400, `{"code":400,"message":"admission webhook \"v.example.com\" denied the request: no"}`, delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_ADMISSION_REFUSED},
		{"the schema refuses", write, agent(), f.writes, 422, `{"code":422,"reason":"Invalid","message":"HolosAgent.console.holos.run \"holos-agent\" is invalid: spec.x: Unsupported value"}`, delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_INVALID_INSTANCE},
		{"the name is reserved", first, root(), f.first, 422, `{"code":422,"message":"ValidatingAdmissionPolicy 'project-root-names' with binding 'project-root-names' denied request: The name alpha is taken by the platform"}`, delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_NAME_RESERVED},
		{"the root exists", first, root(), f.first, 409, `{"code":409,"reason":"AlreadyExists","message":"exists"}`, delegationv1.Answer_STATE_APPLIED, delegationv1.Answer_REASON_UNSPECIFIED},
		{"a delete of an object gone", del, nil, f.writes, 404, `{"code":404,"reason":"NotFound"}`, delegationv1.Answer_STATE_APPLIED, delegationv1.Answer_REASON_UNSPECIFIED},
		{"a write the server cannot find", write, agent(), f.writes, 404, `{"code":404,"reason":"NotFound","message":"the server could not find the requested resource"}`, delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_UNSPECIFIED},
		{"the API server fails", write, agent(), f.writes, 503, `{"code":503}`, delegationv1.Answer_STATE_FAILED, delegationv1.Answer_REASON_CLUSTER_UNAVAILABLE},
		{"the API server is busy", write, agent(), f.writes, 429, `{"code":429}`, delegationv1.Answer_STATE_FAILED, delegationv1.Answer_REASON_CLUSTER_UNAVAILABLE},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.backend.answer(tt.code, tt.body)
			wantAnswer(t, f.client.Present(ctx, tt.record, tt.instance), tt.state, tt.reason)
		})
	}
	// A Backend that cannot be reached leaves the request standing.
	f.writes.srv.Close()
	wantAnswer(t, f.client.Present(ctx, write, agent()), delegationv1.Answer_STATE_FAILED, delegationv1.Answer_REASON_CLUSTER_UNAVAILABLE)
}

// TestKeyRotation checks that a record signed by a key the console
// published after the client fetched its set verifies once the client
// fetches it again, which it does at most once in RefreshInterval.
func TestKeyRotation(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	clock := f.now
	f.keys.now = func() time.Time { return clock }
	if err := f.keys.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	rotated := newKey(t, "console-2")
	f.console.publish(rotated)
	record := sign(t, claims(delegation.PurposeContractWrite, f.console.srv.URL, f.now), rotated)
	hits := f.console.hits
	wantAnswer(t, f.client.Present(ctx, record, agent()), delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_BAD_SIGNATURE)
	if f.console.hits != hits {
		t.Fatal("fetched the key set again within RefreshInterval")
	}
	clock = clock.Add(RefreshInterval)
	wantAnswer(t, f.client.Present(ctx, record, agent()), delegationv1.Answer_STATE_APPLIED, delegationv1.Answer_REASON_UNSPECIFIED)
	if !strings.Contains(f.writes.last(t).auth, record) {
		t.Fatal("the rotated record was not sent")
	}
}

// TestNew checks the Config New refuses.
func TestNew(t *testing.T) {
	keys := NewKeys("https://console.example.com", nil)
	good := Config{Issuer: "https://console.example.com", Audience: testAudience, Keys: keys,
		Backends: Backends{Writes: "https://w.example.com", FirstWrite: "https://f.example.com"}, Kinds: testKinds}
	if _, err := New(good); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(c *Config){
		"no issuer":         func(c *Config) { c.Issuer = "" },
		"no keys":           func(c *Config) { c.Keys = nil },
		"no first write":    func(c *Config) { c.Backends.FirstWrite = "" },
		"an http Backend":   func(c *Config) { c.Backends.Writes = "http://w.example.com" },
		"a Backend path":    func(c *Config) { c.Backends.Writes = "https://w.example.com/api" },
		"a kind of no verb": func(c *Config) { c.Kinds = []Kind{{Group: "g.example.com", Kind: "K"}} },
	} {
		c := good
		f(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: New accepted it", name)
		}
	}
}

// TestFirstWriteReplay checks that a first write that meets a root of its
// name counts as done only for the same first owner, when the client can
// read roots.
func TestFirstWriteReplay(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	var owners []string
	var readErr error
	f.client.c.RootOwners = func(_ context.Context, name string) ([]string, error) {
		if name != "alpha" {
			t.Errorf("read the owners of root %q", name)
		}
		return owners, readErr
	}
	first := sign(t, claims(delegation.PurposeFirstWrite, f.console.srv.URL, f.now), f.key)
	f.first.answer(409, `{"code":409,"reason":"AlreadyExists","message":"exists"}`)

	owners = []string{"owner@example.com", "second@example.com"}
	wantAnswer(t, f.client.Present(ctx, first, root()), delegationv1.Answer_STATE_APPLIED, delegationv1.Answer_REASON_UNSPECIFIED)
	owners = []string{"someone@example.com", "owner@example.com"}
	wantAnswer(t, f.client.Present(ctx, first, root()), delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_NAME_RESERVED)
	owners, readErr = nil, io.ErrUnexpectedEOF
	wantAnswer(t, f.client.Present(ctx, first, root()), delegationv1.Answer_STATE_FAILED, delegationv1.Answer_REASON_CLUSTER_UNAVAILABLE)
}
