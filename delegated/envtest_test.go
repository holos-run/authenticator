package delegated

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/time/rate"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/holos-run/api/delegation"
	delegationv1 "github.com/holos-run/api/gen/holos/console/delegation/v1"
)

// TestAgainstAPIServer presents records through a stand-in Backend to a
// real kube-apiserver: the stand-in takes the record as its bearer token
// and impersonates the person it names, with the project's owner group, as
// the authenticator's Backend does. It checks that the paths the client
// builds without discovery and its server-side apply work on the real API
// server: the object is created with the request id annotation, applied
// again harmlessly, refused by RBAC for a person with no rights and by an
// admission policy, deleted, and deleted again harmlessly.
//
// It needs kube-apiserver and etcd: `make test` provides them.
func TestAgainstAPIServer(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("no kube-apiserver: set KUBEBUILDER_ASSETS, as make test does")
	}
	env := &envtest.Environment{}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	admin, err := rest.HTTPClientFor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	host := strings.TrimRight(cfg.Host, "/")
	apiURL, err := url.Parse(host)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string, body any) int {
		t.Helper()
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, host+path, strings.NewReader(string(b)))
		req.Header.Set("Content-Type", "application/json")
		resp, err := admin.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode
	}
	for _, o := range []struct {
		path string
		body any
	}{
		{"/apis/apiextensions.k8s.io/v1/customresourcedefinitions", map[string]any{
			"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
			"metadata": map[string]any{"name": "holosagents.console.holos.run"},
			"spec": map[string]any{
				"group": "console.holos.run", "scope": "Namespaced",
				"names": map[string]any{"kind": "HolosAgent", "plural": "holosagents", "singular": "holosagent", "listKind": "HolosAgentList"},
				"versions": []any{map[string]any{"name": "v1alpha1", "served": true, "storage": true, "schema": map[string]any{
					"openAPIV3Schema": map[string]any{"type": "object", "properties": map[string]any{
						"spec": map[string]any{"type": "object", "x-kubernetes-preserve-unknown-fields": true},
					}},
				}}},
			},
		}},
		{"/api/v1/namespaces", map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "alpha"}}},
		{"/apis/rbac.authorization.k8s.io/v1/clusterroles", map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": map[string]any{"name": "holosagent-writer"},
			"rules": []any{map[string]any{"apiGroups": []any{"console.holos.run"}, "resources": []any{"holosagents"}, "verbs": []any{"get", "create", "patch", "delete"}}},
		}},
		{"/apis/rbac.authorization.k8s.io/v1/namespaces/alpha/rolebindings", map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": map[string]any{"name": "alpha-owners", "namespace": "alpha"},
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "holosagent-writer"},
			"subjects": []any{map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": "oidc:/projects/alpha/roles/owner"}},
		}},
		{"/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies", map[string]any{
			"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy", "metadata": map[string]any{"name": "no-refused"},
			"spec": map[string]any{
				"failurePolicy": "Fail",
				"matchConstraints": map[string]any{"resourceRules": []any{map[string]any{
					"apiGroups": []any{"console.holos.run"}, "apiVersions": []any{"*"}, "operations": []any{"CREATE", "UPDATE"}, "resources": []any{"holosagents"},
				}}},
				"validations": []any{map[string]any{"expression": "object.spec.?refuse.orValue('') != 'yes'", "message": "refused by the test policy"}},
			},
		}},
		{"/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings", map[string]any{
			"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding", "metadata": map[string]any{"name": "no-refused"},
			"spec": map[string]any{"policyName": "no-refused", "validationActions": []any{"Deny"}},
		}},
	} {
		if code := do(http.MethodPost, o.path, o.body); code != http.StatusCreated {
			t.Fatalf("create %s: %d", o.path, code)
		}
	}
	waitUntil(t, func() bool {
		return do(http.MethodGet, "/apis/console.holos.run/v1alpha1/namespaces/alpha/holosagents", nil) == 200
	})

	// The stand-in Backend: the person the record names, impersonated.
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(apiURL)
			r.Out.Host = apiURL.Host
			var c delegation.Claims
			if jws, err := jose.ParseSignedCompact(strings.TrimPrefix(r.In.Header.Get("Authorization"), "Bearer "), delegation.Algorithms); err == nil {
				_ = json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &c)
			}
			r.Out.Header.Del("Authorization")
			r.Out.Header.Set("Impersonate-User", "oidc:"+c.Email)
			for _, g := range c.Groups {
				r.Out.Header.Add("Impersonate-Group", "oidc:"+g)
			}
		},
		Transport: admin.Transport,
	}
	backend := httptest.NewTLSServer(proxy)
	t.Cleanup(backend.Close)

	key := newKey(t, "console-1")
	con := newConsole(t, key)
	now := time.Now().Truncate(time.Second)
	hc := backend.Client()
	cl, err := New(Config{
		Issuer: con.srv.URL, Audience: testAudience, Keys: NewKeys(con.srv.URL, con.srv.Client()),
		Backends: Backends{Writes: backend.URL, FirstWrite: backend.URL},
		Kinds:    testKinds, HTTP: hc, Limiter: rate.NewLimiter(rate.Inf, 1),
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	write := sign(t, claims(delegation.PurposeContractWrite, con.srv.URL, now), key)

	wantAnswer(t, cl.Present(ctx, write, agent()), delegationv1.Answer_STATE_APPLIED, delegationv1.Answer_REASON_UNSPECIFIED)
	req, _ := http.NewRequest(http.MethodGet, host+"/apis/console.holos.run/v1alpha1/namespaces/alpha/holosagents/holos-agent", nil)
	resp, err := admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Metadata struct {
			Annotations   map[string]string `json:"annotations"`
			ManagedFields []struct {
				Manager string `json:"manager"`
			} `json:"managedFields"`
		} `json:"metadata"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&got)
	_ = resp.Body.Close()
	if got.Metadata.Annotations[RequestIDAnnotation] != testRequestID || len(got.Metadata.ManagedFields) == 0 || got.Metadata.ManagedFields[0].Manager != DefaultFieldManager {
		t.Fatalf("the object written: %+v", got.Metadata)
	}
	// The bucket's replay applies it again, harmlessly.
	wantAnswer(t, cl.Present(ctx, write, agent()), delegationv1.Answer_STATE_APPLIED, delegationv1.Answer_REASON_UNSPECIFIED)

	// A person with no rights is refused by RBAC: a record for another
	// project, presented in that project's namespace, where RBAC binds its
	// owner group to nothing.
	other := claims(delegation.PurposeContractWrite, con.srv.URL, now)
	other.Project, other.Groups = "beta", []string{delegation.OwnerGroup("beta")}
	if code := do(http.MethodPost, "/api/v1/namespaces", map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "beta"}}); code != http.StatusCreated {
		t.Fatalf("create namespace beta: %d", code)
	}
	inBeta := agent()
	inBeta["metadata"].(map[string]any)["namespace"] = "beta"
	wantAnswer(t, cl.Present(ctx, sign(t, other, key), inBeta), delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_FORBIDDEN)

	// An admission policy refuses, once it holds.
	refused := agent()
	refused["spec"] = map[string]any{"refuse": "yes"}
	waitUntil(t, func() bool {
		code := do(http.MethodPost, "/apis/console.holos.run/v1alpha1/namespaces/alpha/holosagents?dryRun=All", map[string]any{
			"apiVersion": "console.holos.run/v1alpha1", "kind": "HolosAgent",
			"metadata": map[string]any{"name": "probe", "namespace": "alpha"}, "spec": map[string]any{"refuse": "yes"},
		})
		return code == http.StatusUnprocessableEntity || code == http.StatusForbidden
	})
	wantAnswer(t, cl.Present(ctx, write, refused), delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_ADMISSION_REFUSED)

	// A delete, and the replay of it.
	del := sign(t, claims(delegation.PurposeContractDelete, con.srv.URL, now), key)
	wantAnswer(t, cl.Present(ctx, del, nil), delegationv1.Answer_STATE_APPLIED, delegationv1.Answer_REASON_UNSPECIFIED)
	waitUntil(t, func() bool {
		return do(http.MethodGet, "/apis/console.holos.run/v1alpha1/namespaces/alpha/holosagents/holos-agent", nil) == http.StatusNotFound
	})
	wantAnswer(t, cl.Present(ctx, del, nil), delegationv1.Answer_STATE_APPLIED, delegationv1.Answer_REASON_UNSPECIFIED)
}

func waitUntil(t *testing.T, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatal("waited 30s")
		}
		time.Sleep(200 * time.Millisecond)
	}
}
