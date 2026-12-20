// Package delegated presents a delegation record to a cluster's
// holos-authenticator, which writes the one object the record names as the
// person it names (the Delegated_Writes planning project). It is the
// platform broker's way to hand a signed request to its cluster and report
// what happened, kept beside the Backends it calls so that the two change
// together.
//
// The client holds no Kubernetes credential of its own and no impersonate
// right: the record is the bearer token, and the Backend impersonates the
// person. It never runs discovery, which an impersonated person may not do,
// and builds every path from the record and the kinds it is told of.
package delegated

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/time/rate"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/holos-run/api/delegation"
	delegationv1 "github.com/holos-run/api/gen/holos/console/delegation/v1"
)

// Defaults of Config.
const (
	// DefaultFieldManager is the field manager of every write.
	DefaultFieldManager = "holos-broker"
	// DefaultRate and DefaultBurst bound the requests the client makes,
	// for every record together.
	DefaultRate  = 10
	DefaultBurst = 20
	// DefaultTimeout bounds one request.
	DefaultTimeout = 30 * time.Second
)

// RequestIDAnnotation is the annotation the client stamps on every object a
// contract write applies: the request id of the record that wrote it, so
// "who made this" is answered from the object as well as from the audit
// log. A first write does not carry it: a ProjectRoot may be created with
// no annotation of its own (project-root-writers).
const RequestIDAnnotation = "delegated.holos.run/request-id"

// Kind is a contract kind the client may write, by its API group and kind,
// with the version and the resource its REST path takes. The client never
// runs discovery, so it is told each kind it writes.
type Kind struct {
	Group      string
	Version    string
	Kind       string
	Resource   string
	Namespaced bool
}

// Backends are the base URLs of the cluster's two authenticator Backends
// for delegated writes, such as
// https://k8s-delegated-writes.seabank-authenticator.svc.
type Backends struct {
	// Writes takes contract writes and contract deletes.
	Writes string
	// FirstWrite takes first writes, the creation of a project's root.
	FirstWrite string
}

// Config configures a Client.
type Config struct {
	// Issuer is the console's issuer URL, Audience this cluster's
	// identifier, and Keys the console's key set (NewKeys): what a record
	// is verified against before anything is sent.
	Issuer   string
	Audience string
	Keys     delegation.KeySet
	// Backends are the Backends a record is presented at, by purpose.
	Backends Backends
	// Kinds are the kinds the client may write. A record of any other is
	// refused before anything is sent.
	Kinds []Kind
	// HTTP is the client every request goes through, with the transport
	// that trusts the Backends' certificate. Nil means http.DefaultClient.
	HTTP *http.Client
	// FieldManager is the field manager of every write; empty means
	// DefaultFieldManager.
	FieldManager string
	// Limiter bounds the requests of every record together; nil means
	// DefaultRate a second with a burst of DefaultBurst.
	Limiter *rate.Limiter
	// Timeout bounds one request; zero means DefaultTimeout.
	Timeout time.Duration
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// RootOwners, when set, reads the owners of the ProjectRoot of a name,
	// with the broker's own account, which may read roots. A first write
	// that meets a root of its name already counts as done only when the
	// root's first owner is the record's person, the replay of the same
	// first write; a root of the name made for another is refused as
	// NAME_RESERVED. Nil counts every root that exists as done, as the
	// first-write account may read no root.
	RootOwners func(ctx context.Context, name string) ([]string, error)
}

// Client presents records. It is safe for concurrent use: one Client, one
// transport and one rate limiter serve every record.
type Client struct {
	c     Config
	kinds map[string]Kind
}

// New returns a Client of c.
func New(c Config) (*Client, error) {
	switch {
	case c.Issuer == "" || c.Audience == "" || c.Keys == nil:
		return nil, errors.New("delegated: Config needs Issuer, Audience and Keys")
	case c.Backends.Writes == "" || c.Backends.FirstWrite == "":
		return nil, errors.New("delegated: Config needs both Backends")
	}
	for _, b := range []string{c.Backends.Writes, c.Backends.FirstWrite} {
		u, err := url.Parse(b)
		if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") {
			return nil, fmt.Errorf("delegated: Backend %q is not an https URL of a host", b)
		}
	}
	if c.HTTP == nil {
		c.HTTP = http.DefaultClient
	}
	if c.FieldManager == "" {
		c.FieldManager = DefaultFieldManager
	}
	if c.Limiter == nil {
		c.Limiter = rate.NewLimiter(DefaultRate, DefaultBurst)
	}
	if c.Timeout == 0 {
		c.Timeout = DefaultTimeout
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	kinds := map[string]Kind{}
	for _, k := range c.Kinds {
		if k.Version == "" || k.Kind == "" || k.Resource == "" {
			return nil, fmt.Errorf("delegated: kind %+v needs a version, a kind and a resource", k)
		}
		kinds[k.Group+"/"+k.Kind] = k
	}
	return &Client{c: c, kinds: kinds}, nil
}

// Present verifies a record and its instance, and presents the record at
// the Backend of its purpose: a server-side apply of the instance for a
// contract write, a create for a first write, a delete for a contract
// delete. It returns the answer the broker sends back: APPLIED, or REFUSED
// or FAILED with a reason. A write is idempotent, so a record presented
// again, as the bucket's replay does, is harmless; a delete of an object
// already gone, and a first write of a root that exists, are APPLIED.
func (cl *Client) Present(ctx context.Context, record string, instance map[string]any) *delegationv1.Answer {
	c, err := delegation.Verify(record, cl.c.Keys, delegation.VerifyOptions{
		Issuer: cl.c.Issuer, Audience: cl.c.Audience,
		Purposes: []delegation.Purpose{delegation.PurposeContractWrite, delegation.PurposeFirstWrite, delegation.PurposeContractDelete},
		Now:      cl.c.Now(),
	})
	if err != nil {
		// A record that does not verify still names its request, which the
		// console matches the answer to; nothing else of it is believed.
		return cl.answer(delegation.Claims{RequestID: unverifiedRequestID(record)}, delegationv1.Answer_STATE_REFUSED, delegation.Reason(err), "the record was refused before it was sent: "+err.Error())
	}
	if err := delegation.CheckEnvelope(c, instance); err != nil {
		return cl.answer(c, delegationv1.Answer_STATE_REFUSED, delegation.Reason(err), "the instance was refused before it was sent: "+err.Error())
	}
	k, ok := cl.kinds[c.APIGroup+"/"+c.Kind]
	if !ok {
		return cl.answer(c, delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_INVALID_INSTANCE,
			fmt.Sprintf("%s in %s is not a kind this cluster's broker writes", c.Kind, c.APIGroup))
	}

	backend := cl.c.Backends.Writes
	if c.Purpose == delegation.PurposeFirstWrite {
		backend = cl.c.Backends.FirstWrite
	}
	path := strings.TrimRight(backend, "/") + collection(k, c.Project)
	var method, query, contentType string
	var body []byte
	switch c.Purpose {
	case delegation.PurposeContractDelete:
		method, path = http.MethodDelete, path+"/"+url.PathEscape(c.Name)
	case delegation.PurposeFirstWrite:
		// A create, not an apply: the first-write account may create a
		// root and do nothing else, and an apply is a patch.
		method, contentType = http.MethodPost, "application/json"
		query = url.Values{"fieldManager": {cl.c.FieldManager}}.Encode()
		if body, err = json.Marshal(object(instance, k, "")); err != nil {
			return cl.answer(c, delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_INVALID_INSTANCE, err.Error())
		}
	default:
		method, path, contentType = http.MethodPatch, path+"/"+url.PathEscape(c.Name), "application/apply-patch+yaml"
		query = url.Values{"fieldManager": {cl.c.FieldManager}, "force": {"true"}}.Encode()
		if body, err = json.Marshal(object(instance, k, c.RequestID)); err != nil {
			return cl.answer(c, delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_INVALID_INSTANCE, err.Error())
		}
	}
	if query != "" {
		path += "?" + query
	}

	if err := cl.c.Limiter.Wait(ctx); err != nil {
		return cl.answer(c, delegationv1.Answer_STATE_FAILED, delegationv1.Answer_REASON_CLUSTER_UNAVAILABLE, "waiting to send: "+err.Error())
	}
	rctx, cancel := context.WithTimeout(ctx, cl.c.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, method, path, bytes.NewReader(body))
	if err != nil {
		return cl.answer(c, delegationv1.Answer_STATE_FAILED, delegationv1.Answer_REASON_CLUSTER_UNAVAILABLE, err.Error())
	}
	req.Header.Set("Authorization", "Bearer "+record)
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := cl.c.HTTP.Do(req)
	if err != nil {
		return cl.answer(c, delegationv1.Answer_STATE_FAILED, delegationv1.Answer_REASON_CLUSTER_UNAVAILABLE, "the Backend did not answer: "+err.Error())
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	state, reason, msg := outcome(c.Purpose, resp.StatusCode, b)
	if c.Purpose == delegation.PurposeFirstWrite && resp.StatusCode == http.StatusConflict && state == delegationv1.Answer_STATE_APPLIED && cl.c.RootOwners != nil {
		owners, err := cl.c.RootOwners(ctx, c.Name)
		switch {
		case err != nil:
			return cl.answer(c, delegationv1.Answer_STATE_FAILED, delegationv1.Answer_REASON_CLUSTER_UNAVAILABLE, "the root exists, and reading its owners failed: "+err.Error())
		case len(owners) == 0 || owners[0] != c.Email:
			return cl.answer(c, delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_NAME_RESERVED, "a root named "+c.Name+" exists for another first owner")
		}
		msg = "the root exists already, for the same first owner"
	}
	return cl.answer(c, state, reason, msg)
}

// collection is the REST path of a kind's collection, in the project's
// namespace when it is namespaced.
func collection(k Kind, namespace string) string {
	p := "/apis/" + k.Group + "/" + k.Version
	if k.Group == "" {
		p = "/api/" + k.Version
	}
	if k.Namespaced {
		p += "/namespaces/" + url.PathEscape(namespace)
	}
	return p + "/" + k.Resource
}

// object returns the instance to send: a copy, with no namespace for a
// cluster-scoped kind, whose record names the project as its namespace,
// and with the request id annotation when requestID is set.
func object(instance map[string]any, k Kind, requestID string) map[string]any {
	out := make(map[string]any, len(instance))
	for key, v := range instance {
		out[key] = v
	}
	meta := map[string]any{}
	if m, ok := instance["metadata"].(map[string]any); ok {
		for key, v := range m {
			meta[key] = v
		}
	}
	if !k.Namespaced {
		delete(meta, "namespace")
	}
	if requestID != "" {
		ann := map[string]any{}
		if a, ok := meta["annotations"].(map[string]any); ok {
			for key, v := range a {
				ann[key] = v
			}
		}
		ann[RequestIDAnnotation] = requestID
		meta["annotations"] = ann
	}
	out["metadata"] = meta
	return out
}

// status is the part of a Kubernetes Status the client reads.
type status struct {
	Message string `json:"message"`
	Reason  string `json:"reason"`
}

// outcome maps the Backend's answer to the broker's: 2xx is APPLIED; the
// authenticator's 401, the API server's 403 and an admission refusal are
// told apart by status and message; a 5xx or a 429 is FAILED, which
// leaves the request standing.
func outcome(p delegation.Purpose, code int, body []byte) (delegationv1.Answer_State, delegationv1.Answer_Reason, string) {
	var st status
	_ = json.Unmarshal(body, &st)
	msg := st.Message
	if msg == "" {
		msg = strings.TrimSpace(string(body))
	}
	if len(msg) > 1024 {
		msg = msg[:1024]
	}
	admission := strings.Contains(msg, "ValidatingAdmissionPolicy") || strings.Contains(msg, "admission webhook") || strings.Contains(msg, "denied the request")
	switch {
	case code >= 200 && code < 300:
		return delegationv1.Answer_STATE_APPLIED, delegationv1.Answer_REASON_UNSPECIFIED, ""
	case code == http.StatusNotFound && p == delegation.PurposeContractDelete:
		return delegationv1.Answer_STATE_APPLIED, delegationv1.Answer_REASON_UNSPECIFIED, "the object was gone already"
	case code == http.StatusConflict && p == delegation.PurposeFirstWrite && st.Reason == "AlreadyExists":
		return delegationv1.Answer_STATE_APPLIED, delegationv1.Answer_REASON_UNSPECIFIED, "the root exists already"
	case code == http.StatusUnauthorized:
		return delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_AUTHENTICATOR_REFUSED,
			"the cluster's authenticator refused the record; its log at the default level says why"
	case admission && strings.Contains(msg, "is taken by the platform"):
		return delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_NAME_RESERVED, msg
	case admission && (code == http.StatusForbidden || code == http.StatusUnprocessableEntity || code == http.StatusBadRequest):
		return delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_ADMISSION_REFUSED, msg
	case code == http.StatusForbidden:
		return delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_FORBIDDEN, msg
	case code == http.StatusUnprocessableEntity || code == http.StatusBadRequest:
		return delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_INVALID_INSTANCE, msg
	case code == http.StatusTooManyRequests || code >= 500:
		return delegationv1.Answer_STATE_FAILED, delegationv1.Answer_REASON_CLUSTER_UNAVAILABLE, msg
	}
	return delegationv1.Answer_STATE_REFUSED, delegationv1.Answer_REASON_UNSPECIFIED, fmt.Sprintf("HTTP %d: %s", code, msg)
}

// answer returns the broker's answer of a record.
func (cl *Client) answer(c delegation.Claims, state delegationv1.Answer_State, reason delegationv1.Answer_Reason, msg string) *delegationv1.Answer {
	a := &delegationv1.Answer{
		RequestId: c.RequestID, State: state, Reason: reason, Message: msg,
		AnswerTime: timestamppb.New(cl.c.Now()),
	}
	if c.Purpose != "" {
		a.Purpose = c.Purpose.Proto()
		a.Object = c.ObjectRef.Proto()
	}
	return a
}

// unverifiedRequestID reads the request id of a record that did not
// verify, without believing it otherwise, so its answer names the request.
func unverifiedRequestID(record string) string {
	jws, err := jose.ParseSignedCompact(record, delegation.Algorithms)
	if err != nil {
		return ""
	}
	var c struct {
		RequestID string `json:"holos_request_id"`
	}
	if json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &c) != nil || delegation.ValidRequestID(c.RequestID) != nil {
		return ""
	}
	return c.RequestID
}
