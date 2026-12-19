package authenticator

import (
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

// The reasons a token is refused. Every refusal is the same HTTP 401 to the
// caller, so the Check path logs the reason at the default level for the
// operator, who otherwise cannot tell an expired token from one signed for
// another audience.
const (
	// ReasonTokenExpired: the token's exp is in the past.
	ReasonTokenExpired = "token_expired"
	// ReasonTokenNotYetValid: the token's nbf is in the future.
	ReasonTokenNotYetValid = "token_not_yet_valid"
	// ReasonWrongIssuer: the token's iss is not the Backend's issuer.
	ReasonWrongIssuer = "wrong_issuer"
	// ReasonWrongAudience: the token's aud does not name the Backend's client id.
	ReasonWrongAudience = "wrong_audience"
	// ReasonBadSignature: the signature does not verify against the issuer's
	// keys, or names a key or algorithm the keys do not allow.
	ReasonBadSignature = "bad_signature"
	// ReasonMalformedToken: the token is not a well-formed signed JWT.
	ReasonMalformedToken = "malformed_token"
	// ReasonInvalidToken: any other verification failure.
	ReasonInvalidToken = "invalid_token"
	// ReasonEmailNotVerified: spec.oidc.requireEmailVerified is set and the
	// email_verified claim is not true.
	ReasonEmailNotVerified = "email_not_verified"
	// ReasonRequiredClaim: a claim of spec.oidc.requiredClaims is missing or
	// has a value the Backend does not accept.
	ReasonRequiredClaim = "required_claim"
	// ReasonUsernameClaim: the username claim is missing, empty or not a
	// string.
	ReasonUsernameClaim = "username_claim"
	// ReasonGroupMapping: the group mapping failed.
	ReasonGroupMapping = "group_mapping"
	// ReasonPrefixRequired: spec.requirePrefix is set and a name lacks its
	// prefix.
	ReasonPrefixRequired = "prefix_required"
	// ReasonUIDClaim: spec.oidc.uidClaim is set and the claim is missing,
	// empty or not a string.
	ReasonUIDClaim = "uid_claim"
	// ReasonExtraClaim: a claim of spec.oidc.extra is present but not a
	// string.
	ReasonExtraClaim = "extra_claim"
)

// refusalError carries the reason a token was refused alongside the error
// that explains it.
type refusalError struct {
	reason string
	err    error
}

func (e *refusalError) Error() string { return e.err.Error() }
func (e *refusalError) Unwrap() error { return e.err }

// refuse wraps err with reason.
func refuse(reason string, err error) error {
	return &refusalError{reason: reason, err: err}
}

// RefusalReason returns the reason Authenticate refused a token, one of the
// Reason constants, or ReasonInvalidToken for an error that carries none.
func RefusalReason(err error) string {
	var r *refusalError
	if errors.As(err, &r) {
		return r.reason
	}
	return ReasonInvalidToken
}

// verifyRefusalReason classifies a TokenVerifier error. go-oidc reports most
// failures only as text, so the text is matched; an unknown message is
// ReasonInvalidToken, and the full error is logged beside the reason anyway.
func verifyRefusalReason(err error) string {
	var expired *oidc.TokenExpiredError
	if errors.As(err, &expired) {
		return ReasonTokenExpired
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "id token issued by a different provider"):
		return ReasonWrongIssuer
	case strings.Contains(msg, "expected audience"):
		return ReasonWrongAudience
	case strings.Contains(msg, "before the nbf"):
		return ReasonTokenNotYetValid
	case strings.Contains(msg, "malformed jwt"),
		strings.Contains(msg, "id token not signed"),
		strings.Contains(msg, "multiple signatures"),
		strings.Contains(msg, "exactly one signature"),
		strings.Contains(msg, "parsing token"),
		strings.Contains(msg, "parsing jwt"):
		return ReasonMalformedToken
	case strings.Contains(msg, "signature"), strings.Contains(msg, "kid"):
		return ReasonBadSignature
	}
	return ReasonInvalidToken
}

// refusalLogInterval is the least time between two refusal log lines for one
// host. A client that retries an expired token, or a flood of garbage tokens,
// would otherwise write a line per request at the default level.
const refusalLogInterval = 5 * time.Second

// refusalLimiter decides whether a refusal for a host is logged: the first
// refusal for a host is, and after it at most one each refusalLogInterval. It
// counts the refusals it suppressed, so the next line logged for the host
// reports them. Hosts are only those of configured Backends, since an unknown
// host is denied before a token is read, so the map stays small. The zero
// value is ready to use and safe for concurrent use.
type refusalLimiter struct {
	mu    sync.Mutex
	now   func() time.Time
	hosts map[string]*refusalWindow
}

type refusalWindow struct {
	last       time.Time
	suppressed int
}

// allow reports whether a refusal for host is logged now and, when it is, how
// many refusals for host were suppressed since the last line logged.
func (l *refusalLimiter) allow(host string) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.now != nil {
		now = l.now()
	}
	if l.hosts == nil {
		l.hosts = make(map[string]*refusalWindow)
	}
	w, ok := l.hosts[host]
	if !ok {
		l.hosts[host] = &refusalWindow{last: now}
		return true, 0
	}
	if now.Sub(w.last) < refusalLogInterval {
		w.suppressed++
		return false, 0
	}
	suppressed := w.suppressed
	w.last, w.suppressed = now, 0
	return true, suppressed
}
