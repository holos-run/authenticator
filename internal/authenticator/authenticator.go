package authenticator

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	authenticatorv1alpha1 "go.holos.run/authenticator/api/authenticator/v1alpha1"
)

// Identity is the resolved Kubernetes identity for a validated token: the
// username the proxy impersonates, the groups it impersonates alongside it, and
// the optional UID and extra fields it carries.
type Identity struct {
	// Username is the Kubernetes username, read from the configured username claim
	// (spec.oidc.usernameClaim, default "sub"), lowercased when
	// spec.oidc.lowercaseUsername is set, and prefixed with the configured
	// username prefix (spec.oidc.usernamePrefix) when one is set.
	Username string
	// Groups are the Kubernetes groups the proxy impersonates: the result of
	// evaluating the backend's compiled group-mapping CEL expression over the
	// validated claims, lowercased when spec.oidc.lowercaseGroups is set and
	// prefixed with spec.oidc.groupsPrefix, after the backend's GroupFilter
	// (spec.groupMapping.anyOf / noneOf) has removed any group it does not
	// forward. It may be empty (the user
	// is in no forwarded groups).
	Groups []string
	// DroppedGroups are the mapped groups the backend's GroupFilter removed from
	// Groups — present in the token's mapping but not forwarded. The Check path
	// logs them at Info level so an operator can see why an access is missing. It
	// is nil when no filter is configured or nothing was dropped.
	DroppedGroups []string
	// UID is the Kubernetes user UID, read from the configured UID claim
	// (spec.oidc.uidClaim) when one is set. Empty when no UID claim is configured;
	// the server emits an Impersonate-Uid header only for a non-empty UID.
	UID string
	// Extra maps each configured extra key (spec.oidc.extra[].key) to the single
	// string value read from its claim, which the server emits as an
	// Impersonate-Extra-<key> header. It is nil/empty when no extra mappings are
	// configured or none of their claims were present on the token.
	Extra map[string]string
	// ImpersonationExtra maps each configured spec.impersonation.extra key to the
	// single string value read from its claim, describing the **actor** identity in
	// delegated impersonation. It is resolved only for authorized delegated
	// requests; self mode ignores spec.impersonation.extra entirely.
	ImpersonationExtra map[string]string
	claims             map[string]any
}

// emailVerifiedClaim is the standard OIDC claim that reports whether the
// identity provider verified the token's email address.
const emailVerifiedClaim = "email_verified"

// Options configures how an Authenticator turns validated claims into an
// Identity. The zero value reads the username from "sub", applies no prefix,
// case mapping or filter, and emits no UID or extra fields.
type Options struct {
	// UsernameClaim is the token claim the username is read from
	// (spec.oidc.usernameClaim). Empty means "sub".
	UsernameClaim string
	// UsernamePrefix is prepended to the username (spec.oidc.usernamePrefix).
	UsernamePrefix string
	// LowercaseUsername lowercases the username before UsernamePrefix is
	// prepended (spec.oidc.lowercaseUsername).
	LowercaseUsername bool
	// GroupsPrefix is prepended to every mapped group
	// (spec.oidc.groupsPrefix). The reconciler sets it only with the default
	// group mapping; a CEL expression encodes any prefix itself.
	GroupsPrefix string
	// LowercaseGroups lowercases every mapped group before GroupsPrefix is
	// prepended (spec.oidc.lowercaseGroups).
	LowercaseGroups bool
	// RequireEmailVerified denies a token whose email_verified claim is not the
	// JSON boolean true (spec.oidc.requireEmailVerified).
	RequireEmailVerified bool
	// RequirePrefix denies a username that does not start with UsernamePrefix
	// and a forwarded group that does not start with GroupsPrefix
	// (spec.requirePrefix). An empty prefix denies every token.
	RequirePrefix bool
	// UIDClaim is the token claim the UID is read from (spec.oidc.uidClaim).
	// Empty emits no UID.
	UIDClaim string
	// Extra is the set of claim to extra-key mappings (spec.oidc.extra).
	Extra []authenticatorv1alpha1.ExtraMapping
	// RequiredClaims denies a token that does not carry each named claim as a
	// string equal to one of its values (spec.oidc.requiredClaims).
	RequiredClaims []authenticatorv1alpha1.RequiredClaim
	// ImpersonationExtra is the set of claim to extra-key mappings describing
	// the actor in delegated impersonation (spec.impersonation.extra).
	ImpersonationExtra []authenticatorv1alpha1.ExtraMapping
	// Filter decides which mapped groups are forwarded
	// (spec.groupMapping.anyOf / noneOf). Nil forwards every mapped group.
	Filter *GroupFilter
}

// Authenticator validates an OIDC bearer token for a single Backend and resolves
// the Kubernetes identity it represents. It pairs a TokenVerifier (signature +
// iss/aud/exp/nbf validation) with a GroupMapper (claims → groups) and the
// Options that shape the username and groups. One Authenticator is built per
// Backend by the reconciler and stored in the Store's Entry; it is safe for
// concurrent use.
type Authenticator struct {
	// verifier validates the raw token (signature against the discovered JWKS,
	// iss, aud == clientID, exp/nbf).
	verifier TokenVerifier
	// mapper evaluates the compiled group-mapping CEL expression over the
	// validated claims.
	mapper *GroupMapper
	// opts shapes the identity resolved from the validated claims.
	opts Options
}

// NewAuthenticator constructs an Authenticator from a verifier, a compiled group
// mapper and the Options that shape the resolved identity. An empty
// opts.UsernameClaim defaults to "sub", matching the OIDC convention and the
// Backend CRD default.
func NewAuthenticator(verifier TokenVerifier, mapper *GroupMapper, opts Options) *Authenticator {
	if opts.UsernameClaim == "" {
		opts.UsernameClaim = "sub"
	}
	return &Authenticator{verifier: verifier, mapper: mapper, opts: opts}
}

// RequirePrefix reports whether the Authenticator denies names that lack the
// configured prefixes (spec.requirePrefix). The Check path refuses delegated
// impersonation for such a Backend.
func (a *Authenticator) RequirePrefix() bool {
	return a.opts.RequirePrefix
}

// Authenticate validates rawToken and returns the resolved Kubernetes identity.
// It first verifies the token (a failed signature, wrong audience, expired, or
// not-yet-valid token returns an error) and, when RequireEmailVerified is set,
// requires the email_verified claim to be true. It then reads the username from
// the configured username claim, lowercases it when LowercaseUsername is set and
// prepends the username prefix. It maps the claims to groups via the compiled
// CEL expression, lowercases them when LowercaseGroups is set, prepends the
// groups prefix, and applies the group filter: the groups it keeps become
// Identity.Groups and the groups it removes become Identity.DroppedGroups (never
// an error — a dropped group only reduces what the request may do). Last, when
// RequirePrefix is set, a username or kept group without its prefix is an error.
//
// A missing or non-string username claim is an error: the proxy cannot
// impersonate a request without a username. Missing groups, by contrast, are not
// an error — the default mapping over a token with no groups claim yields no
// groups.
func (a *Authenticator) Authenticate(ctx context.Context, rawToken string) (*Identity, error) {
	verified, err := a.verifier.Verify(ctx, rawToken)
	if err != nil {
		return nil, refuse(verifyRefusalReason(err), err)
	}

	if a.opts.RequireEmailVerified {
		if err := emailVerified(verified.Claims); err != nil {
			return nil, refuse(ReasonEmailNotVerified, err)
		}
	}

	if err := requiredClaims(verified.Claims, a.opts.RequiredClaims); err != nil {
		return nil, refuse(ReasonRequiredClaim, err)
	}

	username, err := stringClaim(verified.Claims, a.opts.UsernameClaim)
	if err != nil {
		return nil, refuse(ReasonUsernameClaim, err)
	}
	if a.opts.LowercaseUsername {
		username = strings.ToLower(username)
	}
	username = a.opts.UsernamePrefix + username

	groups, err := a.mapper.Groups(verified.Claims)
	if err != nil {
		return nil, refuse(ReasonGroupMapping, fmt.Errorf("mapping token claims to groups: %w", err))
	}
	for i, g := range groups {
		if a.opts.LowercaseGroups {
			g = strings.ToLower(g)
		}
		groups[i] = a.opts.GroupsPrefix + g
	}

	// Filter the FINAL mapped list — whatever the expression produced, prefix
	// included — so anyOf/noneOf compose with both the default mapping and a
	// custom celExpression. The separator guard in the Check path then runs only
	// on the kept groups.
	groups, dropped := a.opts.Filter.Apply(groups)

	// Check the names that are actually forwarded. A group without the prefix is
	// a broken invariant, not a narrowing choice like anyOf/noneOf, so it denies
	// the request rather than being dropped.
	if a.opts.RequirePrefix {
		if err := requirePrefix(username, groups, a.opts.UsernamePrefix, a.opts.GroupsPrefix); err != nil {
			return nil, refuse(ReasonPrefixRequired, err)
		}
	}

	identity := &Identity{Username: username, Groups: groups, DroppedGroups: dropped, claims: verified.Claims}

	// UID is opt-in. When a UID claim is configured it MUST resolve to a non-empty
	// string: the operator asked for a stable UID (e.g. sub) for audit, so a token
	// missing it is rejected rather than silently impersonated without one.
	if a.opts.UIDClaim != "" {
		uid, err := stringClaim(verified.Claims, a.opts.UIDClaim)
		if err != nil {
			return nil, refuse(ReasonUIDClaim, fmt.Errorf("reading uid claim: %w", err))
		}
		identity.UID = uid
	}

	// Extra fields are optional context: a claim absent from this token is skipped,
	// but a claim present as a non-string is a misconfiguration and fails closed.
	if identity.Extra, err = resolveExtra(verified.Claims, a.opts.Extra, "extra"); err != nil {
		return nil, refuse(ReasonExtraClaim, err)
	}
	return identity, nil
}

// requiredClaims returns nil only when every rule's claim is present as a
// string equal to one of the rule's values. The error names the claim, what
// the token carried and what was allowed, so the refusal reads in the log.
func requiredClaims(claims map[string]any, rules []authenticatorv1alpha1.RequiredClaim) error {
	for _, rule := range rules {
		raw, ok := claims[rule.Claim]
		if !ok || raw == nil {
			return fmt.Errorf("token is missing the required %q claim (allowed: %q)", rule.Claim, rule.Values)
		}
		value, ok := raw.(string)
		if !ok {
			return fmt.Errorf("token claim %q is not a string (got %T)", rule.Claim, raw)
		}
		if !slices.Contains(rule.Values, value) {
			return fmt.Errorf("token claim %q is %q, which this backend does not accept (allowed: %q)", rule.Claim, value, rule.Values)
		}
	}
	return nil
}

// emailVerified returns nil only when claims carries email_verified as the JSON
// boolean true. A missing claim, false, or any other type, the string "true"
// included, is an error.
func emailVerified(claims map[string]any) error {
	raw, ok := claims[emailVerifiedClaim]
	if !ok || raw == nil {
		return fmt.Errorf("token is missing the %q claim", emailVerifiedClaim)
	}
	verified, ok := raw.(bool)
	if !ok {
		return fmt.Errorf("token claim %q is not a boolean (got %T)", emailVerifiedClaim, raw)
	}
	if !verified {
		return fmt.Errorf("token claim %q is false", emailVerifiedClaim)
	}
	return nil
}

// requirePrefix returns an error when username does not start with
// usernamePrefix or a group does not start with groupsPrefix. An empty prefix
// is an error: it would admit every name, and the reconciler never builds such
// an Authenticator.
func requirePrefix(username string, groups []string, usernamePrefix, groupsPrefix string) error {
	if usernamePrefix == "" || groupsPrefix == "" {
		return fmt.Errorf("requirePrefix is set without both a username and a groups prefix")
	}
	if !strings.HasPrefix(username, usernamePrefix) {
		return fmt.Errorf("username %q does not start with the required prefix %q", username, usernamePrefix)
	}
	for _, g := range groups {
		if !strings.HasPrefix(g, groupsPrefix) {
			return fmt.Errorf("group %q does not start with the required prefix %q", g, groupsPrefix)
		}
	}
	return nil
}

// ResolveImpersonationExtra resolves spec.impersonation.extra against the
// already-verified token claims for identity. It is called only after the Check
// path has selected and authorized delegated mode, so a misconfigured
// spec.impersonation.extra denies delegated requests fail-closed without affecting
// self-mode requests.
func (a *Authenticator) ResolveImpersonationExtra(identity *Identity) (map[string]string, error) {
	if identity == nil {
		return nil, fmt.Errorf("identity is nil")
	}
	return resolveExtra(identity.claims, a.opts.ImpersonationExtra, "impersonation.extra")
}

// resolveExtra resolves a set of claim→extra-key mappings against the validated
// claims into a map, using the optional-string-claim semantics shared by
// spec.oidc.extra and spec.impersonation.extra: a claim absent from the token
// (or carrying JSON null) is skipped, a present string is emitted verbatim
// (including an empty string), and a present non-string fails closed. label names
// the mapping group in error messages ("extra" or "impersonation.extra"). It returns a nil
// map when no mapping's claim was present.
func resolveExtra(claims map[string]any, mappings []authenticatorv1alpha1.ExtraMapping, label string) (map[string]string, error) {
	var out map[string]string
	for _, m := range mappings {
		value, ok, err := optionalStringClaim(claims, m.ValueClaim)
		if err != nil {
			return nil, fmt.Errorf("reading %s %q claim: %w", label, m.Key, err)
		}
		if !ok {
			continue
		}
		if out == nil {
			out = make(map[string]string, len(mappings))
		}
		out[m.Key] = value
	}
	return out, nil
}

// stringClaim reads claim from claims as a non-empty string. A missing claim, a
// nil value, an empty string, or a non-string value is an error so a token that
// cannot identify a user is rejected rather than impersonating an empty username.
func stringClaim(claims map[string]any, claim string) (string, error) {
	raw, ok := claims[claim]
	if !ok || raw == nil {
		return "", fmt.Errorf("token is missing the %q claim", claim)
	}
	s, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("token claim %q is not a string (got %T)", claim, raw)
	}
	if s == "" {
		return "", fmt.Errorf("token claim %q is empty", claim)
	}
	if err := noControlCharacters(claim, s); err != nil {
		return "", err
	}
	return s, nil
}

// noControlCharacters returns an error when value holds a control character,
// such as CR, LF, NUL or DEL, or invalid UTF-8. Such a value becomes a header
// value (Impersonate-User, Impersonate-Uid, Impersonate-Extra-*), where a CR or
// LF could split the header and the others have no place in a name.
func noControlCharacters(claim, value string) error {
	if !utf8.ValidString(value) {
		return fmt.Errorf("token claim %q is not valid UTF-8", claim)
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return fmt.Errorf("token claim %q holds the control character %U", claim, r)
		}
	}
	return nil
}

// optionalStringClaim reads claim from claims as a string for an optional mapping
// (an impersonation extra). It distinguishes a claim that is absent from one that is
// present: a token missing the claim — or carrying it as JSON null — returns
// ("", false, nil) so the caller skips the entry (mirroring the "missing groups
// claim → no groups" behavior), while a claim present as a string is returned with
// ok=true and emitted verbatim, including an empty string. The absent-vs-present
// distinction is the whole contract, so a present empty value is NOT silently
// dropped — it is emitted as an empty extra value. A present non-string value (a
// list, object, number, or bool) is an error so a misconfigured mapping pointing at
// a non-string claim fails closed rather than emitting a malformed extra value.
func optionalStringClaim(claims map[string]any, claim string) (string, bool, error) {
	raw, ok := claims[claim]
	if !ok || raw == nil {
		return "", false, nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", false, fmt.Errorf("token claim %q is not a string (got %T)", claim, raw)
	}
	if err := noControlCharacters(claim, s); err != nil {
		return "", false, err
	}
	return s, true, nil
}
