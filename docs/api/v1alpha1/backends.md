---
description: Backend is the Schema for the backends API.
docsite: true
title: Backend
---

Backend is the Schema for the backends API. It configures one Kubernetes API
server backend the Holos Authenticator fronts.

| | |
| --- | --- |
| API version | `authenticator.holos.run/v1alpha1` |
| Kind | `Backend` |
| List kind | `BackendList` |
| Plural | `backends` |
| Singular | `backend` |
| Categories | `holos`, `authenticator` |
| Scope | Namespaced |
| Versions | `v1alpha1` (served, storage) |

## `spec`

**Type:** `object`\
**Required:** no\
**Description:** BackendSpec defines the desired state of a Backend: one Kubernetes API server backend the authorizer fronts, with its OIDC client, claims→groups mapping, and privileged credential. The authorizer matches the request Host, validates the OIDC token, evaluates the CEL mapping, and emits impersonation headers from it.

## `spec.credentialsSecretRef`

**Type:** `object`\
**Required:** no\
**Description:** CredentialsSecretRef names the Secret holding the backend's privileged Kubernetes credential — the impersonator identity the authorizer authenticates to the upstream API server with. A Secret named holos-authenticator-backend-creds in the authorizer's own namespace is the suggested convention; a nil ref (the field omitted) resolves a Secret of that default name. It is mutually exclusive with serviceAccountRef (enforced by a CEL validation rule on this spec). This is the resource's only authentication dependency when set; its material is created at runtime and never committed. It is a pointer (rather than a value) so the API server can distinguish an omitted credentialsSecretRef from an explicitly-set one — the CEL mutual-exclusion rule's has() check relies on that distinction. A nil pointer means "use the default Secret"; the field is intentionally not defaulted so a Backend setting serviceAccountRef instead leaves credentialsSecretRef nil.

## `spec.credentialsSecretRef.key`

**Type:** `string`\
**Required:** no\
**Description:** Key within the Secret to read the credential from. When omitted the authorizer reads the conventional key(s) the credential is stored under.

## `spec.credentialsSecretRef.name`

**Type:** `string`\
**Required:** no\
**Description:** Name of the Secret holding the backend's privileged credential. When omitted it defaults to holos-authenticator-backend-creds, resolved in the authorizer's own namespace. MinLength=1 rejects an explicit empty string, which would otherwise bypass the default and leave the resolver with a blank Secret name. Default: `holos-authenticator-backend-creds`.

## `spec.groupMapping`

**Type:** `object`\
**Required:** no\
**Description:** GroupMapping configures the optional CEL expression that maps validated token claims to the Kubernetes groups the authorizer impersonates, and the optional anyOf/noneOf filters applied to the mapped groups before they are forwarded. When omitted (the default), the authorizer maps the OIDC groups claim directly — the claim named by spec.oidc.groupsClaim — and forwards every mapped group. Default: `{}`.

## `spec.groupMapping.anyOf`

**Type:** `[]string`\
**Required:** no\
**Description:** AnyOf restricts which mapped groups are forwarded to the upstream API server. When it is non-empty, a group produced by the mapping is forwarded only if it equals one of these entries exactly; every other mapped group is dropped from the request and recorded in the authorizer's log. When it is omitted or empty there is no allowlist and every mapped group is forwarded, which is the default. The filter runs on the final mapped group list, whatever produced it: the default mapping (with spec.oidc.groupsPrefix already applied, when one is set) or a spec.groupMapping.celExpression. It therefore composes with both and excludes neither. Write each entry in the exact form the group takes after mapping — with the prefix, if a prefix is configured. Matching is exact string equality; there is no prefix, wildcard, or subtree form. Use it when the impersonator credential's RBAC names the groups it may impersonate exactly. The API server requires every forwarded group to be permitted, so without a filter a user who is a member of one group the credential may not impersonate is refused entirely, even though their other groups are permitted. With AnyOf set to the same list the RBAC names, the extra groups are dropped and the request proceeds with the permitted ones. Dropping a group can only reduce what a request may do, because Kubernetes RBAC grants permissions and never denies them. A dropped group is not an error: the request continues with the remaining groups, and the authorizer logs the dropped names together with the host and user so an operator can see why an access they expected is missing. An entry present in both AnyOf and NoneOf is excluded; NoneOf takes precedence. A GroupGrant in this Backend's namespace that names this Backend in its spec.backendRef adds its spec.groups to this allowlist, so each owner of a group can add it with an object of its own rather than an entry here. The effective allowlist is this list together with the groups of every accepted GroupGrant naming the Backend. Grants only widen a list that is non-empty: while this list is empty there is no allowlist and grants change nothing. This is unrelated to spec.impersonation.groups, which filters nothing: that field is the allowlist of actor groups permitted to use delegated impersonation (the kubectl --as passthrough). When delegated impersonation is in use, AnyOf and NoneOf are applied to the actor's mapped groups before that allowlist is consulted, so they define the actor's effective groups. Each entry must be between 1 and 1024 characters; the list holds at most 256 entries and rejects duplicates. The reconciler additionally rejects an entry that contains the spec.groupsHeaderSeparator character or has leading or trailing whitespace: a mapped group of that shape is one the authorizer refuses to forward, denying the request, and a filter entry naming it would turn that refusal into a silent drop.

## `spec.groupMapping.celExpression`

**Type:** `string`\
**Required:** no\
**Description:** CELExpression is a Common Expression Language expression evaluated against the validated token claims (exposed as the `claims` variable) that returns the list of Kubernetes groups to impersonate. When omitted (empty) the authorizer maps the OIDC groups claim directly — the claim named by spec.oidc.groupsClaim, which is the single source of truth for which claim carries the groups. The field is intentionally left unset by default rather than defaulted to a static `claims.groups` string, so that configuring a non-default groupsClaim is honored without also having to override this expression. Set it only to transform the groups (e.g. prefix or filter). MinLength=1 rejects an explicit empty string, which is an ambiguous no-op (semantically equivalent to omitting the field for the default mapping) that would also make the spec.oidc.groupsPrefix mutual-exclusion has() check fire spuriously; omit the field to select the default mapping.

## `spec.groupMapping.noneOf`

**Type:** `[]string`\
**Required:** no\
**Description:** NoneOf names mapped groups that are never forwarded to the upstream API server. A group produced by the mapping that equals one of these entries exactly is dropped from the request and recorded in the authorizer's log. When it is omitted or empty nothing is excluded, which is the default. Like AnyOf, it runs on the final mapped group list after the default mapping (with spec.oidc.groupsPrefix applied, when set) or after a spec.groupMapping.celExpression, composes with both, and matches by exact string equality only. Write each entry in the exact form the group takes after mapping. It may be combined with AnyOf: a group is forwarded only if it passes AnyOf (when AnyOf is set) and is not named here. An entry present in both lists is excluded; NoneOf takes precedence. Use it to withhold a specific group from every request through this Backend while still forwarding the rest, for example a group whose membership is managed outside the platform's review. Dropping a group can only reduce what a request may do, because Kubernetes RBAC grants permissions and never denies them. A dropped group is not an error: the request continues with the remaining groups, and the authorizer logs the dropped names with the host and user. This is unrelated to spec.impersonation.groups, the allowlist of actor groups permitted to use delegated impersonation, which filters nothing. When delegated impersonation is in use, NoneOf is applied to the actor's mapped groups before that allowlist is consulted. Each entry must be between 1 and 1024 characters; the list holds at most 256 entries and rejects duplicates. The reconciler additionally rejects an entry that contains the spec.groupsHeaderSeparator character or has leading or trailing whitespace: a mapped group of that shape is one the authorizer refuses to forward, denying the request, and a filter entry naming it would turn that refusal into a silent drop.

## `spec.groupsHeaderSeparator`

**Type:** `string`\
**Required:** no\
**Description:** GroupsHeaderSeparator is the single character the authorizer joins the impersonated group names with when it returns them to the proxy as one groups header value, and the character the paired Envoy Lua split filter must split that value back on. It defaults to a vertical pipe ("|"), a character that does not appear in the LDAP- and Active-Directory-style distinguished names — "cn=bob,o=example" — commonly used as group names; a comma separator would make such names unrepresentable, because the split filter would fan one name into several groups. The authorizer denies, fail-closed, any request whose groups contain the active separator character, so a group name can never be split or smuggled; pick a separator that appears in no group name. The value must be exactly one printable, non-space ASCII character. The Lua split filter on the proxy serving this Backend's host must be configured with the same character; the two are a matched pair. Default: `|`.

## `spec.host`

**Type:** `string`\
**Required:** yes\
**Description:** Host is the request :authority/Host header value this Backend matches. The authorizer routes an inbound request to this Backend when the request's Host equals this value, after removing the scheme's default port (443 for https, 80 for http), so k8s.example.com matches a request for k8s.example.com:443. Required.

## `spec.impersonation`

**Type:** `object`\
**Required:** no\
**Description:** Impersonation gates and shapes delegated impersonation ("kubectl --as passthrough") for this Backend: the Groups allowlist of actor groups that may impersonate a different target identity, and the impersonation extra headers resolved from the actor token in delegated mode. See ImpersonationConfig in common_types.go for the self-vs-delegated impersonation modes and the deny-all inbound extra-header semantics. It is a pointer (rather than a value) and intentionally not defaulted so a nil value cleanly means "delegated impersonation disabled" — the current fail-closed self-impersonation behavior — distinct from an explicitly-set (possibly empty) config, mirroring how CredentialsSecretRef/ServiceAccountRef are pointers to distinguish omitted from set. A Backend that omits spec.impersonation is byte-for-byte unchanged. Status: spec.impersonation is ACTIVE — the reconciler validates it and the authorizer Check path consumes it. Setting a non-nil spec.impersonation changes request-path behavior: it authorizes delegated Impersonate-* passthrough for an actor on the Groups allowlist and emits spec.impersonation.extra in delegated mode only. It is no longer inert; treat it as the security-sensitive opt-in it is. Omitting it leaves the Backend byte-for-byte unchanged (self-impersonation only). It cannot be set together with spec.requirePrefix.

## `spec.impersonation.extra`

**Type:** `[]object`\
**Required:** no\
**Description:** Extra maps token claims to Kubernetes Impersonate-Extra-&lt;key&gt; impersonation headers describing the **actor** — the authenticated identity that performs a delegated impersonation. It is emitted only in delegated mode, after the actor's mapped groups intersect Groups. Self mode ignores spec.impersonation.extra and emits only spec.oidc.extra. The per-entry claim-read semantics are identical to spec.oidc.extra: a missing or null claim skips the entry, a present string is emitted verbatim, and a present non-string denies the delegated request fail-closed. That misconfiguration does not affect self-mode requests because spec.impersonation.extra is resolved only on the delegated branch. Inbound Impersonate-Extra-* headers are always rejected fail-closed in both self and delegated mode, regardless of key. The authorizer never forwards or trusts client-supplied extras; it stamps extras only from validated token claims. Because spec.oidc.extra and spec.impersonation.extra are emitted in different modes, their keys may overlap without ambiguity. Each key's canonicality, like spec.oidc.extra, is still validated by the reconciler (Accepted=False on violation) rather than by an admission-time CEL rule. The list is a map keyed by Key (listType=map / listMapKey=key), so the API server rejects duplicate keys at admission — exactly like spec.oidc.extra. An earlier revision of this field used the older actor-extra JSON name. The v1alpha1 API has no conversion webhook: after the CRD schema changes, stored values using the old name are pruned by the structural schema until operators re-apply their Backends with spec.impersonation.extra.

## `spec.impersonation.extra[].key`

**Type:** `string`\
**Required:** yes\
**Description:** Key is the extra key — the suffix of the emitted Impersonate-Extra-&lt;key&gt; impersonation header (e.g. "email" yields Impersonate-Extra-email). It must be a canonical extra key: a lowercase HTTP header field-name token (RFC 7230) with no '%', or a '/', as in a domain-qualified key such as "example.com/project", which the header carries as %2F (Impersonate-Extra-example.com%2Fproject). The reconciler rejects a Key with other characters (uppercase or '%' included) so the emitted header round-trips to the same extra key after the API server lowercases and percent-unescapes the suffix. Keys are unique within a Backend (enforced by the listMapKey on Extra). Required.

## `spec.impersonation.extra[].valueClaim`

**Type:** `string`\
**Required:** yes\
**Description:** ValueClaim is the token claim the extra value is read from. A token missing this claim (or carrying it as JSON null) skips the entry (no header emitted); a present string is emitted verbatim, including an empty string; a present-but-non-string claim, or a string holding a control character such as CR or LF or invalid UTF-8, denies the request fail-closed, as it does for the username and UID claims. Required.

## `spec.impersonation.groups`

**Type:** `[]string`\
**Required:** no\
**Description:** Groups is the allowlist of Kubernetes groups that gates delegated impersonation: delegated impersonation ("kubectl --as passthrough") is permitted for a request only when the actor's **mapped** Kubernetes groups — the groups the authorizer computes for the validated actor token via the default groups-claim mapping or spec.groupMapping.celExpression, *not* the raw token claim — intersect this list. An actor whose mapped groups do not match any entry here is denied the ability to impersonate a different target identity (fail-closed), falling back to self impersonation semantics. It is opt-in: an omitted or empty Groups permits no delegated impersonation at all (no group is allowlisted), so a spec.impersonation present but with an empty Groups still leaves delegated impersonation effectively disabled. The list is a set (listType=set), so the API server rejects duplicate entries at admission, and each entry MinLength=1 rejects an empty group name (an empty string would never match a real mapped group and only muddies the allowlist).

## `spec.oidc`

**Type:** `object`\
**Required:** yes\
**Description:** OIDC is the single OIDC client this Backend validates end-user tokens with (one OIDC client per backend). Required.

## `spec.oidc.caBundle`

**Type:** `string (byte)`\
**Required:** no\
**Description:** CABundle carries PEM-encoded x509 CA certificates the authorizer trusts in addition to its system store when reaching the OIDC issuer (discovery and JWKS endpoints). Its semantics and serialization are the shared "CABundle convention" documented once in common_types.go: an empty value uses the pod's system trust store unchanged. It is the trust anchor for an issuer signed by a private CA (e.g. an in-cluster Keycloak signed by the platform's local CA).

## `spec.oidc.clientID`

**Type:** `string`\
**Required:** yes\
**Description:** ClientID is the OAuth2 client ID that is also the expected token audience (`aud` claim): a token is accepted only when its audience includes this value. Required.

## `spec.oidc.extra`

**Type:** `[]object`\
**Required:** no\
**Description:** Extra maps token claims to Kubernetes Impersonate-Extra-&lt;key&gt; impersonation headers, carrying additional claims (e.g. email, a tenant/org id) so downstream authorizers and audit tooling can key off them. Each entry names the extra key (the suffix of the emitted Impersonate-Extra-&lt;key&gt; header) and the claim to read its value from. It is emitted only in self mode. Delegated mode emits spec.impersonation.extra instead, and inbound Impersonate-Extra-* headers are denied fail-closed before mode selection. It is opt-in: an omitted or empty Extra emits no extra headers. An entry whose ValueClaim is absent (or JSON null) on a given token is skipped for that request (the extra is optional context, like a missing groups claim); an entry whose claim is present as a string is emitted verbatim (including an empty string); an entry whose claim is present but not a string denies the request fail-closed (a misconfiguration pointing at a list/object/number claim). Each entry's value is a single string in this phase — multi-valued extras are a deferred follow-up. The list is a map keyed by Key (listType=map / listMapKey=key), so the API server rejects duplicate keys at admission. Key must additionally be a canonical extra key — a lowercase HTTP header field-name token with no '%', which may also hold '/' (the reconciler validates it and rejects the spec, Accepted=False, otherwise) — because it is emitted as the Impersonate-Extra-&lt;key&gt; header suffix, each '/' written as %2F, and the API server derives the extra-map key from that suffix by lowercasing and percent-unescaping it. Requiring the key be already-canonical keeps the case-sensitive listMapKey uniqueness aligned with the API server's lowercased keys and avoids a '%' decoding into a different key.

## `spec.oidc.extra[].key`

**Type:** `string`\
**Required:** yes\
**Description:** Key is the extra key — the suffix of the emitted Impersonate-Extra-&lt;key&gt; impersonation header (e.g. "email" yields Impersonate-Extra-email). It must be a canonical extra key: a lowercase HTTP header field-name token (RFC 7230) with no '%', or a '/', as in a domain-qualified key such as "example.com/project", which the header carries as %2F (Impersonate-Extra-example.com%2Fproject). The reconciler rejects a Key with other characters (uppercase or '%' included) so the emitted header round-trips to the same extra key after the API server lowercases and percent-unescapes the suffix. Keys are unique within a Backend (enforced by the listMapKey on Extra). Required.

## `spec.oidc.extra[].valueClaim`

**Type:** `string`\
**Required:** yes\
**Description:** ValueClaim is the token claim the extra value is read from. A token missing this claim (or carrying it as JSON null) skips the entry (no header emitted); a present string is emitted verbatim, including an empty string; a present-but-non-string claim, or a string holding a control character such as CR or LF or invalid UTF-8, denies the request fail-closed, as it does for the username and UID claims. Required.

## `spec.oidc.groupsClaim`

**Type:** `string`\
**Required:** no\
**Description:** GroupsClaim is the token claim the authorizer reads the user's groups from. It is the source of truth for which claim carries the groups (the default group mapping reads it directly when spec.groupMapping.celExpression is empty). Defaults to "groups". MinLength=1 rejects an explicit empty string, which would otherwise bypass the default and persist an invalid claim name. Default: `groups`.

## `spec.oidc.groupsPrefix`

**Type:** `string`\
**Required:** no\
**Description:** GroupsPrefix is prepended to every group read from the groups claim (the claim named by GroupsClaim) before it is impersonated as a Kubernetes group. The recommended value is "oidc:" — like the apiserver --oidc-groups-prefix=oidc: flag, prefixing isolates the external identity provider's group namespace so it cannot impersonate Kubernetes built-in system: groups (e.g. a token asserting "system:masters" becomes "oidc:system:masters"). It is honored only with the default group mapping (when spec.groupMapping.celExpression is empty, where the authorizer reads the groups claim directly) and is mutually exclusive with spec.groupMapping.celExpression — a CEL expression returns the final group set itself, so it must encode any prefix it wants. The mutual-exclusion is enforced by a CEL validation rule on BackendSpec. There is no default: an omitted GroupsPrefix prepends nothing, preserving the existing behavior. MinLength=1 rejects an explicit empty string, which would otherwise be an ambiguous no-op alongside the mutual-exclusion rule; omit the field to prepend nothing.

## `spec.oidc.issuerURL`

**Type:** `string`\
**Required:** yes\
**Description:** IssuerURL is the OIDC issuer (the `iss` claim and OIDC discovery base URL, e.g. https://keycloak.example.com/realms/holos). The authorizer fetches the issuer's discovery document and JWKS to validate token signatures. When JWKS is set, IssuerURL is instead the expected `iss` claim value only and no discovery document/JWKS is fetched: token signatures are validated against the static JWKS. Required.

## `spec.oidc.jwks`

**Type:** `string (byte)`\
**Required:** no\
**Description:** JWKS carries a static copy of the issuer's JSON Web Key Set (the literal {"keys":[...]} document) used to validate token signatures **offline**. When set, the authorizer does NOT perform OIDC discovery or fetch the issuer's JWKS over HTTP: it verifies the token signature against these keys and still enforces iss (== IssuerURL), aud (== ClientID), and exp/nbf. This is the mechanism for a token issuer that is unreachable from this cluster — e.g. a remote cluster's Kubernetes API server signing service-account ID tokens. When empty, the authorizer performs OIDC discovery as before (the default, backward-compatible behavior). Serialized as a single base64 string per the shared CABundle convention in common_types.go. oidc.caBundle is unused when JWKS is set (there is no HTTP fetch to establish trust for).

## `spec.oidc.lowercaseGroups`

**Type:** `boolean`\
**Required:** no\
**Description:** LowercaseGroups lowercases every mapped group before GroupsPrefix is prepended: the groups claim values with the default mapping, or the result of spec.groupMapping.celExpression. The spec.groupMapping.anyOf and noneOf filters run afterwards, so write their entries in lowercase, and so must the groups of spec.impersonation and of any GroupGrant for this Backend, which are compared with the lowercased, prefixed names. Lowercasing uses Unicode case mapping, with the same caveat as LowercaseUsername. Defaults to false, which keeps the groups as mapped.

## `spec.oidc.lowercaseUsername`

**Type:** `boolean`\
**Required:** no\
**Description:** LowercaseUsername lowercases the username read from the username claim after the claim is read and before UsernamePrefix is prepended, so "Alice@Example.com" is impersonated as "oidc:alice@example.com". RBAC subjects match exactly, so set it when the identity provider does not return names in a single case. Lowercasing uses Unicode case mapping, which can fold two distinct names to one, for example the Kelvin sign and "K"; the identity provider must not issue names that differ only that way. Defaults to false, which keeps the claim as issued.

## `spec.oidc.requireEmailVerified`

**Type:** `boolean`\
**Required:** no\
**Description:** RequireEmailVerified denies, fail-closed, every token whose `email_verified` claim is not the JSON boolean true. A token that omits the claim, carries false, or carries any other type, the string "true" included, is denied. Set it whenever UsernameClaim is "email": without it an identity provider that lets a user enter an address it has not verified lets that user claim another person's RBAC subject. The check applies to every token whatever UsernameClaim names. Defaults to false, which reads no `email_verified` claim.

## `spec.oidc.requiredClaims`

**Type:** `[]object`\
**Required:** no\
**Description:** RequiredClaims denies, fail-closed, every token that does not carry each named claim as a JSON string equal to one of the entry's values. A token that omits the claim, carries it as null, as another type, or as a string not in the list is denied with HTTP 401, and the authorizer logs which claim failed and why at the default log level. Use it when one issuer signs tokens for several purposes and this Backend must accept only some of them: a Backend that accepts delegated writes can require `holos_purpose` to be "contract-write" or "contract-delete", so a record signed for a first write is refused here, and a first-write Backend can require "first-write", which refuses the reverse. The check runs after the signature, issuer, audience and expiry checks and before any claim is mapped. The list is a map keyed by Claim, so a claim is named at most once; at most 16 claims may be required. Omitted or empty, the default, no claim is required beyond what the other fields read.

## `spec.oidc.requiredClaims[].claim`

**Type:** `string`\
**Required:** yes\
**Description:** Claim is the name of the top-level token claim to check, such as "holos_purpose". It is matched exactly, with case. Required.

## `spec.oidc.requiredClaims[].values`

**Type:** `[]string`\
**Required:** yes\
**Description:** Values lists the strings the claim may equal. Matching is exact string equality; there is no prefix, wildcard or case folding. It holds between 1 and 32 entries, each between 1 and 256 characters, with no duplicates. Required.

## `spec.oidc.uidClaim`

**Type:** `string`\
**Required:** no\
**Description:** UIDClaim is the token claim the authorizer reads a stable, non-reassignable user identifier from and emits as the Kubernetes Impersonate-Uid header. It is opt-in: there is no default, so an omitted UIDClaim emits no Impersonate-Uid header at all (the backward-compatible behavior). The recommended value is "sub" — a claim guaranteed stable across username changes — so audit logs and any UID-based policy can distinguish a renamed or recycled username from the original principal, while UsernameClaim carries a human-friendly identity (e.g. preferred_username or email). When set, the claim MUST be present and a non-empty string on every token or the request is denied fail-closed: a stable UID the operator asked for must not be silently dropped for some principals. MinLength=1 rejects an explicit empty string, which would otherwise be an ambiguous no-op; omit the field to emit no UID.

## `spec.oidc.usernameClaim`

**Type:** `string`\
**Required:** no\
**Description:** UsernameClaim is the token claim the authorizer reads the user identity from, used as the Kubernetes impersonated username. Defaults to "sub". MinLength=1 rejects an explicit empty string, which would otherwise bypass the default and persist an invalid (blank) claim name. Default: `sub`.

## `spec.oidc.usernamePrefix`

**Type:** `string`\
**Required:** no\
**Description:** UsernamePrefix is prepended to the username read from the username claim (the claim named by UsernameClaim) before it is impersonated as the Kubernetes user. The recommended value is "oidc:" — like the apiserver --oidc-username-prefix=oidc: flag, prefixing isolates the external identity provider's username namespace so a token cannot impersonate Kubernetes built-in system: users (e.g. a token whose username claim is "system:admin" becomes "oidc:system:admin"). UsernamePrefix and GroupsPrefix are intended to be configured **as a pair**, both conventionally "oidc:", matching the upstream apiserver guidance that --oidc-username-prefix and --oidc-groups-prefix are set together; the implementation nonetheless keeps them independent — each is its own optional field with no coupling, so a Backend may set one without the other. Unlike GroupsPrefix (which applies only to the default group mapping and is therefore mutually exclusive with spec.groupMapping.celExpression), the username is a direct claim read with no CEL mapping, so UsernamePrefix is always applied and has no such exclusion. spec.requirePrefix requires both prefixes. There is no default: an omitted UsernamePrefix prepends nothing, preserving the existing behavior. MinLength=1 rejects an explicit empty string, which would otherwise be an ambiguous no-op; omit the field to prepend nothing.

## `spec.requirePrefix`

**Type:** `boolean`\
**Required:** no\
**Description:** RequirePrefix denies, fail-closed, any request whose impersonated username does not start with spec.oidc.usernamePrefix, or whose forwarded groups, after the spec.groupMapping.anyOf and noneOf filters, include one that does not start with spec.oidc.groupsPrefix. One such group denies the whole request; it is not dropped. Set it when the impersonator credential may impersonate any user or group, as Kubernetes RBAC cannot restrict impersonation to a name prefix: the Backend then guarantees that nothing it forwards can reach a built-in name such as one starting with "system:". When true, spec.oidc.usernamePrefix and spec.oidc.groupsPrefix must both be set, each must end with ":" and neither may start with "system:". The only ":" in "system:" is its last character, so a name built from such a prefix can never start with "system:"; a prefix such as "s" could, by prepending to a claim of "ystem:masters". The prefixes must be set, so spec.groupMapping.celExpression cannot be used, and spec.impersonation must be omitted, so delegated impersonation cannot forward a target name the authorizer did not derive. CEL validation rules on this spec reject either combination. Defaults to false.

## `spec.server`

**Type:** `object`\
**Required:** yes\
**Description:** Server describes the upstream Kubernetes API server this Backend fronts, including its URL (possibly external) and an optional trusted CA bundle. Required.

## `spec.server.caBundle`

**Type:** `string (byte)`\
**Required:** no\
**Description:** CABundle carries PEM-encoded x509 CA certificates the authorizer trusts in addition to its system store when establishing TLS to the upstream API server. Its semantics and serialization are the shared "CABundle convention" documented once in common_types.go: PEM certs serialized as a single base64 string, an empty value uses the pod's system trust store unchanged. It is the trust anchor for an API server signed by a private CA (e.g. the platform's local CA) rather than a public root.

## `spec.server.url`

**Type:** `string`\
**Required:** yes\
**Description:** URL is the upstream Kubernetes API server endpoint the authorizer forwards authenticated requests to (e.g. https://api.example.com:6443). It may be external to the cluster. Required.

## `spec.serviceAccountRef`

**Type:** `object`\
**Required:** no\
**Description:** ServiceAccountRef names a ServiceAccount in the authorizer's own namespace the authorizer mints a short-lived token for (via the TokenRequest API) to obtain the backend's privileged impersonator credential, as an alternative to a long-lived credentialsSecretRef. It is mutually exclusive with credentialsSecretRef (enforced by a CEL validation rule on this spec). When omitted, the authorizer uses credentialsSecretRef. See ServiceAccountReference in common_types.go.

## `spec.serviceAccountRef.audience`

**Type:** `string`\
**Required:** no\
**Description:** Audience requested for the minted token (the TokenRequest spec.audiences). When empty the authorizer requests the API server's default audience (the audience of the cluster the authorizer runs in), which is the common case for impersonating against the local API server. Set it to target a token bound to a specific audience.

## `spec.serviceAccountRef.expirationSeconds`

**Type:** `integer (int64)`\
**Required:** no\
**Description:** ExpirationSeconds is the requested lifetime of the minted token (the TokenRequest spec.expirationSeconds). The authorizer caches and rotates the token within this lifetime. When omitted it defaults to 3600 (one hour). The Minimum of 600 (ten minutes) rejects an impractically short lifetime that would force near-continuous re-minting; the API server may still clamp the effective expiry to its own configured bounds. Default: `3600`.

## `spec.serviceAccountRef.name`

**Type:** `string`\
**Required:** no\
**Description:** Name of the ServiceAccount in the authorizer's own namespace the authorizer mints a token for. When omitted it defaults to holos-authenticator-impersonator (the shipped impersonator SA). MinLength=1 rejects an explicit empty string, which would otherwise bypass the default and leave the resolver with a blank ServiceAccount name. Default: `holos-authenticator-impersonator`.

## `status`

**Type:** `object`\
**Required:** no\
**Description:** BackendStatus defines the observed state of a Backend. It follows the Gateway-API status convention: a slice of standard metav1.Conditions plus the observedGeneration the authorizer last reconciled.

## `status.conditions`

**Type:** `[]object`\
**Required:** no\
**Description:** Conditions represent the latest available observations of the backend's state.

## `status.conditions[].lastTransitionTime`

**Type:** `string (date-time)`\
**Required:** yes\
**Description:** lastTransitionTime is the last time the condition transitioned from one status to another. This should be when the underlying condition changed. If that is not known, then using the time when the API field changed is acceptable.

## `status.conditions[].message`

**Type:** `string`\
**Required:** yes\
**Description:** message is a human readable message indicating details about the transition. This may be an empty string.

## `status.conditions[].observedGeneration`

**Type:** `integer (int64)`\
**Required:** no\
**Description:** observedGeneration represents the .metadata.generation that the condition was set based upon. For instance, if .metadata.generation is currently 12, but the .status.conditions[x].observedGeneration is 9, the condition is out of date with respect to the current state of the instance.

## `status.conditions[].reason`

**Type:** `string`\
**Required:** yes\
**Description:** reason contains a programmatic identifier indicating the reason for the condition's last transition. Producers of specific condition types may define expected values and meanings for this field, and whether the values are considered a guaranteed API. The value should be a CamelCase string. This field may not be empty.

## `status.conditions[].status`

**Type:** `string`\
**Required:** yes\
**Description:** status of the condition, one of True, False, Unknown. One of: `True`, `False`, `Unknown`.

## `status.conditions[].type`

**Type:** `string`\
**Required:** yes\
**Description:** type of condition in CamelCase or in foo.example.com/CamelCase.

## `status.observedGeneration`

**Type:** `integer (int64)`\
**Required:** no\
**Description:** ObservedGeneration is the most recent generation observed for this Backend by the authorizer.
