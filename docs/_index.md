---
title: holos-authenticator
linkTitle: Authenticator
description: An Istio and Envoy external authorizer that puts an OIDC login in front of Kubernetes API servers with impersonation.
docsite: true
---

holos-authenticator is an Istio and Envoy gRPC external authorizer that fronts
Kubernetes API servers. Envoy asks it about each request. It checks the
caller's OIDC token, maps the token's claims to Kubernetes groups, and answers
with impersonation headers and a privileged credential. Envoy then forwards the
request straight to the API server, and Kubernetes RBAC decides what the caller
may do.

It is not a proxy. It runs one ext_authz gRPC server, on port 9000, and one
controller that reads its custom resources in its own namespace.

These pages are the docs of its latest release. The source is
[holos-run/authenticator](https://github.com/holos-run/authenticator) on GitHub.

| What | Name |
| --- | --- |
| Image | `ghcr.io/holos-run/holos-authenticator` |
| Releases | tags `vX.Y.Z`, images `ghcr.io/holos-run/holos-authenticator:vX.Y.Z` |
| Manifests | [`config/crd`](../config/crd) and [`config/deploy`](../config/deploy), kustomize bases |

Every release image is multi-arch, for linux/amd64 and linux/arm64, and
carries a build provenance attestation. Check it with:

```sh
gh attestation verify oci://ghcr.io/holos-run/holos-authenticator:vX.Y.Z --repo holos-run/authenticator
```

## How a request flows

1. A client, such as `kubectl`, sends a request with a bearer token to the
   Envoy that serves the API server's host name.
2. Envoy calls the authorizer. The authorizer finds the Backend whose
   `spec.host` equals the request's Host. An unknown Host is denied.
3. The authorizer validates the token as an OIDC ID token against the
   Backend's issuer and client ID. With `spec.oidc.requireEmailVerified` it
   also denies a token whose `email_verified` claim is not `true`, and it
   denies a token that does not carry each claim of `spec.oidc.requiredClaims`
   as one of the values listed for it.
4. It reads the user name from the claim `spec.oidc.usernameClaim` names and
   maps the token's claims to groups. By default it takes the claim that
   `spec.oidc.groupsClaim` names. A CEL expression in
   `spec.groupMapping.celExpression` can transform the groups instead. The
   names are lowercased when `spec.oidc.lowercaseUsername` or
   `lowercaseGroups` is set, then prefixed. The `anyOf` and `noneOf` filters
   then drop the groups the Backend must not forward. With
   `spec.requirePrefix`, a user name or forwarded group without its prefix
   denies the request.
5. It answers OK with headers to set: `Impersonate-User`, the groups joined
   into one header, `x-impersonate-groups` by default, and an `Authorization`
   header with the Backend's privileged credential. It also sets
   `Impersonate-Uid` when `spec.oidc.uidClaim` is set, and an
   `Impersonate-Extra-<key>` header for each key of `spec.oidc.extra`, with a
   `/` in the key written as `%2F`, which the API server decodes.
6. A Lua filter in Envoy splits the groups header into one `Impersonate-Group`
   header per group, and Envoy forwards the request to the API server.

Every failure is fail-closed. A missing or invalid token, an unreadable
credential or an internal error is a Denied response, never OK. A request
that already carries an `Impersonate-*` header is denied, unless the Backend
opts into delegated impersonation. An inbound `Impersonate-Extra-*` header,
or an inbound groups header, is always denied.

A refused token is the same 401 whatever the cause, so the authorizer logs
each one at the default level, `denying request: token refused`, with the
host, a short `reason` such as `token_expired`, `wrong_audience`,
`bad_signature` or `required_claim`, and the error that explains it. It
never logs the token. It logs at most one such line per host each 5
seconds, and the next line's `suppressed` counts the refusals it left out.
A username, UID or extra claim that holds a control character, such as CR
or LF, is refused, since each becomes a header value.

## Custom resources

The [reference](api/_index.md) lists every field of each kind.
`kubectl explain` prints the same text. Both kinds are in the group
`authenticator.holos.run`, version `v1alpha1`.

| Kind | What it configures |
| --- | --- |
| [Backend](api/v1alpha1/backends.md) | One API server the authorizer fronts: its host, upstream URL, OIDC client, group mapping, credential and delegated impersonation. |
| [GroupGrant](api/v1alpha1/groupgrants.md) | Groups added to one Backend's `anyOf` allowlist, with an object of their own. |

## Configuration

A Backend needs `spec.host`, `spec.server.url` and `spec.oidc`, with the
issuer URL and the client ID the token's audience must match.
`spec.oidc.usernameClaim` and `spec.oidc.usernamePrefix` shape the
impersonated user name. A prefix keeps a token's user from matching a
built-in name, such as one that starts with `system:`.

When the user name is the `email` claim, set `spec.oidc.requireEmailVerified`,
so an address the identity provider has not verified cannot claim another
person's RBAC subject. RBAC subjects match exactly, so set
`spec.oidc.lowercaseUsername` and `lowercaseGroups` when the identity provider
does not return names in one case.

RBAC cannot limit `impersonate` to names with a prefix. When the
impersonator credential may impersonate any user or group, set
`spec.requirePrefix` with both `spec.oidc.usernamePrefix` and
`spec.oidc.groupsPrefix`, each ending in `:` and not starting with
`system:`: the authorizer then denies any request whose names lack them, so
nothing it forwards reaches a `system:` name. Such a Backend
uses the default group mapping and cannot turn on `spec.impersonation`.

Set `spec.groupMapping.anyOf` to the same groups the impersonator
credential's RBAC may impersonate. The API server refuses a whole request
when one of its groups is not permitted. With the filter, the authorizer drops
that group and the request goes on with the rest. `noneOf` names groups that
are never forwarded, and wins over `anyOf`.

A GroupGrant lets each owner of a group add it to a Backend's allowlist with
an object of its own. A grant only widens an `anyOf` that is non-empty. It
grants nothing by itself: the credential's RBAC must also permit each group.

The privileged credential lives in the authorizer's own namespace, never the
Backend's. Pick one of two forms:

- `spec.credentialsSecretRef` names a Secret. The default is
  `holos-authenticator-backend-creds`. The authorizer never creates it.
  Whatever installs the authorizer provides it.
- `spec.serviceAccountRef` names a ServiceAccount. The authorizer mints a
  short-lived token for it with the TokenRequest API. The base RBAC lets it
  mint tokens for `holos-authenticator-impersonator` alone; extend the
  manager's Role to use another.

The base's `holos-authenticator-impersonator` ClusterRole may impersonate only
the groups `system:authenticated` and `system:serviceaccounts`. Extend it with
the users and groups your Backends forward.

`spec.groupsHeaderSeparator` is the character that joins the groups, `|` by
default. The Lua filter must split on the same character. The manager's
`--impersonate-groups-header` flag names the groups header.

When one issuer signs tokens for several purposes, give each Backend
`spec.oidc.requiredClaims` naming the purposes it accepts, so a token signed
for one Backend is refused at another. Each entry names a top-level claim and
the strings it may equal.

`spec.impersonation` turns on delegated impersonation, `kubectl --as`
passthrough, for actors in the groups it lists. Leave it unset to keep
self-impersonation only.

The authorizer reads Backends, GroupGrants and Secrets, and mints tokens,
only in its own namespace.

## Install

The CRDs and the manager are kustomize bases. `config/crd` holds the Backend
and GroupGrant CRDs. `config/deploy` holds the manager Deployment, its
ServiceAccounts and RBAC, the metrics Service and the gRPC Service on port
9000, in the `holos-authenticator` namespace. Create the namespace first.

Pin the image by digest. With a cluster in your current context, from a
checkout of the release tag:

```sh
make install
make deploy IMG=ghcr.io/holos-run/holos-authenticator:vX.Y.Z@sha256:<digest>
```

`make deploy-manifests IMG=...` prints what `make deploy` applies.

The Istio side is not in this repository. Whatever installs the mesh adds an
ext_authz extension provider that points at the gRPC Service, a `CUSTOM`
AuthorizationPolicy that uses it, and the Lua filter that splits the groups
header.

## How the Holos distro installs it

The Holos distro runs holos-authenticator as its
[platform authenticator](https://holos.run/docs/distro/glossary/), so
`kubectl` works with a Keycloak identity. The
[`holos-authenticator` component](https://github.com/holos-run/distro/tree/main/holos/components/holos-authenticator)
vendors the CRDs of each release it pins, unmodified, and sets the image by
digest. It writes the manager's Deployment and RBAC itself, with the distro's
brand names, and never prunes the CRDs, since deleting a CRD deletes every
resource of its kind.

The component puts the API server behind a Gateway of its own, which
terminates TLS and holds the ext_authz policy and the Lua filter. Its one
Backend validates Keycloak ID tokens issued to the kubectl client, prefixes
each user name with `oidc:`, and uses a minted ServiceAccount token as the
credential. Each project claim adds its owner and editor groups with a
GroupGrant. The
[distro README](https://github.com/holos-run/distro/blob/main/holos/README.md#holos-authenticator)
says more.
