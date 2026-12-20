# holos-authenticator

An Istio/Envoy gRPC external authorizer that fronts Kubernetes API servers. It
validates a caller's OIDC token, maps the token's claims to Kubernetes groups
with a CEL expression, and answers Envoy with Kubernetes impersonation headers
and a privileged credential, so Envoy forwards the request straight to the API
server with no other proxy in the path.

| What | Name |
| --- | --- |
| Repository | [`holos-run/authenticator`](https://github.com/holos-run/authenticator) |
| Go module | `go.holos.run/authenticator` |
| Image | `ghcr.io/holos-run/holos-authenticator` |
| Binary | `holos-authenticator` (from `cmd/holos-authenticator`) |
| Releases | tags `vX.Y.Z`, images `ghcr.io/holos-run/holos-authenticator:vX.Y.Z` |

The tags changed with the move to this repository. The last release from the
old repository was the repo-wide tag `holos-authenticator-v0.21.0`, which built
the image `ghcr.io/holos-run/holos-authenticator:v0.21.0` the distro runs
today. From v0.22.0 on, releases are plain `vX.Y.Z` tags from this repository;
the image keeps its name. Every release image is multi-arch (linux/amd64,
linux/arm64) and carries a build-provenance attestation, which you can check
with:

```sh
gh attestation verify oci://ghcr.io/holos-run/holos-authenticator:vX.Y.Z --repo holos-run/authenticator
```

## API group

| Group | Kinds |
| --- | --- |
| `authenticator.holos.run/v1alpha1` | `Backend`, `GroupGrant` |

A `Backend` describes one API server the authorizer fronts: the request Host it
matches, the upstream server URL and an optional CA bundle, the OIDC issuer and
client that validate tokens, the claims-to-groups CEL mapping and group filter,
optional delegated impersonation (`kubectl --as` passthrough), and the
privileged credential the authorizer presents upstream. `kubectl explain
backend.spec` describes every field; the types are under `api/`.

A `GroupGrant` adds groups to one Backend's `spec.groupMapping.anyOf`
allowlist with an object of its own, so each owner of a group can add it
without editing a shared list. The Backend forwards a mapped group that is in
its own `anyOf` or in the `spec.groups` of any GroupGrant whose
`spec.backendRef` names it, unless `noneOf` names the group. A grant only
widens a list that is non-empty; on a Backend with no `anyOf` it changes
nothing. A grant naming a missing Backend has no effect and reports
`Ready=False` with reason `BackendNotFound` until that Backend exists, and one
whose Backend is not Ready reports `BackendNotReady`. A grant
grants nothing by itself: the impersonator credential's RBAC must also permit
each group. The authorizer reads GroupGrants, like Backends, only in its own
namespace. `kubectl explain groupgrant.spec` describes the fields.

The credential lives in the authorizer's own namespace, never the Backend's:
either a Secret, `holos-authenticator-backend-creds` by default, read on the
request path, or a token the authorizer mints for the
`holos-authenticator-impersonator` ServiceAccount with the TokenRequest API.
The authorizer never creates the Secret: whatever installs it provides it.

Every failure is fail-closed: an unknown Host, a missing or invalid token, an
unreadable credential or an internal error is a Denied response, never OK.

## Presenting a delegation record

Package `go.holos.run/authenticator/delegated` is the client the platform
broker presents a console-signed delegation record with. Given a record and
its contract instance, it:

- verifies the record against the console's key set, found by OIDC
  discovery from the issuer, and checks that the instance is the object the
  record names, before it sends anything;
- sends the record as the bearer token to the Backend of its purpose: a
  server-side apply with the field manager `holos-broker` for a contract
  write, a create of the `ProjectRoot` at the first-write Backend for a
  first write, and a delete for a contract delete;
- builds every path from the record and the kinds it is told of, and never
  runs discovery, which an impersonated person may not do;
- stamps the request id on a contract write's object as the annotation
  `delegated.holos.run/request-id`;
- returns the broker's answer, telling the authenticator's 401, the API
  server's 403 and an admission refusal apart.

One client keeps one transport and one rate limiter for every record. It
holds no Kubernetes credential and no impersonate right. A replayed write,
a delete of an object already gone, and a first write of a root that exists
are answered as applied. With `Config.RootOwners`, which reads roots with
the broker's own account, a first write that meets an existing root counts
as done only when the root's first owner is the record's person, and is
refused as `NAME_RESERVED` otherwise.

`cmd/present-record` is a stand-in caller for the milestones: it presents
one record from a file and prints the answer.

`ListUserBindings` (and `UserBindings`, its pure form) lists every
ClusterRoleBinding and RoleBinding that binds a role directly to a person,
a `User` subject named `oidc:<email>`, for the broker to report. It only
reports: Kubernetes RBAC allows such a binding, and nothing refuses it. A
role bound to a user still applies when the user is impersonated, so it
applies to every delegated write made as them, in every project. Roles
bound to groups keep a delegated write within its project.

## Install

The CRD and the manager are kustomize bases:

- `config/crd` holds the `Backend` and `GroupGrant` CRDs, generated from the Go
  types.
- `config/deploy` holds the manager Deployment, its ServiceAccounts and RBAC,
  the metrics Service and the gRPC Service on port 9000, in the
  `holos-authenticator` namespace, which must exist first.

Pin the image by digest. With a cluster in your current context:

```sh
make install
make deploy IMG=ghcr.io/holos-run/holos-authenticator:vX.Y.Z@sha256:<digest>
```

`make deploy-manifests IMG=...` prints what `make deploy` applies. The Istio
side, an ext_authz extension provider pointing at the gRPC Service and the Lua
filter that splits the joined groups header (`x-impersonate-groups` by default)
into one `Impersonate-Group` header per group, belongs to whatever installs the
mesh; this repository does not ship it.

## Develop

Go, docker with buildx, and make. `make help` lists the targets.

```sh
make build            # bin/holos-authenticator
make test             # every test, with kube-apiserver and etcd from setup-envtest
make generate manifests   # after changing an API type, a doc comment or a marker
make docker-build     # the image for this machine's platform, loaded locally
```

`go test ./...` without `make` runs everything except the envtest tests, which
skip when `KUBEBUILDER_ASSETS` is unset. CI runs them, and fails when the
generated CRD or RBAC is not current.

## Release

A maintainer tags the release, then the dispatch-only **Release** workflow
publishes it. The tag goes on a commit you have reviewed, which must be the
head of `main` when the workflow is dispatched:

```sh
git fetch origin && git log -1 origin/main
git tag -s vX.Y.Z -m vX.Y.Z <sha>
git push origin vX.Y.Z
gh workflow run release.yaml --repo holos-run/authenticator --ref main -f version=vX.Y.Z
```

The workflow's logic is `cmd/release`. It refuses a version that is not
`vX.Y.Z`, a run from any ref but `main`, and a working tree with uncommitted or
untracked files. It fetches the tag and refuses it unless it is an annotated
tag named `vX.Y.Z` pointing at the dispatched commit, whose only signature
block is an OpenPGP signature, which `git verify-tag` checks against a
temporary keyring holding only the keys in `.github/release-signers`; the good
signature's primary-key fingerprint must be one of them. A bad signature, or
one by an expired or revoked key, is refused. It refuses a version whose image
is already published, builds and pushes the multi-arch image, and the workflow
then attests the image's digest. The workflow reads the repository and never
writes to it. See `.github/workflows/release.yaml`.

If `main` moved after you tagged, the dispatched commit is not the tagged one
and the release is refused; since a release tag cannot be moved, release the
next version on the new head instead.

### Release signers

To add a release signer, open a pull request adding the public key, exported
with `gpg --armor --export <fingerprint>`, as
`.github/release-signers/<long key ID>.asc`; the file holds one primary key
and is named for its last 16 hex digits. Only v4 keys, with 40-hex
fingerprints, are accepted.

A signer's key is exactly what its file in the tree says: the workflow fetches
no keys and consults no keyserver, so a revocation published elsewhere is not
seen. To retire a signer, delete its file in a pull request; to revoke a key,
replace its file with the export that carries the revocation.

### Repository protection

The allow-list, `cmd/release` and the workflow all come from the dispatched
commit on `main`, so protection of `main` is the real trust root: whoever can
change `main` can change who may sign a release.

The repository carries these rulesets, applied right after the change that
introduced signed tags merged:

- `main` takes changes only through pull requests, with the CI workflow's `Go`
  check and the `dco / dco` check passing; admins may bypass them only when
  merging a pull request, never by a direct push. No approving review is required: the
  repository has a single maintainer, who cannot approve their own pull
  request.
- Tags `v*` can be created only by maintainers (repository admins, by
  bypass). A second ruleset restricts updates and deletions of `v*` tags with
  no bypass for anyone, so a released version always names the commit it was
  built from.

Before a second person gets write access, `main` must also require an
approving review, with a `CODEOWNERS` file naming the maintainers for
`.github/release-signers/`, `.github/workflows/` and `cmd/release/` and code
owner review required.

Releases up to v0.22.0 had lightweight, unsigned tags pushed by the workflow;
from the next release every tag is signed.

## Contributing

Pull requests are welcome. Every commit you contribute needs a sign-off. With
it, you certify the
[Developer Certificate of Origin](https://developercertificate.org/): in short,
that you have the right to submit the change under the project's open source
license. Read the full text before you sign off, and sign off only for
yourself. `git commit -s` adds the sign-off:

```
Signed-off-by: Your Name <you@example.com>
```

The email in this line must match the email of the commit's author. The
holos-run
[contributing guide](https://github.com/holos-run/.github/blob/main/CONTRIBUTING.md)
says more, including what to expect of a pull request from a fork. Run
`make test` and `make check-generated` before opening a pull request.

## License

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
