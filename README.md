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
| `authenticator.holos.run/v1alpha1` | `Backend` |

A `Backend` describes one API server the authorizer fronts: the request Host it
matches, the upstream server URL and an optional CA bundle, the OIDC issuer and
client that validate tokens, the claims-to-groups CEL mapping and group filter,
optional delegated impersonation (`kubectl --as` passthrough), and the
privileged credential the authorizer presents upstream. `kubectl explain
backend.spec` describes every field; the types are under `api/`.

The credential lives in the authorizer's own namespace, never the Backend's:
either a Secret, `holos-authenticator-backend-creds` by default, read on the
request path, or a token the authorizer mints for the
`holos-authenticator-impersonator` ServiceAccount with the TokenRequest API.
The authorizer never creates the Secret: whatever installs it provides it.

Every failure is fail-closed: an unknown Host, a missing or invalid token, an
unreadable credential or an internal error is a Denied response, never OK.

## Install

The CRD and the manager are kustomize bases:

- `config/crd` holds the `Backend` CRD, generated from the Go types.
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

A release is the dispatch-only **Release** workflow, given a version
`vX.Y.Z`. Its logic is `cmd/release`: it refuses a version that is not
`vX.Y.Z` or whose tag exists, builds and pushes the multi-arch image, pushes
the tag on the dispatched commit, and the workflow then attests the image's
digest. See `.github/workflows/release.yaml`.

## Contributing

Pull requests are welcome. Every commit must carry a Developer Certificate of
Origin sign-off, which `git commit -s` adds:

```
Signed-off-by: Your Name <you@example.com>
```

By signing off you certify the [DCO](https://developercertificate.org/) for
that commit. Run `make test` and `make check-generated` before opening a pull
request.

## License

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
