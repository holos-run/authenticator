# holos-authenticator

`holos-run/authenticator` is the public source of holos-authenticator: one Go
module, `go.holos.run/authenticator`, one binary, `cmd/holos-authenticator`,
and the image `ghcr.io/holos-run/holos-authenticator`. `CLAUDE.md` is a symlink
to this file; keep that convention, here and in the directory contracts.

Directory contracts add the detail: [api/AGENTS.md](api/AGENTS.md) for CRD
types and [internal/controller/AGENTS.md](internal/controller/AGENTS.md) for
the reconciler. Read the one for the directory you change.

## Layout

- `api/authenticator/v1alpha1`: the `authenticator.holos.run` types. Their doc
  comments are the `kubectl explain` text and the CRD descriptions.
- `cmd/holos-authenticator`: the manager, which runs the Backend reconciler and
  the ext_authz gRPC server. `cmd/release`: the release program the Release
  workflow runs. `.github/release-signers`: the public keys a release tag
  may be signed by.
- `internal/authenticator`: the ext_authz Check path, OIDC validation, the CEL
  group mapping and filter, credential resolution, the TokenRequest token
  manager, and the host-keyed Store the reconciler fills.
- `internal/controller/authenticator`: the Backend reconciler and its condition
  vocabulary.
- `config/crd/holos-authenticator/bases` and
  `config/deploy/holos-authenticator/rbac/role.yaml` are generated; never edit
  them by hand.
- `docs/`: the docs holos.run publishes at `/docs/authenticator/`, from the
  latest release, under the [docsite contract](https://github.com/holos-run/holos.run/blob/main/docs/contract.md).
  `docs/_index.md` is written by hand. The CRD reference in `docs/api` is made
  from the CRDs by `go tool docsite crd`, the `go generate` line in
  `generate.go`, which `make manifests` runs; never edit it by hand. CI runs
  `go tool docsite check docs`, which exits 1 on a page the site would refuse.

## Rules

- After changing an API type, a doc comment on one, a kubebuilder marker or an
  RBAC marker, run `make generate manifests` and commit the result. CI runs
  `make check-generated` and fails on any difference.
- Run `make test` for a Go change: it provisions kube-apiserver and etcd so
  the envtest tests run. Plain `go test ./...` skips them.
- The Check path is fail-closed: every error is a Denied response, never OK.
  Inbound `Impersonate-*` headers are denied unless the Backend opts into
  delegated impersonation, and inbound `Impersonate-Extra-*` headers are always
  denied. Keep a test for every such path you touch.
- The authorizer reads Secrets and mints tokens only in its own namespace,
  through namespaced Roles; never widen that to a ClusterRole.
- Never commit Secret material, not even a test fixture that looks real; tests
  use `example.test` and `example.com` names and obvious placeholder values.
- Every GitHub Actions `uses:` is pinned by full commit SHA with the version in
  a comment, every workflow starts from `permissions: {}`, and every checkout
  sets `persist-credentials: false`. Workflow behaviour belongs in a Go program,
  not in YAML.
- A release is a signed, annotated tag `vX.Y.Z` a maintainer pushes on a
  reviewed commit that is the head of `main`, then the Release workflow
  dispatched with that version; the workflow verifies the tag and never creates
  one. It accepts only an OpenPGP signature by a v4 key in
  `.github/release-signers/<long key ID>.asc`; a signer is retired by deleting
  its file. Never move, delete or re-push a release tag, and never commit a
  private key, not even a test one: the tests generate theirs.
- `main`'s protection is the release trust root: the signers, `cmd/release`
  and the workflow come from the dispatched commit. Treat a change to
  `.github/release-signers/`, `.github/workflows/` or `cmd/release/` as a
  change to who may release.
- Commit with `git commit -s`: every commit needs a DCO sign-off.
