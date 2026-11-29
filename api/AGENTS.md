# API contracts

These rules apply to the `authenticator.holos.run` CRD types under `api/`.

## Status

- **Rule:** Every `authenticator.holos.run` CR has `status.conditions` as a
  mergeable `metav1.Condition` map keyed by `type`, `status.observedGeneration`,
  and a `Ready` printer column. Use the shared `Accepted`, `Programmed`, and
  `Ready` condition types and named reasons.
- **Check:** `go test ./api/...` and the envtest reconciler tests.
- **Reference:** `api/authenticator/v1alpha1/backend_types.go`.

## Dependency boundary

- **Rule:** The API package imports only `k8s.io/api*`,
  `k8s.io/apimachinery`, and `sigs.k8s.io/controller-runtime`. Reaching the
  API server or the OIDC issuer is a runtime concern of `internal/`, never an
  API-type import.
- **Check:** `go list -deps ./api/...` names no other module.

## Credentials

- **Rule:** A credential reference names only a Secret or ServiceAccount, never
  a namespace: it resolves in the authorizer's own namespace. Credential
  sources are mutually exclusive, enforced by a CEL rule on the spec.
- **Check:** Cover admission of each source and rejection of both together in
  the envtest tests.
- **Reference:** `SecretReference` and `ServiceAccountReference` in
  `api/authenticator/v1alpha1/common_types.go`.

## API shape and documentation

- **Rule:** API comments are the `kubectl explain` surface: write standalone,
  user-facing prose that says optionality and defaults. Regenerate the CRD base
  after changing comments or markers.
- **Check:** Run `make generate manifests`, then review the CRD
  descriptions; CI fails while they are out of date.
- **Reference:** `config/crd/holos-authenticator/bases/`.

- **Rule:** Preserve forward compatibility: use pointers only where omission
  differs from zero, centralize enums and condition constants, add validation
  bounds to input, choose explicit list semantics, and never rename a JSON
  field without a migration note in its doc comment.
- **Check:** Run `go test ./api/...` and regenerate the CRD.
- **Reference:** `api/authenticator/v1alpha1/common_types.go`.
