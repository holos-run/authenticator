# API contracts

These rules apply to `holos.run` CRD types under `api/`. ADR-22 and the
group ADRs hold their rationale.

## Cross-namespace references

- **Rule:** A cross-namespace reference between `holos.run` CRs needs a
  `security.holos.run` `ReferenceGrant` in the referent namespace. Its `from`
  authorizes the referrer group, kind, and namespace; its `to` authorizes the
  local group, kind, and optional name. A missing grant is rejected with
  `Ready=False`, never silently honored.
- **Check:** Exercise the matching and rejection paths in the referring
  reconciler's focused tests.
- **Reference:** [ADR-22](../docs/adr/ADR-22.md#the-referencegrant-kind).

## Status and drift observability

- **Rule:** Every `holos.run` CR has
  `status.conditions` as a mergeable `metav1.Condition` map keyed by `type`,
  `status.observedGeneration`, and a `Ready` printer column. Use shared
  `Accepted`, `Programmed`, and `Ready` condition types and named reasons.
- **Check:** `go test ./api/...` includes the scheme and Gateway-API-status
  shape checks.
- **Reference:** [ADR-22](../docs/adr/ADR-22.md#rich-status-reporting-on-all-holosrun-crs),
  [ADR-19](../docs/adr/ADR-19.md#status-conditions-gateway-api-model), and
  [ADR-18](../docs/adr/ADR-18.md).

- **Rule:** A CR that fronts an external system reports `lastValidatedTime`.
  Mutating CRs also report `lastMutatedTime`, `lastMutationReason`
  (`SpecChange` or `DriftRemediation`), and `lastDriftTime`; read-only
  validators omit mutation fields.
- **Check:** Add API and controller tests for every status field introduced.
- **Reference:** [ADR-22](../docs/adr/ADR-22.md#drift-observability-status-for-external-resource-crs).

## External-resource lifecycle

- **Rule:** A mutating CR for a nameable external resource declares
  `spec.adopt` unless exempt, derives identity from immutable spec fields rather
  than `metadata.name`, and uses omitted/`Delete`/`Orphan` deletion-policy
  semantics. Read-only validators omit both fields; set-membership managers may
  omit `adopt` but retain deletion policy. Rename or transfer by orphaning the
  old CR, then adopting from the new one.
- **Check:** Cover created, adopted, deleted, and orphaned paths in reconciler
  tests.
- **Reference:** [ADR-22](../docs/adr/ADR-22.md#adopt--preserve-lifecycle-contract-for-external-resource-crs),
  [ADR-19](../docs/adr/ADR-19.md#ownership-and-the-claim-model), and
  [ADR-20](../docs/adr/ADR-20.md).

## API shape and documentation

- **Rule:** API comments are the `kubectl explain` surface: write standalone,
  user-facing prose that says optionality and defaults. Regenerate the matching
  service CRD base after changing comments or markers.
- **Check:** Run `make controller-generate controller-manifests` or
  `make authenticator-generate authenticator-manifests`, then review the CRD
  descriptions.
- **Reference:** `api/quay/v1alpha1/organization_types.go` and
  `config/crd/holos-controller/bases/`.

- **Rule:** Preserve forward compatibility: use pointers only where omission
  differs from zero, centralize owning-type enums and condition constants, add
  validation bounds to tenant input, choose explicit list semantics, and never
  rename JSON fields emitted by CUE.
- **Check:** Run `go test ./api/...` and regenerate affected CRDs.
- **Reference:** [ADR-22](../docs/adr/ADR-22.md) and
  `api/quay/v1alpha1/common_types.go`.

- **Rule:** A resource-owning `keycloak.holos.run` Kind maps CamelCase to its
  upstream Keycloak `ResourceType` in SCREAMING_SNAKE form. A non-resource Kind
  needs a justified exception in the scheme-driven mapping test.
- **Check:** `go test ./api/keycloak/v1alpha1 -run TestKind`.
- **Reference:** `api/keycloak/v1alpha1/kind_mapping_test.go` and
  [ADR-20](../docs/adr/ADR-20.md).
