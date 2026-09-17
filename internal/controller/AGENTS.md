# Controller contracts

These rules apply to reconcilers under `internal/controller/`. ADR-22 and the
group ADRs hold their rationale; `internal/controller/quay/` is the worked
example.

## Reconciliation

- **Rule:** Wait for an unready declarative dependency with a nil-error
  `RequeueAfter`, not a synthesized error. Add CR-to-CR watches and map
  functions; gate a dependent on `Ready=True` for the dependency's current
  `observedGeneration`. Return `reconcile.TerminalError` for spec-terminal
  failures.
- **Check:** Add focused reconciler tests for dependency waits, watches, stale
  generations, and terminal failures.
- **Reference:** [ADR-22](../../docs/adr/ADR-22.md) and
  `internal/controller/quay/organization_controller.go`.

## Status, events, and mutations

- **Rule:** Patch status through `ctrlshared.PatchStatus`. Emit Events only for
  condition transitions, even when timestamp status updates are more frequent.
  After every completed external create, update, delete, assign, or remove,
  stamp the mutation before returning a later failure; carry healed drift into
  that stamp and `lastDriftTime`.
- **Check:** Cover status patches, condition-event transitions, partial failure,
  and drift-remediation stamps in focused reconciler tests.
- **Reference:** [ADR-22](../../docs/adr/ADR-22.md#drift-observability-status-for-external-resource-crs)
  and `internal/controller/shared/status.go`.

## External-resource ownership

- **Rule:** Use claim/adopt/release for an existing external resource. Require
  an ownership marker or explicit `spec.adopt`; release adopted objects without
  destructive cleanup; implement omitted/`Delete`/`Orphan` deletion policy
  consistently.
- **Check:** Cover claim conflicts, adoption, release, delete, and orphan paths
  in the relevant controller package.
- **Reference:** [ADR-22](../../docs/adr/ADR-22.md#adopt--preserve-lifecycle-contract-for-external-resource-crs)
  and `internal/controller/quay/`.

## Shared code

- **Rule:** Put a helper needed across controller groups in
  `internal/controller/shared`; do not make a divergent group-local copy.
- **Check:** Run focused package tests after changing shared plumbing.
- **Reference:** `internal/controller/shared/` and [ADR-18](../../docs/adr/ADR-18.md).
