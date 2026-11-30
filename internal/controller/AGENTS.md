# Controller contracts

These rules apply to the reconciler under `internal/controller/`.

## Reconciliation

- **Rule:** The Backend reconciler is the Store's only writer. It compiles the
  CEL mapping, performs OIDC discovery, and loads the resolved entry into the
  Store; a deleted or invalid Backend leaves no entry behind. A spec error is
  `Accepted=False`; an operational failure such as discovery is
  `Programmed=False` and retried.
- **Check:** Cover each condition transition and the Store contents in the
  envtest tests.
- **Reference:** `internal/controller/authenticator/backend_controller.go`.

## Group grants

- **Rule:** A Backend's effective `anyOf` is its own list widened by the
  groups of every GroupGrant naming it; an empty list stays empty, `noneOf`
  still wins, and a grant with an entry the Backend's separator forbids is
  skipped whole. The Backend reconciler merges the grants; the GroupGrant
  reconciler only writes the grant's status and never touches the Store.
  Grants are read only in the authorizer's namespace, through the namespaced
  Role.
- **Check:** Cover the merge, a deleted grant, a missing Backend and an
  invalid entry in the envtest tests.
- **Reference:** `internal/controller/authenticator/groupgrant_controller.go`.

## Status and events

- **Rule:** Set conditions through the helpers in `conditions.go`, stamping
  `observedGeneration`. Emit Events only for condition transitions, and skip
  the status write when nothing changed.
- **Check:** Cover status updates and condition-event transitions in focused
  reconciler tests.
- **Reference:** `internal/controller/authenticator/conditions.go`.

## Secrets

- **Rule:** The reconciler requests no Secret access. Credentials are resolved
  on the Check path through a namespaced Role in the authorizer's namespace.
- **Check:** `make manifests` leaves no `secrets` rule in the generated
  ClusterRole.
- **Reference:** the RBAC markers in `cmd/holos-authenticator/main.go`.
