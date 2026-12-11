---
description: GroupGrant adds mapped groups to the spec.groupMapping.anyOf allowlist of one Backend in the same namespace.
docsite: true
title: GroupGrant
---

GroupGrant adds mapped groups to the spec.groupMapping.anyOf allowlist of one
Backend in the same namespace. It lets each owner of a group add that group
with an object of its own, in place of an entry in the Backend's shared list:
the Backend's effective allowlist is its own anyOf together with the groups
of every GroupGrant that names it. The authorizer reads GroupGrants only in
its own namespace, as it does Backends. A GroupGrant grants nothing by
itself: the impersonator credential's RBAC must also permit each group.

| | |
| --- | --- |
| Group | `authenticator.holos.run` |
| Kind | `GroupGrant` |
| List kind | `GroupGrantList` |
| Plural | `groupgrants` |
| Singular | `groupgrant` |
| Categories | `holos`, `authenticator` |
| Scope | Namespaced |
| Versions | `v1alpha1` (served, storage) |

## v1alpha1

### spec

Spec is the Backend the grant names and the groups it adds. Required.

- **Field:** `spec.backendRef`\
  **Type:** `object`\
  **Required:** yes\
  **Description:** BackendRef names the Backend, in this GroupGrant's namespace, whose spec.groupMapping.anyOf allowlist the groups extend. The reference may name a Backend that does not exist yet: the grant then has no effect and reports Ready=False with reason BackendNotFound, and its groups take effect once a Backend of that name is created. Required.

- **Field:** `spec.backendRef.name`\
  **Type:** `string`\
  **Required:** yes\
  **Description:** Name of the Backend in the GroupGrant's namespace. Required.

- **Field:** `spec.groups`\
  **Type:** `[]string`\
  **Required:** yes\
  **Description:** Groups are the mapped group names added to the Backend's anyOf allowlist, written in the exact form the group takes after mapping, as anyOf entries are. The authorizer forwards a mapped group when it is in the Backend's own spec.groupMapping.anyOf or in the groups of any GroupGrant naming the Backend, and is not in spec.groupMapping.noneOf, which still takes precedence. A grant only widens an allowlist that exists. When the Backend's spec.groupMapping.anyOf is empty the Backend has no allowlist and already forwards every mapped group, so a grant changes nothing; it never turns the filter on. The list carries groups only, never user names: the Backend filters groups, and whether a user may be impersonated is decided by the RBAC of the impersonator credential alone. Each entry must be between 1 and 1024 characters; the list holds between 1 and 256 entries and rejects duplicates. An entry that contains the Backend's spec.groupsHeaderSeparator character or has leading or trailing whitespace rejects the whole grant (Accepted=False), for the same reason such an anyOf entry rejects a Backend; the Backend ignores a rejected grant and stays Ready.

### status

GroupGrantStatus defines the observed state of a GroupGrant. It follows the
same Gateway-API status convention as a Backend.

- **Field:** `status.conditions`\
  **Type:** `[]object`\
  **Required:** no\
  **Description:** Conditions represent the latest available observations of the grant's state. Accepted is False when an entry in spec.groups is one the Backend cannot accept. Ready is True when the named Backend exists, is Ready, and the groups are part of its allowlist; it is False with reason BackendNotFound while the Backend is missing, and with reason BackendNotReady while the Backend is not Ready.

- **Field:** `status.conditions[].lastTransitionTime`\
  **Type:** `string (date-time)`\
  **Required:** yes\
  **Description:** lastTransitionTime is the last time the condition transitioned from one status to another. This should be when the underlying condition changed. If that is not known, then using the time when the API field changed is acceptable.

- **Field:** `status.conditions[].message`\
  **Type:** `string`\
  **Required:** yes\
  **Description:** message is a human readable message indicating details about the transition. This may be an empty string.

- **Field:** `status.conditions[].observedGeneration`\
  **Type:** `integer (int64)`\
  **Required:** no\
  **Description:** observedGeneration represents the .metadata.generation that the condition was set based upon. For instance, if .metadata.generation is currently 12, but the .status.conditions[x].observedGeneration is 9, the condition is out of date with respect to the current state of the instance.

- **Field:** `status.conditions[].reason`\
  **Type:** `string`\
  **Required:** yes\
  **Description:** reason contains a programmatic identifier indicating the reason for the condition's last transition. Producers of specific condition types may define expected values and meanings for this field, and whether the values are considered a guaranteed API. The value should be a CamelCase string. This field may not be empty.

- **Field:** `status.conditions[].status`\
  **Type:** `string`\
  **Required:** yes\
  **Description:** status of the condition, one of True, False, Unknown. One of: `True`, `False`, `Unknown`.

- **Field:** `status.conditions[].type`\
  **Type:** `string`\
  **Required:** yes\
  **Description:** type of condition in CamelCase or in foo.example.com/CamelCase.

- **Field:** `status.observedGeneration`\
  **Type:** `integer (int64)`\
  **Required:** no\
  **Description:** ObservedGeneration is the most recent generation observed for this GroupGrant by the authorizer.
