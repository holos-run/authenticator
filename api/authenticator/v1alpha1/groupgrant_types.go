package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// BackendReference names a Backend in the GroupGrant's own namespace. It carries
// no namespace field: a GroupGrant can only name a Backend beside it, in the
// authorizer's namespace.
type BackendReference struct {
	// Name of the Backend in the GroupGrant's namespace. Required.
	//
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
}

// GroupGrantSpec defines the groups a GroupGrant adds to one Backend's
// spec.groupMapping.anyOf allowlist.
type GroupGrantSpec struct {
	// BackendRef names the Backend, in this GroupGrant's namespace, whose
	// spec.groupMapping.anyOf allowlist the groups extend. The reference may name
	// a Backend that does not exist yet: the grant then has no effect and reports
	// Ready=False with reason BackendNotFound, and its groups take effect once a
	// Backend of that name is created. Required.
	BackendRef BackendReference `json:"backendRef"`

	// Groups are the mapped group names added to the Backend's anyOf allowlist,
	// written in the exact form the group takes after mapping, as anyOf entries
	// are. The authorizer forwards a mapped group when it is in the Backend's own
	// spec.groupMapping.anyOf or in the groups of any GroupGrant naming the
	// Backend, and is not in spec.groupMapping.noneOf, which still takes
	// precedence.
	//
	// A grant only widens an allowlist that exists. When the Backend's
	// spec.groupMapping.anyOf is empty the Backend has no allowlist and already
	// forwards every mapped group, so a grant changes nothing; it never turns
	// the filter on.
	//
	// The list carries groups only, never user names: the Backend filters
	// groups, and whether a user may be impersonated is decided by the RBAC of
	// the impersonator credential alone.
	//
	// Each entry must be between 1 and 1024 characters; the list holds between 1
	// and 256 entries and rejects duplicates. An entry that contains the Backend's
	// spec.groupsHeaderSeparator character or has leading or trailing whitespace
	// rejects the whole grant (Accepted=False), for the same reason such an anyOf
	// entry rejects a Backend; the Backend ignores a rejected grant and stays
	// Ready.
	//
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=1024
	Groups []string `json:"groups"`
}

// GroupGrantStatus defines the observed state of a GroupGrant. It follows the
// same Gateway-API status convention as a Backend.
type GroupGrantStatus struct {
	// Conditions represent the latest available observations of the grant's
	// state. Accepted is False when an entry in spec.groups is one the Backend
	// cannot accept. Ready is True when the named Backend exists, is Ready, and
	// the groups are part of its allowlist; it is False with reason
	// BackendNotFound while the Backend is missing, and with reason
	// BackendNotReady while the Backend is not Ready.
	//
	// +optional
	// +listType=map
	// +listMapKey=type
	// +patchStrategy=merge
	// +patchMergeKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty" patchStrategy:"merge" patchMergeKey:"type"`

	// ObservedGeneration is the most recent generation observed for this
	// GroupGrant by the authorizer.
	//
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,categories={holos,authenticator}
// +kubebuilder:printcolumn:name="Backend",type=string,JSONPath=`.spec.backendRef.name`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// GroupGrant adds mapped groups to the spec.groupMapping.anyOf allowlist of one
// Backend in the same namespace. It lets each owner of a group add that group
// with an object of its own, in place of an entry in the Backend's shared list:
// the Backend's effective allowlist is its own anyOf together with the groups
// of every GroupGrant that names it. The authorizer reads GroupGrants only in
// its own namespace, as it does Backends. A GroupGrant grants nothing by
// itself: the impersonator credential's RBAC must also permit each group.
type GroupGrant struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// Spec is the Backend the grant names and the groups it adds. Required.
	//
	// +required
	Spec   GroupGrantSpec   `json:"spec"`
	Status GroupGrantStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// GroupGrantList contains a list of GroupGrant.
type GroupGrantList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []GroupGrant `json:"items"`
}

func init() {
	SchemeBuilder.Register(&GroupGrant{}, &GroupGrantList{})
}
