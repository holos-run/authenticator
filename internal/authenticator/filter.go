package authenticator

import "fmt"

// GroupFilter decides which mapped groups are forwarded to the upstream API
// server. It is the runtime form of spec.groupMapping.anyOf / noneOf and runs on
// the FINAL mapped group list — after the default groups-claim mapping (with
// spec.oidc.groupsPrefix applied) or after a custom celExpression — so it
// composes with both and entries are written in the exact post-mapping form.
//
// A group g is kept iff (len(anyOf)==0 || g ∈ anyOf) && g ∉ noneOf. Matching is
// exact string equality: no prefix, glob, or subtree form. A group named in both
// lists is dropped (noneOf wins).
//
// Groups the filter removes are DROPPED, not denied: the request proceeds with
// the remaining groups. Kubernetes RBAC is purely additive (no deny rules), so
// withholding a group can only reduce what a request may do. The cost of a drop
// is silent surprise, which is why Apply reports the dropped groups for the Check
// path to log at Info level.
//
// The motivating case: the impersonator credential's RBAC names the groups it may
// impersonate as literal resourceNames and the API server requires EVERY forwarded
// group to be permitted, so one unpermitted group in a user's claim (a
// tenant-minted group, a project custodian group) refuses the whole request. With
// anyOf mirroring the RBAC list the extra groups are dropped and the request
// proceeds with the permitted ones.
//
// A nil *GroupFilter, or one built from two empty lists, is a no-op: Apply returns
// its input unchanged and a nil dropped slice. A GroupFilter is immutable once
// built and safe for concurrent use.
type GroupFilter struct {
	// anyOf is the allowlist as a set; nil/empty means "no allowlist".
	anyOf map[string]struct{}
	// noneOf is the denylist as a set; nil/empty means "nothing excluded".
	noneOf map[string]struct{}
}

// NewGroupFilter builds a GroupFilter from the spec.groupMapping.anyOf and noneOf
// lists. It returns nil when both lists are empty so callers can treat "no
// filter configured" and "nil filter" identically (Apply on a nil receiver is a
// no-op).
func NewGroupFilter(anyOf, noneOf []string) *GroupFilter {
	if len(anyOf) == 0 && len(noneOf) == 0 {
		return nil
	}
	f := &GroupFilter{}
	if len(anyOf) > 0 {
		f.anyOf = make(map[string]struct{}, len(anyOf))
		for _, g := range anyOf {
			f.anyOf[g] = struct{}{}
		}
	}
	if len(noneOf) > 0 {
		f.noneOf = make(map[string]struct{}, len(noneOf))
		for _, g := range noneOf {
			f.noneOf[g] = struct{}{}
		}
	}
	return f
}

// Active reports whether the filter can drop anything: false for a nil filter
// or one with no entries in either list.
func (f *GroupFilter) Active() bool {
	return f != nil && (len(f.anyOf) > 0 || len(f.noneOf) > 0)
}

// Apply partitions groups into the groups to forward (kept) and the groups the
// filter removed (dropped), both in input order. Duplicates in the input are
// preserved as-is on whichever side they fall; the filter neither de-duplicates
// nor reorders. A nil or inactive filter returns groups unchanged and a nil
// dropped slice.
func (f *GroupFilter) Apply(groups []string) (kept, dropped []string) {
	if !f.Active() {
		return groups, nil
	}
	kept = make([]string, 0, len(groups))
	for _, g := range groups {
		if f.keep(g) {
			kept = append(kept, g)
		} else {
			dropped = append(dropped, g)
		}
	}
	return kept, dropped
}

// keep reports whether a single group passes the filter: not in noneOf, and in
// anyOf when an allowlist is configured.
func (f *GroupFilter) keep(g string) bool {
	if _, denied := f.noneOf[g]; denied {
		return false
	}
	if len(f.anyOf) == 0 {
		return true
	}
	_, allowed := f.anyOf[g]
	return allowed
}

// ValidateFilterGroup checks that a spec.groupMapping.anyOf / noneOf entry does
// not name a group the authorizer refuses to forward under the backend's
// groups-header separator sep. The Check path denies, fail-closed, any request
// whose mapped groups contain the active separator or have leading/trailing
// whitespace (firstUnsafeGroup) — such a group is a smuggling signal. The filter
// runs before that guard, so an entry of that shape is not harmless: a noneOf
// entry would match the group and drop it, the guard would then find nothing,
// and a request that is today a 403 would become a logged drop. The reconciler
// therefore rejects the spec (Accepted=False) rather than let a filter entry
// downgrade a refusal into silence. The CRD bounds (MinLength/MaxLength/MaxItems)
// cover empties and lengths; this covers only the shape the encoding forbids.
func ValidateFilterGroup(group, sep string) error {
	if _, unsafe := firstUnsafeGroup([]string{group}, sep); unsafe {
		return fmt.Errorf("group %q contains the groups separator %q or surrounding whitespace, which the authorizer refuses to forward; a filter entry of that shape would turn that refusal into a silent drop", group, sep)
	}
	return nil
}
