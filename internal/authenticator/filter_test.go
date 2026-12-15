package authenticator

import (
	"context"
	"reflect"
	"testing"
)

// TestGroupFilterApply exercises the anyOf/noneOf semantics on the final mapped
// group list: a group is kept iff (len(anyOf)==0 || g ∈ anyOf) && g ∉ noneOf,
// matching by exact string equality, with dropped groups reported in input order.
func TestGroupFilterApply(t *testing.T) {
	tests := []struct {
		name        string
		anyOf       []string
		noneOf      []string
		groups      []string
		wantKept    []string
		wantDropped []string
	}{
		{
			name:        "nil filter is a no-op",
			groups:      []string{"/authenticated", "/projects/evil/roles/owner"},
			wantKept:    []string{"/authenticated", "/projects/evil/roles/owner"},
			wantDropped: nil,
		},
		{
			name:        "empty input stays empty",
			anyOf:       []string{"/authenticated"},
			groups:      nil,
			wantKept:    []string{},
			wantDropped: nil,
		},
		{
			name:        "anyOf keeps only members and reports the rest in input order",
			anyOf:       []string{"/authenticated", "/platform/kubernetes/cluster-viewers"},
			groups:      []string{"/projects/evil/roles/owner", "/authenticated", "/projects/p/custodians/viewer", "/platform/kubernetes/cluster-viewers"},
			wantKept:    []string{"/authenticated", "/platform/kubernetes/cluster-viewers"},
			wantDropped: []string{"/projects/evil/roles/owner", "/projects/p/custodians/viewer"},
		},
		{
			name:        "anyOf with nothing matching drops everything",
			anyOf:       []string{"/authenticated"},
			groups:      []string{"dev", "ops"},
			wantKept:    []string{},
			wantDropped: []string{"dev", "ops"},
		},
		{
			name:        "noneOf removes the named group and keeps the rest",
			noneOf:      []string{"system:masters"},
			groups:      []string{"dev", "system:masters", "ops"},
			wantKept:    []string{"dev", "ops"},
			wantDropped: []string{"system:masters"},
		},
		{
			name:        "entry in both lists is excluded (noneOf wins)",
			anyOf:       []string{"dev", "ops"},
			noneOf:      []string{"ops"},
			groups:      []string{"dev", "ops", "qa"},
			wantKept:    []string{"dev"},
			wantDropped: []string{"ops", "qa"},
		},
		{
			name:        "matching is exact: no prefix or subtree form",
			anyOf:       []string{"/projects"},
			groups:      []string{"/projects/a", "/projects", "projects", "/projects/"},
			wantKept:    []string{"/projects"},
			wantDropped: []string{"/projects/a", "projects", "/projects/"},
		},
		{
			name:        "duplicate mapped groups are preserved on whichever side they fall",
			anyOf:       []string{"dev"},
			groups:      []string{"dev", "ops", "dev", "ops"},
			wantKept:    []string{"dev", "dev"},
			wantDropped: []string{"ops", "ops"},
		},
		{
			name:        "whitespace is significant in an exact match",
			anyOf:       []string{"dev"},
			groups:      []string{" dev", "dev "},
			wantKept:    []string{},
			wantDropped: []string{" dev", "dev "},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := NewGroupFilter(tc.anyOf, tc.noneOf)
			kept, dropped := f.Apply(tc.groups)
			if !reflect.DeepEqual(kept, tc.wantKept) {
				t.Errorf("kept = %#v, want %#v", kept, tc.wantKept)
			}
			if !reflect.DeepEqual(dropped, tc.wantDropped) {
				t.Errorf("dropped = %#v, want %#v", dropped, tc.wantDropped)
			}
		})
	}
}

// TestNewGroupFilterEmptyIsNil asserts two empty lists build no filter (nil) and
// that a nil filter reports inactive and returns its input slice unchanged — the
// backward-compatible "forward every mapped group" default.
func TestNewGroupFilterEmptyIsNil(t *testing.T) {
	for name, f := range map[string]*GroupFilter{
		"both nil":   NewGroupFilter(nil, nil),
		"both empty": NewGroupFilter([]string{}, []string{}),
	} {
		t.Run(name, func(t *testing.T) {
			if f != nil {
				t.Fatalf("NewGroupFilter with no entries = %#v, want nil", f)
			}
			if f.Active() {
				t.Errorf("nil filter reports Active")
			}
			in := []string{"a", "b"}
			kept, dropped := f.Apply(in)
			if !reflect.DeepEqual(kept, in) || dropped != nil {
				t.Errorf("nil filter Apply = (%v, %v), want (%v, nil)", kept, dropped, in)
			}
		})
	}
	if f := NewGroupFilter([]string{"a"}, nil); !f.Active() {
		t.Errorf("filter with an anyOf entry reports inactive")
	}
	if f := NewGroupFilter(nil, []string{"a"}); !f.Active() {
		t.Errorf("filter with a noneOf entry reports inactive")
	}
}

// TestGroupFilterComposesWithMapping proves the filter runs on the FINAL mapped
// list: with the prefixed default mapping the entries must be written in
// prefixed form (an unprefixed entry matches nothing), and with a custom CEL
// expression the filter sees the expression's output. This is the composition
// rule the API documents — no mutual exclusion with groupsPrefix or celExpression.
func TestGroupFilterComposesWithMapping(t *testing.T) {
	tests := []struct {
		name         string
		expr         string
		groupsPrefix string
		anyOf        []string
		noneOf       []string
		claims       map[string]any
		wantKept     []string
		wantDropped  []string
	}{
		{
			name:         "prefixed default mapping, entries written prefixed",
			expr:         DefaultGroupExpression("groups"),
			groupsPrefix: "oidc:",
			anyOf:        []string{"oidc:dev"},
			claims:       map[string]any{"sub": "alice", "groups": []any{"dev", "ops"}},
			wantKept:     []string{"oidc:dev"},
			wantDropped:  []string{"oidc:ops"},
		},
		{
			name:         "prefixed default mapping, unprefixed entry matches nothing",
			expr:         DefaultGroupExpression("groups"),
			groupsPrefix: "oidc:",
			anyOf:        []string{"dev"},
			claims:       map[string]any{"sub": "alice", "groups": []any{"dev"}},
			wantKept:     []string{},
			wantDropped:  []string{"oidc:dev"},
		},
		{
			name:        "custom CEL expression output is what gets filtered",
			expr:        `claims["roles"].map(r, "role:" + r)`,
			noneOf:      []string{"role:admin"},
			claims:      map[string]any{"sub": "alice", "roles": []any{"admin", "viewer"}},
			wantKept:    []string{"role:viewer"},
			wantDropped: []string{"role:admin"},
		},
		{
			name:        "missing groups claim yields no groups and nothing dropped",
			expr:        DefaultGroupExpression("groups"),
			anyOf:       []string{"dev"},
			claims:      map[string]any{"sub": "alice"},
			wantKept:    []string{},
			wantDropped: nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mapper, err := NewGroupMapper(tc.expr)
			if err != nil {
				t.Fatalf("NewGroupMapper: %v", err)
			}
			auth := NewAuthenticator(&fakeVerifier{claims: tc.claims}, mapper, Options{
				UsernameClaim: "sub",
				GroupsPrefix:  tc.groupsPrefix,
				Filter:        NewGroupFilter(tc.anyOf, tc.noneOf),
			})
			id, err := auth.Authenticate(context.Background(), "raw-token")
			if err != nil {
				t.Fatalf("Authenticate: %v", err)
			}
			if !reflect.DeepEqual(id.Groups, tc.wantKept) {
				t.Errorf("Groups = %#v, want %#v", id.Groups, tc.wantKept)
			}
			if !reflect.DeepEqual(id.DroppedGroups, tc.wantDropped) {
				t.Errorf("DroppedGroups = %#v, want %#v", id.DroppedGroups, tc.wantDropped)
			}
		})
	}
}

// TestAuthenticatorNoFilterLeavesDroppedNil asserts the backward-compatible
// default: an Authenticator built with a nil filter forwards every mapped group
// and reports no DroppedGroups.
func TestAuthenticatorNoFilterLeavesDroppedNil(t *testing.T) {
	mapper, err := NewGroupMapper(DefaultGroupExpression("groups"))
	if err != nil {
		t.Fatalf("NewGroupMapper: %v", err)
	}
	auth := NewAuthenticator(&fakeVerifier{claims: map[string]any{"sub": "alice", "groups": []any{"dev", "ops"}}}, mapper, Options{UsernameClaim: "sub"})
	id, err := auth.Authenticate(context.Background(), "raw-token")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if want := []string{"dev", "ops"}; !reflect.DeepEqual(id.Groups, want) {
		t.Errorf("Groups = %v, want %v", id.Groups, want)
	}
	if id.DroppedGroups != nil {
		t.Errorf("DroppedGroups = %v, want nil", id.DroppedGroups)
	}
}

// TestValidateFilterGroup asserts the reconcile-time shape check on anyOf/noneOf
// entries: an entry containing the active separator or surrounding whitespace
// names a group the Check path refuses to forward, and a filter entry of that
// shape would turn that refusal into a silent drop, so it is rejected; everything
// else — including a comma under the default pipe separator
// and a pipe under a custom comma separator — is accepted.
func TestValidateFilterGroup(t *testing.T) {
	tests := []struct {
		name    string
		group   string
		sep     string
		wantErr bool
	}{
		{name: "plain path", group: "/platform/kubernetes/cluster-viewers", sep: "|"},
		{name: "comma is fine under the default pipe", group: "cn=bob,o=example", sep: "|"},
		{name: "pipe is fine under a comma separator", group: "a|b", sep: ","},
		{name: "interior whitespace is fine", group: "cluster viewers", sep: "|"},
		{name: "contains the default separator", group: "dev|ops", sep: "|", wantErr: true},
		{name: "contains a custom separator", group: "a,b", sep: ",", wantErr: true},
		{name: "leading whitespace", group: " dev", sep: "|", wantErr: true},
		{name: "trailing whitespace", group: "dev ", sep: "|", wantErr: true},
		{name: "trailing newline", group: "dev\n", sep: "|", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateFilterGroup(tc.group, tc.sep)
			if (err != nil) != tc.wantErr {
				t.Errorf("ValidateFilterGroup(%q, %q) error = %v, wantErr %v", tc.group, tc.sep, err, tc.wantErr)
			}
		})
	}
}
