package authenticator

import (
	"context"
	"reflect"
	"testing"
)

// TestAuthenticatorRequireEmailVerified asserts that with RequireEmailVerified
// only a token whose email_verified claim is the JSON boolean true
// authenticates, and that every other shape of the claim is denied.
func TestAuthenticatorRequireEmailVerified(t *testing.T) {
	tests := []struct {
		name          string
		require       bool
		emailVerified any
		omitClaim     bool
		wantErr       bool
	}{
		{name: "true is allowed", require: true, emailVerified: true},
		{name: "false is denied", require: true, emailVerified: false, wantErr: true},
		{name: "missing is denied", require: true, omitClaim: true, wantErr: true},
		{name: "null is denied", require: true, emailVerified: nil, wantErr: true},
		{name: "string true is denied", require: true, emailVerified: "true", wantErr: true},
		{name: "number is denied", require: true, emailVerified: float64(1), wantErr: true},
		{name: "not required ignores false", require: false, emailVerified: false},
		{name: "not required ignores missing", require: false, omitClaim: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			claims := map[string]any{"sub": "alice", "email": "alice@example.com"}
			if !tc.omitClaim {
				claims["email_verified"] = tc.emailVerified
			}
			mapper, err := NewGroupMapper(DefaultGroupExpression("groups"))
			if err != nil {
				t.Fatalf("NewGroupMapper: %v", err)
			}
			auth := NewAuthenticator(&fakeVerifier{claims: claims}, mapper, Options{
				UsernameClaim:        "email",
				RequireEmailVerified: tc.require,
			})
			id, err := auth.Authenticate(context.Background(), "raw-token")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Authenticate = %+v, want an error", id)
				}
				return
			}
			if err != nil {
				t.Fatalf("Authenticate: %v", err)
			}
			if id.Username != "alice@example.com" {
				t.Errorf("username = %q, want alice@example.com", id.Username)
			}
		})
	}
}

// TestAuthenticatorLowercase asserts LowercaseUsername and LowercaseGroups
// lowercase the names after the claim is read and before the prefix is
// prepended, so a prefix keeps its case, and that the group filter sees the
// lowercased names.
func TestAuthenticatorLowercase(t *testing.T) {
	claims := map[string]any{
		"email":  "Alice@Example.COM",
		"groups": []any{"Dev", "OPS"},
		"roles":  []any{"Admin"},
	}
	tests := []struct {
		name         string
		expr         string
		opts         Options
		wantUsername string
		wantGroups   []string
		wantDropped  []string
	}{
		{
			name:         "off keeps the claims as issued",
			opts:         Options{UsernamePrefix: "oidc:", GroupsPrefix: "oidc:"},
			wantUsername: "oidc:Alice@Example.COM",
			wantGroups:   []string{"oidc:Dev", "oidc:OPS"},
		},
		{
			name:         "username only",
			opts:         Options{UsernamePrefix: "oidc:", LowercaseUsername: true},
			wantUsername: "oidc:alice@example.com",
			wantGroups:   []string{"Dev", "OPS"},
		},
		{
			name:         "groups only",
			opts:         Options{GroupsPrefix: "oidc:", LowercaseGroups: true},
			wantUsername: "Alice@Example.COM",
			wantGroups:   []string{"oidc:dev", "oidc:ops"},
		},
		{
			name:         "prefix is prepended after lowercasing",
			opts:         Options{UsernamePrefix: "OIDC:", GroupsPrefix: "OIDC:", LowercaseUsername: true, LowercaseGroups: true},
			wantUsername: "OIDC:alice@example.com",
			wantGroups:   []string{"OIDC:dev", "OIDC:ops"},
		},
		{
			name: "filter matches the lowercased groups",
			opts: Options{
				GroupsPrefix:    "oidc:",
				LowercaseGroups: true,
				Filter:          NewGroupFilter([]string{"oidc:dev"}, nil),
			},
			wantUsername: "Alice@Example.COM",
			wantGroups:   []string{"oidc:dev"},
			wantDropped:  []string{"oidc:ops"},
		},
		{
			name:         "CEL expression output is lowercased",
			expr:         `claims["roles"].map(r, "Role:" + r)`,
			opts:         Options{LowercaseGroups: true},
			wantUsername: "Alice@Example.COM",
			wantGroups:   []string{"role:admin"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			expr := tc.expr
			if expr == "" {
				expr = DefaultGroupExpression("groups")
			}
			mapper, err := NewGroupMapper(expr)
			if err != nil {
				t.Fatalf("NewGroupMapper: %v", err)
			}
			opts := tc.opts
			opts.UsernameClaim = "email"
			auth := NewAuthenticator(&fakeVerifier{claims: claims}, mapper, opts)
			id, err := auth.Authenticate(context.Background(), "raw-token")
			if err != nil {
				t.Fatalf("Authenticate: %v", err)
			}
			if id.Username != tc.wantUsername {
				t.Errorf("username = %q, want %q", id.Username, tc.wantUsername)
			}
			if !reflect.DeepEqual(id.Groups, tc.wantGroups) {
				t.Errorf("groups = %#v, want %#v", id.Groups, tc.wantGroups)
			}
			if !reflect.DeepEqual(id.DroppedGroups, tc.wantDropped) {
				t.Errorf("dropped = %#v, want %#v", id.DroppedGroups, tc.wantDropped)
			}
		})
	}
}

// TestAuthenticatorRequirePrefix asserts RequirePrefix admits a token whose
// names carry both prefixes and denies, fail-closed, an Authenticator missing
// either prefix, whatever the token holds.
func TestAuthenticatorRequirePrefix(t *testing.T) {
	tests := []struct {
		name    string
		claims  map[string]any
		opts    Options
		wantErr bool
	}{
		{
			name:   "both prefixes are allowed",
			claims: map[string]any{"sub": "alice", "groups": []any{"dev"}},
			opts:   Options{UsernamePrefix: "oidc:", GroupsPrefix: "oidc:"},
		},
		{
			name:   "no groups is allowed",
			claims: map[string]any{"sub": "alice"},
			opts:   Options{UsernamePrefix: "oidc:", GroupsPrefix: "oidc:"},
		},
		{
			name:    "empty username prefix is denied",
			claims:  map[string]any{"sub": "system:admin"},
			opts:    Options{GroupsPrefix: "oidc:"},
			wantErr: true,
		},
		{
			name:    "empty groups prefix is denied",
			claims:  map[string]any{"sub": "alice", "groups": []any{"system:masters"}},
			opts:    Options{UsernamePrefix: "oidc:"},
			wantErr: true,
		},
		{
			name:    "empty groups prefix is denied with no groups",
			claims:  map[string]any{"sub": "alice"},
			opts:    Options{UsernamePrefix: "oidc:"},
			wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mapper, err := NewGroupMapper(DefaultGroupExpression("groups"))
			if err != nil {
				t.Fatalf("NewGroupMapper: %v", err)
			}
			opts := tc.opts
			opts.RequirePrefix = true
			auth := NewAuthenticator(&fakeVerifier{claims: tc.claims}, mapper, opts)
			if !auth.RequirePrefix() {
				t.Errorf("RequirePrefix() = false, want true")
			}
			id, err := auth.Authenticate(context.Background(), "raw-token")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Authenticate = %+v, want an error", id)
				}
				return
			}
			if err != nil {
				t.Fatalf("Authenticate: %v", err)
			}
		})
	}
}

// TestRequirePrefix covers the prefix check on the names Authenticate
// forwards: a username or any one group without its prefix is an error.
func TestRequirePrefix(t *testing.T) {
	tests := []struct {
		name     string
		username string
		groups   []string
		wantErr  bool
	}{
		{name: "all prefixed", username: "oidc:alice", groups: []string{"oidc:dev", "oidc:ops"}},
		{name: "no groups", username: "oidc:alice"},
		{name: "username without prefix", username: "system:admin", groups: []string{"oidc:dev"}, wantErr: true},
		{name: "one group without prefix", username: "oidc:alice", groups: []string{"oidc:dev", "system:masters"}, wantErr: true},
		{name: "prefix match is case sensitive", username: "OIDC:alice", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := requirePrefix(tc.username, tc.groups, "oidc:", "oidc:")
			if gotErr := err != nil; gotErr != tc.wantErr {
				t.Errorf("requirePrefix(%q, %v) error = %v, want error %v", tc.username, tc.groups, err, tc.wantErr)
			}
		})
	}
}
