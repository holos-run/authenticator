package delegated

import (
	"context"
	"reflect"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// TestUserBindings checks that the check reports a role bound directly to
// a person, in a ClusterRoleBinding or a RoleBinding, and nothing bound to
// a group, a ServiceAccount or a system user.
func TestUserBindings(t *testing.T) {
	ref := rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "admin"}
	cs := fake.NewSimpleClientset(
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "to-a-person"}, RoleRef: ref, Subjects: []rbacv1.Subject{
			{Kind: rbacv1.GroupKind, Name: "oidc:/platform/owners"},
			{Kind: rbacv1.UserKind, Name: "oidc:owner@example.com"},
		}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "to-a-group"}, RoleRef: ref, Subjects: []rbacv1.Subject{
			{Kind: rbacv1.GroupKind, Name: "oidc:/projects/alpha/roles/owner"},
		}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "to-system"}, RoleRef: ref, Subjects: []rbacv1.Subject{
			{Kind: rbacv1.UserKind, Name: "system:kube-scheduler"},
			{Kind: rbacv1.ServiceAccountKind, Name: "holos-broker", Namespace: "holos-system"},
		}},
		&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "editor", Namespace: "alpha"}, RoleRef: ref, Subjects: []rbacv1.Subject{
			{Kind: rbacv1.UserKind, Name: "oidc:someone@example.com"},
		}},
	)
	got, err := ListUserBindings(context.Background(), cs, "oidc:")
	if err != nil {
		t.Fatal(err)
	}
	want := []UserBinding{
		{Kind: "ClusterRoleBinding", Name: "to-a-person", Role: "ClusterRole/admin", User: "oidc:owner@example.com"},
		{Kind: "RoleBinding", Namespace: "alpha", Name: "editor", Role: "ClusterRole/admin", User: "oidc:someone@example.com"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}
