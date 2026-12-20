package delegated

import (
	"context"
	"sort"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// UserBinding is a binding of a role directly to a person: a subject of
// kind User whose name is a person's, oidc:<email>. Kubernetes RBAC allows
// one, and nothing here refuses it. It is reported because a role bound to
// a user still applies when the user is impersonated, so it applies to
// every delegated write made as them, in every project, beyond the one
// project the write's group is for. Roles bound to groups keep a delegated
// write within its project.
type UserBinding struct {
	// Kind is ClusterRoleBinding or RoleBinding.
	Kind string
	// Namespace is the RoleBinding's namespace, empty for a
	// ClusterRoleBinding.
	Namespace string
	// Name is the binding's name.
	Name string
	// Role is the role it binds, as Kind/name.
	Role string
	// User is the person it binds the role to.
	User string
}

// UserBindings returns the bindings of clusterBindings and bindings that
// bind a role directly to a user whose name starts with userPrefix, such
// as "oidc:", the prefix holos-authenticator names a person with, sorted.
// A binding to a group, a ServiceAccount or a user of another prefix, such
// as a system: user, is not one.
func UserBindings(clusterBindings []rbacv1.ClusterRoleBinding, bindings []rbacv1.RoleBinding, userPrefix string) []UserBinding {
	var out []UserBinding
	add := func(kind, ns, name string, ref rbacv1.RoleRef, subjects []rbacv1.Subject) {
		for _, s := range subjects {
			if s.Kind == rbacv1.UserKind && strings.HasPrefix(s.Name, userPrefix) {
				out = append(out, UserBinding{Kind: kind, Namespace: ns, Name: name, Role: ref.Kind + "/" + ref.Name, User: s.Name})
			}
		}
	}
	for _, b := range clusterBindings {
		add("ClusterRoleBinding", "", b.Name, b.RoleRef, b.Subjects)
	}
	for _, b := range bindings {
		add("RoleBinding", b.Namespace, b.Name, b.RoleRef, b.Subjects)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.User < b.User
	})
	return out
}

// ListUserBindings lists every ClusterRoleBinding and every RoleBinding of
// the cluster and returns those UserBindings finds, for the broker to
// report. It only reads: it refuses nothing. It needs list on both kinds
// across the cluster.
func ListUserBindings(ctx context.Context, cs kubernetes.Interface, userPrefix string) ([]UserBinding, error) {
	crbs, err := cs.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	rbs, err := cs.RbacV1().RoleBindings(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	return UserBindings(crbs.Items, rbs.Items, userPrefix), nil
}
