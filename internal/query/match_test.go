package query

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/vikozs/rbacspy/internal/model"
)

// one builds a state with a single subject bound to a role holding rules.
func one(t *testing.T, rules string, namespaced bool) model.State {
	t.Helper()
	var cr model.ClusterRole
	if err := json.Unmarshal([]byte(`{"metadata":{"name":"r"},"rules":[`+rules+`]}`), &cr); err != nil {
		t.Fatal(err)
	}
	st := model.State{ClusterRoles: []model.ClusterRole{cr}}
	ref, subs := model.RoleRef{Kind: "ClusterRole", Name: "r"}, []model.Subject{{Kind: "User", Name: "u"}}
	if namespaced {
		st.RoleBindings = []model.RoleBinding{{Meta: model.Meta{Name: "b", Namespace: "dev"}, RoleRef: ref, Subjects: subs}}
	} else {
		st.ClusterRoleBindings = []model.ClusterRoleBinding{{Meta: model.Meta{Name: "b"}, RoleRef: ref, Subjects: subs}}
	}
	st.Index()
	return st
}

func TestWhoCanFollowsRBACSemantics(t *testing.T) {
	rule := func(groups, resources, verbs, names string) string {
		s := `{"apiGroups":["` + groups + `"],"resources":["` + resources + `"],"verbs":["` + verbs + `"]`
		if names != "" {
			s += `,"resourceNames":["` + names + `"]`
		}
		return s + "}"
	}
	for _, c := range []struct {
		rule, verb, resource string
		namespaced           bool
		want                 bool
		names                string
	}{
		{rule: rule("example.com", "*", "*", ""), verb: "delete", resource: "secrets"},
		{rule: rule("example.com", "*", "*", ""), verb: "delete", resource: "widgets", want: true},
		{rule: rule("example.com", "*", "*", ""), verb: "delete", resource: "widgets.other.io"},
		{rule: rule("example.com", "secrets", "delete", ""), verb: "delete", resource: "secrets.example.com", want: true},
		{rule: rule("apps", "deployments", "delete", ""), verb: "DELETE", resource: "deploy", want: true},
		{rule: rule("", "deployments", "delete", ""), verb: "delete", resource: "deployments"},
		{rule: rule("", "secrets", "delete", ""), verb: "delete", resource: "secrets.", want: true},
		{rule: rule("", "pods", "create", ""), verb: "create", resource: "pods/exec"},
		{rule: rule("", "pods/exec", "create", ""), verb: "create", resource: "pods/exec", want: true},
		{rule: rule("", "pods/exec", "create", ""), verb: "create", resource: "pods"},
		{rule: rule("*", "*", "create", ""), verb: "create", resource: "pods/exec", want: true},
		{rule: rule("apps", "*/scale", "update", ""), verb: "update", resource: "deployments/scale", want: true},
		{rule: rule("", "secrets", "delete", "my-cert"), verb: "delete", resource: "secrets", want: true, names: "my-cert"},
		{rule: rule("", "secrets", "delete", "a") + "," + rule("", "secrets", "*", ""), verb: "delete", resource: "secrets", want: true},
		{rule: rule("", "secrets", "*", "my-cert"), verb: "create", resource: "secrets"},
		{rule: rule("", "pods/exec", "create", "p"), verb: "create", resource: "pods/exec", want: true, names: "p"},
		{rule: rule("*", "*", "*", ""), verb: "delete", resource: "nodes", namespaced: true},
		{rule: rule("*", "*", "*", ""), verb: "delete", resource: "namespaces", namespaced: true, want: true},
		{rule: rule("*", "*", "*", ""), verb: "list", resource: "namespaces", namespaced: true},
		{rule: rule("*", "*", "*", ""), verb: "use", resource: "scc", namespaced: true, want: true},
		{rule: rule("*", "*", "*", ""), verb: "delete", resource: "pods", namespaced: true, want: true},
	} {
		spec, err := ParseResource(c.resource)
		if err != nil {
			t.Fatal(err)
		}
		spec.Verb = c.verb
		gs := WhoCan(one(t, c.rule, c.namespaced), spec)
		names := ""
		if len(gs) == 1 {
			names = strings.Join(gs[0].ResourceNames, ",")
		}
		if (len(gs) == 1) != c.want || names != c.names {
			t.Errorf("%s %s (namespaced %v) with %s: got %+v", c.verb, c.resource, c.namespaced, c.rule, gs)
		}
	}
}

func TestParseResourceErrors(t *testing.T) {
	for _, bad := range []string{"", "/exec", "pods/", "a/b/c", ".apps"} {
		if s, err := ParseResource(bad); err == nil {
			t.Errorf("%q parsed as %+v", bad, s)
		}
	}
}
