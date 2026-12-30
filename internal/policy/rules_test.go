package policy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/vikozs/rbacspy/internal/model"
)

func state(t *testing.T, js string) model.State {
	t.Helper()
	var d struct {
		Roles               []model.Role
		ClusterRoles        []model.ClusterRole
		RoleBindings        []model.RoleBinding
		ClusterRoleBindings []model.ClusterRoleBinding
		Groups              []model.Group
	}
	if err := json.Unmarshal([]byte(js), &d); err != nil {
		t.Fatal(err)
	}
	st := model.State{Roles: d.Roles, ClusterRoles: d.ClusterRoles, RoleBindings: d.RoleBindings,
		ClusterRoleBindings: d.ClusterRoleBindings, Groups: d.Groups}
	st.Index()
	return st
}

func subjects(fs []model.Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Subject)
	}
	return strings.Join(out, " ")
}

const writers = `{"ClusterRoles":[
  {"metadata":{"name":"w"},"rules":[{"apiGroups":[""],"resources":["secrets"],"verbs":["deletecollection"]}]},
  {"metadata":{"name":"ask"},"rules":[{"apiGroups":["authorization.k8s.io"],"resources":["selfsubjectaccessreviews"],"verbs":["create"]}]}],
 "Groups":[{"metadata":{"name":"ops"},"users":["alice"]}],
 "RoleBindings":[{"metadata":{"namespace":"dev","name":"b"},"roleRef":{"kind":"ClusterRole","name":"w"},"subjects":[{"kind":"User","name":"bob"}]}],
 "ClusterRoleBindings":[
  {"metadata":{"name":"all"},"roleRef":{"kind":"ClusterRole","name":"ask"},"subjects":[{"kind":"Group","name":"system:authenticated"}]},
  {"metadata":{"name":"b"},"roleRef":{"kind":"ClusterRole","name":"w"},"subjects":[
   {"kind":"User","name":"bob"},{"kind":"User","name":"bobby"},{"kind":"Group","name":"ops"},
   {"kind":"User","name":"system:kube-scheduler"},{"kind":"User","name":"system:serviceaccount:cd:bot"},{"kind":"Group","name":"system:nodes"}]}]}`

func TestAllowListIsExact(t *testing.T) {
	st := state(t, writers)
	for allow, want := range map[string]string{
		"":            "Group:ops User:alice User:bob User:bobby",
		"User:bob":    "Group:ops User:alice User:bobby",
		"User:bob*":   "Group:ops User:alice",
		"Group:ops":   "User:bob User:bobby",
		"alice":       "Group:ops User:alice User:bob User:bobby",
		"User:nobody": "Group:ops User:alice User:bob User:bobby",
	} {
		cfg := Default()
		cfg.AllowWriters = []string{allow}
		if got := subjects(findByRule(Lint(st, cfg), "human-write-access")); got != want {
			t.Errorf("allow %q: got %q, want %q", allow, got, want)
		}
	}
	for _, bad := range []string{"", "bob", "User:", "User:*", "User:a*b", "ServiceAccount:bot", "ServiceAccount:/bot"} {
		if CheckAllowEntry(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestWidestScopeAndAllPaths(t *testing.T) {
	for _, f := range findByRule(Lint(state(t, writers), Default()), "human-write-access") {
		if f.Subject == "User:bob" && (!strings.Contains(f.Title, "cluster-wide") || len(f.Paths) != 2) {
			t.Errorf("%+v", f)
		}
	}
}

func TestSystemIdentities(t *testing.T) {
	fs := Lint(state(t, writers), Default())
	if got := subjects(findByRule(fs, "user-direct-binding")); strings.Contains(got, "system:") {
		t.Errorf("components reported as people: %s", got)
	}
	if got := findByRule(fs, "broad-group-write"); len(got) != 0 {
		t.Errorf("asking an access review is not writing: %+v", got)
	}
	broad := strings.Replace(writers, `"name":"ask"},"subjects"`, `"name":"w"},"subjects"`, 1)
	if got := findByRule(Lint(state(t, broad), Default()), "broad-group-write"); subjects(got) != "Group:system:authenticated" {
		t.Errorf("%+v", got)
	}
}

func TestClusterAdminEquivalents(t *testing.T) {
	st := state(t, `{"ClusterRoles":[
	  {"metadata":{"name":"ops-full"},"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]},
	  {"metadata":{"name":"own"},"rules":[{"apiGroups":["example.com"],"resources":["*"],"verbs":["*"]}]}],
	 "Groups":[{"metadata":{"name":"g"},"users":["alice"]}],
	 "RoleBindings":[{"metadata":{"namespace":"dev","name":"rb"},"roleRef":{"kind":"ClusterRole","name":"ops-full"},"subjects":[{"kind":"User","name":"bob"}]}],
	 "ClusterRoleBindings":[
	  {"metadata":{"name":"own"},"roleRef":{"kind":"ClusterRole","name":"own"},"subjects":[{"kind":"User","name":"carol"}]},
	  {"metadata":{"name":"crb"},"roleRef":{"kind":"ClusterRole","name":"ops-full"},"subjects":[{"kind":"Group","name":"g"},{"kind":"ServiceAccount","namespace":"cd","name":"bot"}]}]}`)
	got := map[string]model.Finding{}
	for _, f := range findByRule(Lint(st, Default()), "cluster-admin-grant") {
		got[f.Subject] = f
	}
	if len(got) != 3 || got["Group:g"].Severity != model.SevCritical || !strings.Contains(got["Group:g"].Detail, "alice") ||
		got["User:bob"].Severity != model.SevWarning || !strings.Contains(got["User:bob"].Title, "namespace dev") {
		t.Errorf("%+v", got)
	}
	cfg := Default()
	cfg.AllowWriters = []string{"ServiceAccount:cd/bot"}
	if s := subjects(findByRule(Lint(st, cfg), "cluster-admin-grant")); strings.Contains(s, "bot") {
		t.Errorf("allowed service account still reported: %s", s)
	}
	for _, f := range findByRule(Lint(st, Default()), "wildcard-role") {
		if f.Object == "ClusterRole/own" && (f.Severity != model.SevInfo || !strings.Contains(f.Title, "example.com")) {
			t.Errorf("%+v", f)
		}
	}
}
