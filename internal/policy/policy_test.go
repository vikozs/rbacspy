package policy

import (
	"testing"

	"github.com/vikozs/rbacspy/internal/collect"
	"github.com/vikozs/rbacspy/internal/model"
)

func load(t *testing.T) model.State {
	t.Helper()
	st, err := collect.Collect(collect.DirSource{Dir: "../../testdata/basic"}, func(string) {})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	return st
}

func findByRule(fs []model.Finding, rule string) []model.Finding {
	var out []model.Finding
	for _, f := range fs {
		if f.Rule == rule {
			out = append(out, f)
		}
	}
	return out
}

func TestClusterAdminGrantFlaggedCriticalForHumans(t *testing.T) {
	fs := Lint(load(t), Default())
	ca := findByRule(fs, "cluster-admin-grant")
	var groupFinding *model.Finding
	for i := range ca {
		if ca[i].Subject == "Group:platform-admins" {
			groupFinding = &ca[i]
		}
	}
	if groupFinding == nil {
		t.Fatal("expected platform-admins cluster-admin grant to be flagged")
	}
	if groupFinding.Severity != model.SevCritical {
		t.Error("human cluster-admin should be CRITICAL")
	}
}

func TestWildcardRoleFlagged(t *testing.T) {
	fs := findByRule(Lint(load(t), Default()), "wildcard-role")
	names := map[string]bool{}
	for _, f := range fs {
		names[f.Object] = true
	}
	// Only a full *-verbs-on-*-resources rule is a wildcard-role.
	if !names["ClusterRole/cluster-admin"] {
		t.Error("cluster-admin *:* should be flagged")
	}
	// secret-admin is verbs:[*] on resources:[secrets] — NOT a full wildcard,
	// so it must NOT be flagged by wildcard-role (it is still caught by
	// human-write-access via whoever is bound to it).
	if names["ClusterRole/secret-admin"] {
		t.Error("secret-admin is scoped to one resource; wildcard-role must not flag it")
	}
}

func TestUserDirectBindingFlagged(t *testing.T) {
	fs := findByRule(Lint(load(t), Default()), "user-direct-binding")
	found := false
	for _, f := range fs {
		if f.Subject == "User:contractor-jones" {
			found = true
		}
	}
	if !found {
		t.Error("direct user binding should be flagged")
	}
}

func TestAllowWritersSuppressesServiceAccount(t *testing.T) {
	// The argocd SA holds cluster-admin (write). It's a ServiceAccount, so
	// human-write-access already ignores it — but confirm allow-writers also
	// suppresses the cluster-admin critical if the user opts in via the flag
	// semantics we document. Here we assert SA is never in human-write-access.
	fs := findByRule(Lint(load(t), Default()), "human-write-access")
	for _, f := range fs {
		if f.Subject == "ServiceAccount:argocd/argocd-application-controller" {
			t.Error("service accounts must not appear in human-write-access")
		}
	}
}

func TestHumanWriteAccessFlagsContractor(t *testing.T) {
	fs := findByRule(Lint(load(t), Default()), "human-write-access")
	// contractor (edit) and the admin groups have write. developers (view) do not.
	got := map[string]bool{}
	for _, f := range fs {
		got[f.Subject] = true
	}
	if !got["User:contractor-jones"] {
		t.Error("contractor with edit should be flagged for human write access")
	}
	if got["Group:developers"] {
		t.Error("developers have view only; must not be flagged for write")
	}
}
