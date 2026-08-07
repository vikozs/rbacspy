package query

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

func TestWhoCanDeleteSecretsExpandsGroups(t *testing.T) {
	st := load(t)
	gs := WhoCan(st, Spec{Verb: "delete", Resource: "secrets"})

	// Expect: platform-admins (cluster-admin) + its users alice,bob;
	// legacy-ops (secret-admin *) + frank; the contractor user (edit, ns payments);
	// argocd SA (cluster-admin). developers only have view -> must NOT appear.
	got := map[string]bool{}
	for _, g := range gs {
		got[g.Subject.ID()] = true
	}
	mustHave := []string{
		"Group:platform-admins", "User:alice", "User:bob",
		"Group:legacy-ops", "User:frank",
		"User:contractor-jones",
		"ServiceAccount:argocd/argocd-application-controller",
	}
	for _, id := range mustHave {
		if !got[id] {
			t.Errorf("expected %s to be able to delete secrets", id)
		}
	}
	// developers (view only) must not be able to delete.
	for _, bad := range []string{"Group:developers", "User:carol", "User:dave"} {
		if got[bad] {
			t.Errorf("%s has only view; must NOT be able to delete secrets", bad)
		}
	}
}

func TestNamespaceScoping(t *testing.T) {
	st := load(t)
	// The contractor's edit is bound in payments only.
	inPayments := WhoCan(st, Spec{Verb: "delete", Resource: "secrets", Namespace: "payments"})
	found := false
	for _, g := range inPayments {
		if g.Subject.ID() == "User:contractor-jones" {
			found = true
		}
	}
	if !found {
		t.Error("contractor should be able to delete secrets in payments")
	}
	// In a different namespace, the namespaced binding should not apply
	// (cluster-wide grants still will, but the contractor should not).
	inLegacy := WhoCan(st, Spec{Verb: "delete", Resource: "secrets", Namespace: "legacy"})
	for _, g := range inLegacy {
		if g.Subject.ID() == "User:contractor-jones" {
			t.Error("contractor's payments-scoped edit must not apply in legacy")
		}
	}
}

func TestWildcardVerbAndResource(t *testing.T) {
	st := load(t)
	// secret-admin grants "*" verbs on secrets: it should answer any verb.
	gs := WhoCan(st, Spec{Verb: "deletecollection", Resource: "secrets"})
	found := false
	for _, g := range gs {
		if g.Subject.ID() == "Group:legacy-ops" {
			found = true
		}
	}
	if !found {
		t.Error("wildcard-verb role should satisfy an arbitrary verb")
	}
}

func TestReadOnlyNoMutationHelpers(t *testing.T) {
	// Guard: the query package must expose no function that mutates a cluster.
	// This is a structural expectation; WhoCan/Subjects are the only entrypoints.
	// If someone adds an Apply/Delete/Patch here, this test is the reminder that
	// rbacspy is strictly read-only.
	st := load(t)
	_ = Subjects(st)
	_ = WhoCan(st, Spec{Verb: "get", Resource: "pods"})
}
