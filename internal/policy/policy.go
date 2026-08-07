// Package policy is the optional, opinionated lint mode. It encodes a set of
// RBAC hygiene conventions and flags deviations. Everything here is off unless
// the user runs `rbacspy audit --policy`, and each rule can be disabled.
//
// The defaults encode conventions common in regulated, GitOps-run clusters:
//   - human users and contractors should have read-only (view) access; changes
//     go through automation, not people
//   - bindings should prefer Groups over individual users, so access is managed
//     centrally (LDAP/Keycloak) rather than per-person in the cluster
//   - a small number of subjects legitimately deploy (a CD service account);
//     wide write access spread across many subjects is a smell
package policy

import (
	"fmt"
	"sort"
	"strings"

	"github.com/vikozs/rbacspy/internal/model"
	"github.com/vikozs/rbacspy/internal/query"
)

type Config struct {
	// Subjects allowed to hold write/admin access without being flagged
	// (e.g. the ArgoCD application controller SA, break-glass admins).
	AllowWriters []string
	// Verbs considered "write".
	WriteVerbs []string
}

func Default() Config {
	return Config{
		WriteVerbs: []string{"create", "update", "patch", "delete", "deletecollection", "*"},
	}
}

func (c Config) isAllowedWriter(id string) bool {
	for _, a := range c.AllowWriters {
		if a == id || strings.Contains(id, a) {
			return true
		}
	}
	return false
}

// Lint runs all policy checks.
func Lint(st model.State, cfg Config) []model.Finding {
	var out []model.Finding
	out = append(out, wildcardRoles(st)...)
	out = append(out, userDirectBindings(st)...)
	out = append(out, humansWithWrite(st, cfg)...)
	out = append(out, clusterAdminGrants(st)...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].Subject < out[j].Subject
	})
	for i := range out {
		out[i].SeverityStr = out[i].Severity.String()
	}
	return out
}

// 1. Roles/ClusterRoles granting *:* — the classic over-grant.
func wildcardRoles(st model.State) []model.Finding {
	var out []model.Finding
	check := func(name, kind string, rules []model.PolicyRule) {
		for _, r := range rules {
			if has(r.Verbs, "*") && has(r.Resources, "*") {
				out = append(out, model.Finding{
					Rule: "wildcard-role", Object: kind + "/" + name, Severity: model.SevWarning,
					Title:  "Role grants all verbs on all resources",
					Detail: "A rule with verbs [*] on resources [*] grants unrestricted access. Prefer least-privilege rules that name the verbs and resources actually needed.",
					Remedy: "Replace the wildcard rule with explicit verbs/resources, or restrict who is bound to it.",
				})
				return
			}
		}
	}
	for _, r := range st.ClusterRoles {
		check(r.Meta.Name, "ClusterRole", r.Rules)
	}
	for _, r := range st.Roles {
		check(r.Meta.Namespace+"/"+r.Meta.Name, "Role", r.Rules)
	}
	return out
}

// 2. Bindings to individual Users rather than Groups.
func userDirectBindings(st model.State) []model.Finding {
	var out []model.Finding
	report := func(bindingKind, bindingName string, sub model.Subject) {
		if sub.Kind != "User" {
			return
		}
		out = append(out, model.Finding{
			Rule: "user-direct-binding", Subject: sub.ID(), Object: bindingKind + "/" + bindingName,
			Severity: model.SevInfo,
			Title:    "Binding grants access to an individual user",
			Detail: "This binding names a user directly. Group-based bindings, driven by your " +
				"identity provider (LDAP/Keycloak), keep access managed centrally and make " +
				"joiner/leaver changes automatic. Direct user bindings drift and outlive people.",
			Remedy: "Bind a Group synced from the IdP instead of the individual user.",
		})
	}
	for _, b := range st.RoleBindings {
		for _, s := range b.Subjects {
			report("RoleBinding", b.Meta.Namespace+"/"+b.Meta.Name, s)
		}
	}
	for _, b := range st.ClusterRoleBindings {
		for _, s := range b.Subjects {
			report("ClusterRoleBinding", b.Meta.Name, s)
		}
	}
	return out
}

// 3. Human users/groups with write access (should be automation-only).
func humansWithWrite(st model.State, cfg Config) []model.Finding {
	var out []model.Finding
	seen := map[string]bool{}
	for _, verb := range []string{"create", "update", "patch", "delete"} {
		for _, g := range query.WhoCan(st, query.Spec{Verb: verb, Resource: "*"}) {
			// Only care about Users and Groups (humans), not ServiceAccounts.
			if g.Subject.Kind == "ServiceAccount" {
				continue
			}
			if cfg.isAllowedWriter(g.Subject.ID()) {
				continue
			}
			key := g.Subject.ID()
			if seen[key] {
				continue
			}
			seen[key] = true
			scope := "namespace " + g.Namespace
			if g.ClusterWide {
				scope = "cluster-wide"
			}
			out = append(out, model.Finding{
				Rule: "human-write-access", Subject: g.Subject.ID(), Severity: model.SevWarning,
				Title:  fmt.Sprintf("%s has write access (%s)", g.Subject.Kind, scope),
				Detail: "A human subject can modify resources directly. In a GitOps model, changes " +
					"should flow through automation (a CD service account) after review, not from " +
					"people acting on the cluster. Direct human write access bypasses that control.",
				Via:    g.Via,
				Remedy: "Reduce this subject to read-only (view) and route changes through the CD pipeline. If this subject is legitimately allowed to write, add it to --allow-writers.",
			})
		}
	}
	return out
}

// 4. cluster-admin (or equivalent) grants.
func clusterAdminGrants(st model.State) []model.Finding {
	var out []model.Finding
	for _, crb := range st.ClusterRoleBindings {
		if crb.RoleRef.Name != "cluster-admin" {
			continue
		}
		for _, s := range crb.Subjects {
			sev := model.SevWarning
			if s.Kind == "Group" || s.Kind == "User" {
				sev = model.SevCritical
			}
			out = append(out, model.Finding{
				Rule: "cluster-admin-grant", Subject: s.ID(), Object: "ClusterRoleBinding/" + crb.Meta.Name,
				Severity: sev,
				Title:    fmt.Sprintf("%s is bound to cluster-admin", s.Kind),
				Detail:   "cluster-admin is unrestricted control of the entire cluster. Every subject holding it is a maximal blast radius and a standing audit finding.",
				Remedy:   "Confirm this is intended and minimal. Prefer time-bound break-glass over standing cluster-admin, especially for human subjects.",
			})
		}
	}
	return out
}

func has(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}
