// Package query answers "who can do X" by expanding bindings to roles to rules,
// resolving group membership, and honouring RBAC wildcard semantics.
package query

import (
	"strings"

	"github.com/vikozs/rbacspy/internal/model"
)

// Spec is a permission question.
type Spec struct {
	Verb      string // e.g. "delete"; "*" matches anything
	Resource  string // e.g. "secrets"; "*" matches anything
	Namespace string // "" == any namespace (cluster-wide + all namespaced)
}

// WhoCan returns every grant of the requested permission.
func WhoCan(st model.State, spec Spec) []model.Grant {
	var grants []model.Grant

	// ClusterRoleBindings apply cluster-wide (all namespaces).
	for _, crb := range st.ClusterRoleBindings {
		cr, ok := st.ClusterRole(crb.RoleRef.Name)
		if !ok {
			continue
		}
		if !rulesAllow(cr.Rules, spec) {
			continue
		}
		via := []string{"ClusterRoleBinding/" + crb.Meta.Name, "ClusterRole/" + cr.Meta.Name}
		for _, sub := range crb.Subjects {
			grants = append(grants, expandSubject(st, sub, spec, "", true, via)...)
		}
	}

	// RoleBindings apply within their namespace. The ref may be a Role or a
	// ClusterRole (used namespaced).
	for _, rb := range st.RoleBindings {
		var rules []model.PolicyRule
		var refDesc string
		switch rb.RoleRef.Kind {
		case "Role":
			r, ok := st.Role(rb.Meta.Namespace, rb.RoleRef.Name)
			if !ok {
				continue
			}
			rules = r.Rules
			refDesc = "Role/" + r.Meta.Name
		case "ClusterRole":
			cr, ok := st.ClusterRole(rb.RoleRef.Name)
			if !ok {
				continue
			}
			rules = cr.Rules
			refDesc = "ClusterRole/" + cr.Meta.Name + " (namespaced)"
		default:
			continue
		}
		if spec.Namespace != "" && rb.Meta.Namespace != spec.Namespace {
			continue
		}
		if !rulesAllow(rules, spec) {
			continue
		}
		via := []string{"RoleBinding/" + rb.Meta.Namespace + "/" + rb.Meta.Name, refDesc}
		for _, sub := range rb.Subjects {
			grants = append(grants, expandSubject(st, sub, spec, rb.Meta.Namespace, false, via)...)
		}
	}

	return dedupe(grants)
}

// expandSubject turns a binding subject into concrete grants. A Group subject is
// expanded into its member users (via OpenShift Group objects) *and* kept as the
// group itself, because the group binding is the thing that grants access.
func expandSubject(st model.State, sub model.Subject, spec Spec, ns string, clusterWide bool, via []string) []model.Grant {
	base := model.Grant{
		Subject: sub, Verb: spec.Verb, Resource: spec.Resource,
		Namespace: ns, ClusterWide: clusterWide, Via: via,
	}
	grants := []model.Grant{base}

	if sub.Kind == "Group" {
		for _, user := range st.GroupUsers(sub.Name) {
			grants = append(grants, model.Grant{
				Subject:     model.Subject{Kind: "User", Name: user},
				Verb:        spec.Verb,
				Resource:    spec.Resource,
				Namespace:   ns,
				ClusterWide: clusterWide,
				Via:         append(append([]string{}, via...), "via Group/"+sub.Name),
			})
		}
	}
	return grants
}

// rulesAllow reports whether any rule grants (verb,resource).
func rulesAllow(rules []model.PolicyRule, spec Spec) bool {
	for _, r := range rules {
		if verbMatch(r.Verbs, spec.Verb) && resourceMatch(r.Resources, spec.Resource) {
			return true
		}
	}
	return false
}

func verbMatch(verbs []string, want string) bool {
	if want == "" || want == "*" {
		// Asking for "any verb": true if the rule grants anything.
		return len(verbs) > 0
	}
	for _, v := range verbs {
		if v == "*" || strings.EqualFold(v, want) {
			return true
		}
	}
	return false
}

func resourceMatch(resources []string, want string) bool {
	if want == "" || want == "*" {
		return len(resources) > 0
	}
	// Normalise subresources: "pods/exec" — match on the base too.
	base := want
	if i := strings.Index(want, "/"); i >= 0 {
		base = want[:i]
	}
	for _, r := range resources {
		if r == "*" || strings.EqualFold(r, want) || strings.EqualFold(r, base) {
			return true
		}
	}
	return false
}

func dedupe(gs []model.Grant) []model.Grant {
	seen := map[string]bool{}
	var out []model.Grant
	for _, g := range gs {
		key := g.Subject.ID() + "|" + g.Namespace + "|" + strings.Join(g.Via, ">")
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, g)
	}
	return out
}

// Subjects lists every distinct subject in the cluster's bindings, with a count
// of how they're bound — used by the "inventory" view.
func Subjects(st model.State) map[string]int {
	counts := map[string]int{}
	add := func(subs []model.Subject) {
		for _, s := range subs {
			counts[s.ID()]++
		}
	}
	for _, b := range st.RoleBindings {
		add(b.Subjects)
	}
	for _, b := range st.ClusterRoleBindings {
		add(b.Subjects)
	}
	return counts
}
