// Package query answers "who can do X" by expanding bindings to roles to rules,
// resolving group membership, and honouring RBAC wildcard semantics.
package query

import (
	"strings"

	"github.com/vikozs/rbacspy/internal/model"
)

// Spec is a permission question. Build it with ParseResource, which fills in the
// API group and scope of built-in resources.
type Spec struct {
	Verb      string   // e.g. "delete"; "*" matches anything
	Resource  string   // e.g. "secrets", "pods/exec"; "*" matches anything
	Groups    []string // API groups to consider; empty == any, "" == core
	Namespace string   // "" == any namespace (cluster-wide + all namespaced)

	clusterScoped bool // a RoleBinding cannot grant it
}

// WhoCan returns every grant of the requested permission.
func WhoCan(st model.State, spec Spec) []model.Grant {
	grants := Walk(st, func(rules []model.PolicyRule, namespaced bool) (bool, []string) {
		if namespaced && !namespacedPossible(spec) {
			return false, nil
		}
		return rulesAllow(rules, spec)
	})
	var out []model.Grant
	for _, g := range grants {
		if spec.Namespace != "" && !g.ClusterWide && g.Namespace != spec.Namespace {
			continue
		}
		g.Verb, g.Resource = spec.Verb, spec.Resource
		out = append(out, g)
	}
	return out
}

// namespacedPossible reports whether a RoleBinding can grant this at all. It
// cannot for cluster-scoped resources, with two exceptions: a request for one
// named Namespace or Project is authorized inside that very namespace, and so is
// the "use" of a security context constraint.
func namespacedPossible(spec Spec) bool {
	if !spec.clusterScoped {
		return true
	}
	verb := strings.ToLower(spec.Verb)
	switch base, _, _ := strings.Cut(spec.Resource, "/"); base {
	case "namespaces", "projects":
		return !contains([]string{"list", "watch", "create", "deletecollection"}, verb)
	case "securitycontextconstraints":
		return verb == "use" || verb == "*"
	}
	return false
}

// Match decides whether a role's rules grant what the caller is looking for.
// names is non-empty when the grant is limited to those objects.
type Match func(rules []model.PolicyRule, namespaced bool) (ok bool, names []string)

// Walk follows every binding to its role and subjects, and returns one grant
// per subject and path whose rules match.
func Walk(st model.State, match Match) []model.Grant {
	var grants []model.Grant

	// ClusterRoleBindings apply cluster-wide (all namespaces).
	for _, crb := range st.ClusterRoleBindings {
		cr, found := st.ClusterRole(crb.RoleRef.Name)
		if !found {
			continue
		}
		ok, names := match(cr.Rules, false)
		if !ok {
			continue
		}
		via := []string{"ClusterRoleBinding/" + crb.Meta.Name, "ClusterRole/" + cr.Meta.Name}
		for _, sub := range crb.Subjects {
			grants = append(grants, expandSubject(st, sub, "", true, names, via)...)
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
		ok, names := match(rules, true)
		if !ok {
			continue
		}
		via := []string{"RoleBinding/" + rb.Meta.Namespace + "/" + rb.Meta.Name, refDesc}
		for _, sub := range rb.Subjects {
			grants = append(grants, expandSubject(st, sub, rb.Meta.Namespace, false, names, via)...)
		}
	}

	return dedupe(grants)
}

// expandSubject turns a binding subject into concrete grants. A Group subject is
// expanded into its member users (via OpenShift Group objects) *and* kept as the
// group itself, because the group binding is the thing that grants access.
func expandSubject(st model.State, sub model.Subject, ns string, clusterWide bool, names, via []string) []model.Grant {
	grants := []model.Grant{{
		Subject: sub, Namespace: ns, ClusterWide: clusterWide, ResourceNames: names, Via: via,
	}}
	if sub.Kind == "Group" {
		for _, user := range st.GroupUsers(sub.Name) {
			grants = append(grants, model.Grant{
				Subject:       model.Subject{Kind: "User", Name: user},
				Namespace:     ns,
				ClusterWide:   clusterWide,
				ResourceNames: names,
				FromGroup:     sub.Name,
				Via:           append(append([]string{}, via...), "via Group/"+sub.Name),
			})
		}
	}
	return grants
}

// rulesAllow reports whether any rule grants the permission. If only rules with
// resourceNames do, it also returns the names they are limited to.
func rulesAllow(rules []model.PolicyRule, spec Spec) (bool, []string) {
	var names []string
	for _, r := range rules {
		if !verbMatch(r.Verbs, spec.Verb) || !groupMatch(r.APIGroups, spec.Groups) || !resourceMatch(r.Resources, spec.Resource) {
			continue
		}
		if len(r.ResourceNames) == 0 {
			return true, nil
		}
		if !namesApply(spec) {
			continue
		}
		for _, n := range r.ResourceNames {
			if !contains(names, n) {
				names = append(names, n)
			}
		}
	}
	return len(names) > 0, names
}

// namesApply: creating a new object and deleting a collection carry no object
// name, so a rule limited by resourceNames never allows them.
func namesApply(spec Spec) bool {
	v := strings.ToLower(spec.Verb)
	return strings.Contains(spec.Resource, "/") || v != "create" && v != "deletecollection"
}

func verbMatch(verbs []string, want string) bool {
	if want == "" || want == "*" {
		// Asking for "any verb": true if the rule grants anything.
		return len(verbs) > 0
	}
	return contains(verbs, "*") || contains(verbs, strings.ToLower(want))
}

func groupMatch(groups, want []string) bool {
	if len(want) == 0 {
		return len(groups) > 0
	}
	if contains(groups, "*") {
		return true
	}
	for _, g := range want {
		if contains(groups, g) {
			return true
		}
	}
	return false
}

// resourceMatch follows the API server: "*" covers everything, "*/scale" covers
// that subresource of everything, and "pods" does not cover "pods/exec".
func resourceMatch(resources []string, want string) bool {
	if want == "" || want == "*" {
		return len(resources) > 0
	}
	want = strings.ToLower(want)
	if contains(resources, "*") || contains(resources, want) {
		return true
	}
	_, sub, ok := strings.Cut(want, "/")
	return ok && contains(resources, "*/"+sub)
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
