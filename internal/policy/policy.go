// Package policy is the optional, opinionated lint mode. It encodes a set of
// RBAC hygiene conventions and flags deviations. Everything here is off unless
// the user runs `rbacspy audit --policy`, and --rule selects single checks.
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
	// (e.g. the ArgoCD application controller SA, break-glass admins). Entries
	// look like the subjects in the output, and match exactly unless they end
	// in "*". Allowing a group also covers access its members get through it.
	AllowWriters []string
	// Verbs considered "write". A rule with verb "*" always counts.
	WriteVerbs []string
}

func Default() Config {
	return Config{
		WriteVerbs: []string{"create", "update", "patch", "delete", "deletecollection"},
	}
}

// Rules lists the checks: ID and summary.
var Rules = [][2]string{
	{"broad-group-write", "Everyone, or every service account, can change something"},
	{"cluster-admin-grant", "A subject holds cluster-admin or an equivalent role"},
	{"human-write-access", "A user or group can change resources directly"},
	{"user-direct-binding", "A binding names an individual user"},
	{"wildcard-role", "A role grants all verbs on all resources"},
}

// CheckAllowEntry validates one AllowWriters entry, so that a typo cannot
// silently exempt nobody, or everybody.
func CheckAllowEntry(e string) error {
	kind, name, _ := strings.Cut(e, ":")
	switch {
	case kind != "User" && kind != "Group" && kind != "ServiceAccount":
	case strings.TrimSuffix(name, "*") == "" || strings.Contains(strings.TrimSuffix(name, "*"), "*"):
	case kind == "ServiceAccount" && (strings.HasPrefix(name, "/") || !strings.Contains(name, "/")):
	default:
		return nil
	}
	return fmt.Errorf("%q is not User:<name>, Group:<name> or ServiceAccount:<namespace>/<name> (a trailing * is allowed)", e)
}

func (c Config) isAllowedWriter(id string) bool {
	for _, a := range c.AllowWriters {
		if CheckAllowEntry(a) != nil {
			continue
		}
		if a == id {
			return true
		}
		if p, ok := strings.CutSuffix(a, "*"); ok && strings.HasPrefix(id, p) {
			return true
		}
	}
	return false
}

// allows reports whether the subject, or the group that gave it access, is
// exempt.
func (c Config) allows(g model.Grant) bool {
	return c.isAllowedWriter(normalize(g.Subject).ID()) ||
		g.FromGroup != "" && c.isAllowedWriter("Group:"+g.FromGroup)
}

// normalize turns the user name of a service account into that service account.
func normalize(s model.Subject) model.Subject {
	if s.Kind == "User" {
		if rest, ok := strings.CutPrefix(s.Name, "system:serviceaccount:"); ok {
			if ns, name, ok := strings.Cut(rest, ":"); ok {
				return model.Subject{Kind: "ServiceAccount", Namespace: ns, Name: name}
			}
		}
	}
	return s
}

type class int

const (
	human     class = iota
	broad           // a group that anyone, or any workload, belongs to
	automated       // service accounts and cluster components
)

// classify sorts subjects. The "system:" prefix is reserved for Kubernetes; what
// remains human under it is the administrator identity and its group.
func classify(s model.Subject) class {
	s = normalize(s)
	switch {
	case s.Kind == "ServiceAccount":
		return automated
	case !strings.HasPrefix(s.Name, "system:"):
		return human
	case s.Name == "system:authenticated", s.Name == "system:unauthenticated", s.Name == "system:anonymous",
		strings.HasPrefix(s.Name, "system:authenticated:"), s.Name == "system:serviceaccounts":
		return broad
	case s.Name == "system:admin", s.Name == "system:masters", s.Name == "system:cluster-admins":
		return human
	}
	return automated
}

// Lint runs all policy checks.
func Lint(st model.State, cfg Config) []model.Finding {
	var out []model.Finding
	out = append(out, wildcardRoles(st)...)
	out = append(out, userDirectBindings(st)...)
	out = append(out, humansWithWrite(st, cfg)...)
	out = append(out, clusterAdminGrants(st, cfg)...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		if a, b := out[i].Subject+out[i].Object, out[j].Subject+out[j].Object; a != b {
			return a < b
		}
		return out[i].Rule < out[j].Rule
	})
	for i := range out {
		out[i].SeverityStr = out[i].Severity.String()
	}
	return out
}

// unlimited: all verbs on all resources in all API groups, for any object name.
func unlimited(rules []model.PolicyRule) bool {
	for _, r := range rules {
		if has(r.Verbs, "*") && has(r.Resources, "*") && has(r.APIGroups, "*") && len(r.ResourceNames) == 0 {
			return true
		}
	}
	return false
}

// 1. Roles/ClusterRoles granting everything: the classic over-grant.
func wildcardRoles(st model.State) []model.Finding {
	var out []model.Finding
	check := func(name, kind string, rules []model.PolicyRule) {
		f := model.Finding{
			Rule: "wildcard-role", Object: kind + "/" + name, Severity: model.SevWarning,
			Title:  "Role grants all verbs on all resources",
			Detail: "A rule with verbs [*] on resources [*] in all API groups grants unrestricted access. Prefer least-privilege rules that name the verbs and resources actually needed.",
			Remedy: "Replace the wildcard rule with explicit verbs/resources, or restrict who is bound to it.",
		}
		if unlimited(rules) {
			out = append(out, f)
			return
		}
		var groups []string
		for _, r := range rules {
			if !has(r.Verbs, "*") || !has(r.Resources, "*") || len(r.ResourceNames) > 0 {
				continue
			}
			for _, g := range r.APIGroups {
				if g == "" {
					g = "core"
				}
				if !has(groups, g) {
					groups = append(groups, g)
				}
			}
		}
		if len(groups) == 0 {
			return
		}
		list := strings.Join(groups, ", ")
		if !has(groups, "core") {
			f.Severity = model.SevInfo // an operator owning its own API group
		}
		f.Title = "Role grants all verbs on all resources in API group " + list
		f.Detail = "A rule with verbs [*] on resources [*] covers everything in API group " + list + ", including resources added to it later."
		out = append(out, f)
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
		if sub.Kind != "User" || classify(sub) != human {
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

// 3. Human users/groups with write access (should be automation-only), and
// built-in groups that contain everybody.
func humansWithWrite(st model.State, cfg Config) []model.Finding {
	bySubject := map[string][]model.Grant{}
	for _, g := range query.Walk(st, func(rules []model.PolicyRule, _ bool) (bool, []string) { return writes(rules, cfg) }) {
		if classify(g.Subject) == automated || cfg.allows(g) {
			continue
		}
		bySubject[g.Subject.ID()] = append(bySubject[g.Subject.ID()], g)
	}
	var out []model.Finding
	for id, grants := range bySubject {
		// Widest first: that is what the title must describe.
		sort.SliceStable(grants, func(i, j int) bool { return width(grants[i]) > width(grants[j]) })
		f := model.Finding{
			Rule: "human-write-access", Subject: id, Severity: model.SevWarning,
			Title: fmt.Sprintf("%s has write access (%s)", grants[0].Subject.Kind, scope(grants)),
			Detail: "A human subject can modify resources directly. In a GitOps model, changes " +
				"should flow through automation (a CD service account) after review, not from " +
				"people acting on the cluster. Direct human write access bypasses that control.",
			Remedy: "Reduce this subject to read-only (view) and route changes through the CD pipeline. If this subject is legitimately allowed to write, add it to --allow-writers.",
		}
		if classify(grants[0].Subject) == broad {
			f.Rule = "broad-group-write"
			f.Title = fmt.Sprintf("Everyone in %s has write access (%s)", grants[0].Subject.Name, scope(grants))
			f.Detail = "This is a built-in identity for whole classes of clients, not a team. Whoever " +
				"matches it (every logged-in user, every anonymous request, or every workload with a " +
				"service account token) can modify these resources."
			f.Remedy = "Bind the specific groups or service accounts that need this instead."
		}
		for _, g := range grants {
			path := append([]string{}, g.Via...)
			if len(g.ResourceNames) > 0 {
				path = append(path, "only "+strings.Join(g.ResourceNames, ", "))
			}
			f.Paths = append(f.Paths, path)
		}
		out = append(out, f)
	}
	return out
}

// writes reports whether the rules allow changing anything. Review resources
// are excluded: "creating" one only asks the API server a question.
func writes(rules []model.PolicyRule, cfg Config) (bool, []string) {
	var names []string
	for _, r := range rules {
		verb := has(r.Verbs, "*")
		for _, w := range cfg.WriteVerbs {
			verb = verb || has(r.Verbs, w)
		}
		real := false
		for _, res := range r.Resources {
			real = real || !strings.HasSuffix(res, "reviews")
		}
		if !verb || !real {
			continue
		}
		if len(r.ResourceNames) == 0 {
			return true, nil
		}
		names = append(names, r.ResourceNames...)
	}
	return len(names) > 0, names
}

func width(g model.Grant) int {
	w := 0
	if g.ClusterWide {
		w += 2
	}
	if len(g.ResourceNames) == 0 {
		w++
	}
	return w
}

// scope describes the widest reach of grants, which are sorted widest first.
func scope(grants []model.Grant) string {
	limited := ""
	if len(grants[0].ResourceNames) > 0 {
		limited = ", named objects only"
	}
	if grants[0].ClusterWide {
		return "cluster-wide" + limited
	}
	var ns []string
	for _, g := range grants {
		if !has(ns, g.Namespace) {
			ns = append(ns, g.Namespace)
		}
	}
	sort.Strings(ns)
	switch {
	case len(ns) == 1:
		return "namespace " + ns[0] + limited
	case len(ns) <= 3:
		return "namespaces " + strings.Join(ns, ", ") + limited
	}
	return fmt.Sprintf("%d namespaces%s", len(ns), limited)
}

// 4. cluster-admin (or equivalent) grants.
func clusterAdminGrants(st model.State, cfg Config) []model.Finding {
	var out []model.Finding
	report := func(s model.Subject, role, binding, ns string) {
		if cfg.isAllowedWriter(normalize(s).ID()) {
			return
		}
		sev := model.SevWarning
		if classify(s) != automated {
			sev = model.SevCritical
		}
		f := model.Finding{
			Rule: "cluster-admin-grant", Subject: s.ID(), Object: binding,
			Title:  fmt.Sprintf("%s is bound to cluster-admin", s.Kind),
			Detail: "cluster-admin is unrestricted control of the entire cluster. Every subject holding it is a maximal blast radius and a standing audit finding.",
			Remedy: "Confirm this is intended and minimal. Prefer time-bound break-glass over standing cluster-admin, especially for human subjects.",
		}
		if role != "cluster-admin" {
			f.Title = fmt.Sprintf("%s is bound to %s, which equals cluster-admin", s.Kind, role)
		}
		if ns != "" {
			sev-- // full control, but of one namespace
			f.Title += " (namespace " + ns + ")"
			f.Detail = "This subject has unrestricted control of namespace " + ns + ", including its secrets, role bindings and quotas."
		}
		f.Severity = sev
		if s.Kind == "Group" {
			if m := st.GroupUsers(s.Name); len(m) > 0 {
				f.Detail += " Members: " + strings.Join(m, ", ") + "."
			}
		}
		out = append(out, f)
	}
	full := func(role string) bool {
		cr, ok := st.ClusterRole(role)
		return role == "cluster-admin" || ok && unlimited(cr.Rules)
	}
	for _, b := range st.ClusterRoleBindings {
		if full(b.RoleRef.Name) {
			for _, s := range b.Subjects {
				report(s, b.RoleRef.Name, "ClusterRoleBinding/"+b.Meta.Name, "")
			}
		}
	}
	for _, b := range st.RoleBindings {
		ok := b.RoleRef.Kind == "ClusterRole" && full(b.RoleRef.Name)
		if r, found := st.Role(b.Meta.Namespace, b.RoleRef.Name); b.RoleRef.Kind == "Role" && found {
			ok = unlimited(r.Rules)
		}
		if ok {
			for _, s := range b.Subjects {
				report(s, b.RoleRef.Name, "RoleBinding/"+b.Meta.Namespace+"/"+b.Meta.Name, b.Meta.Namespace)
			}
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
