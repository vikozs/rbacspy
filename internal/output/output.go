package output

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/vikozs/rbacspy/internal/model"
)

var Color = true

func c(code, s string) string {
	if !Color {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

func sevColor(s model.Severity) string {
	switch s {
	case model.SevCritical:
		return "1;31"
	case model.SevWarning:
		return "1;33"
	default:
		return "36"
	}
}

func kindColor(kind string) string {
	switch kind {
	case "User":
		return "1;35"
	case "Group":
		return "1;34"
	case "ServiceAccount":
		return "36"
	}
	return ""
}

// Clean makes text from the cluster safe to print: control and other invisible characters become visible escapes, so a
// crafted name can neither move the cursor nor hide a line.
func Clean(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case unicode.IsPrint(r):
			b.WriteRune(r)
		case r < 0x100:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
		i += n
	}
	return b.String()
}

// cell is text plus an optional colour. Kept apart, because escape codes must
// not count when columns are aligned.
type cell struct{ text, color string }

func table(w io.Writer, header []string, rows [][]cell) {
	head := make([]cell, len(header))
	for i, h := range header {
		head[i] = cell{h, "1"}
	}
	rows = append([][]cell{head}, rows...)
	width := make([]int, len(header))
	for _, r := range rows {
		for i := range r {
			r[i].text = Clean(r[i].text)
			width[i] = max(width[i], utf8.RuneCountInString(r[i].text))
		}
	}
	for _, r := range rows {
		for i, x := range r {
			if i < len(r)-1 {
				x.text += strings.Repeat(" ", width[i]-utf8.RuneCountInString(x.text)+2)
			}
			if x.color != "" {
				x.text = c(x.color, x.text)
			}
			fmt.Fprint(w, x.text)
		}
		fmt.Fprintln(w)
	}
}

func path(via []string) string { return strings.Join(via, " → ") }

// Grants answers "who can". groups says which API groups were considered.
func Grants(w io.Writer, verb, resource, groups string, gs []model.Grant, incomplete []string) {
	what := c("1", Clean(verb)) + " " + c("1", Clean(resource)) + " (" + Clean(groups) + ")"
	if len(gs) == 0 {
		fmt.Fprintf(w, "No subject can %s.\n", what)
		notChecked(w, incomplete)
		return
	}
	fmt.Fprintf(w, "Subjects that can %s:\n\n", what)
	var rows [][]cell
	limited := 0
	for _, g := range gs {
		scope := cell{g.Namespace, ""}
		if g.ClusterWide {
			scope = cell{"cluster-wide", "33"}
		}
		if len(g.ResourceNames) > 0 {
			limited++
			scope.text += ", only " + strings.Join(g.ResourceNames, ", ")
		}
		name := g.Subject.Name
		if g.Subject.Kind == "ServiceAccount" {
			name = g.Subject.Namespace + "/" + g.Subject.Name
		}
		rows = append(rows, []cell{{g.Subject.Kind, kindColor(g.Subject.Kind)}, {name, ""}, scope, {path(g.Via), ""}})
	}
	table(w, []string{"KIND", "SUBJECT", "SCOPE", "VIA"}, rows)
	fmt.Fprintf(w, "\n%d grant path(s)", len(gs))
	if limited > 0 {
		fmt.Fprintf(w, ", %d of them limited to named objects", limited)
	}
	fmt.Fprintln(w, ".")
	notChecked(w, incomplete)
}

type bound struct {
	Subject  string `json:"subject"`
	Bindings int    `json:"bindings"`
}

func sorted(counts map[string]int) []bound {
	rows := []bound{}
	for id, n := range counts {
		rows = append(rows, bound{id, n})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Bindings != rows[j].Bindings {
			return rows[i].Bindings > rows[j].Bindings
		}
		return rows[i].Subject < rows[j].Subject
	})
	return rows
}

// Inventory of all subjects.
func Inventory(w io.Writer, counts map[string]int, incomplete []string) {
	var rows [][]cell
	for _, r := range sorted(counts) {
		rows = append(rows, []cell{{fmt.Sprint(r.Bindings), ""}, {r.Subject, ""}})
	}
	table(w, []string{"BINDINGS", "SUBJECT"}, rows)
	notChecked(w, incomplete)
}

func notChecked(w io.Writer, incomplete []string) {
	if len(incomplete) == 0 {
		return
	}
	fmt.Fprintln(w, "\n"+c("1;33", fmt.Sprintf("NOT CHECKED (%d)", len(incomplete))))
	for _, s := range incomplete {
		fmt.Fprintln(w, "  - "+Clean(s))
	}
}

// Findings prints the policy audit.
func Findings(w io.Writer, fs []model.Finding, explain bool, incomplete []string) {
	if len(fs) == 0 {
		if len(incomplete) == 0 {
			fmt.Fprintln(w, c("32", "No policy deviations found."))
		} else {
			fmt.Fprintln(w, c("1;33", "No policy deviations found in what could be read, but the audit is INCOMPLETE."))
		}
		notChecked(w, incomplete)
		return
	}
	if !explain {
		var rows [][]cell
		for _, f := range fs {
			rows = append(rows, []cell{{f.Severity.String(), sevColor(f.Severity)}, {f.Rule, ""}, {who(f), ""}, {f.Title, ""}})
		}
		table(w, []string{"SEVERITY", "RULE", "SUBJECT/OBJECT", "ISSUE"}, rows)
		fmt.Fprintf(w, "\n%d finding(s). Add --explain for detail.\n", len(fs))
		notChecked(w, incomplete)
		return
	}
	for i, f := range fs {
		if i > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "%s  %s\n%s  rule=%s\n", c(sevColor(f.Severity), f.Severity.String()), c("1", Clean(f.Title)), Clean(who(f)), f.Rule)
		fmt.Fprintln(w, "\n"+Clean(f.Detail))
		if len(f.Paths) > 0 {
			fmt.Fprintln(w, "\n"+c("1", "PATHS"))
			for _, p := range f.Paths {
				fmt.Fprintln(w, "  - "+Clean(path(p)))
			}
		}
		if f.Remedy != "" {
			fmt.Fprintln(w, "\n"+c("1", "SUGGESTION")+"\n"+Clean(f.Remedy))
		}
	}
	notChecked(w, incomplete)
}

// who names the subject and, where there is one, the binding to look at.
func who(f model.Finding) string {
	if f.Subject != "" && f.Object != "" {
		return f.Subject + " in " + f.Object
	}
	return f.Subject + f.Object
}

func JSONGrants(w io.Writer, verb, resource string, groups []string, gs []model.Grant, incomplete []string) error {
	if gs == nil {
		gs = []model.Grant{}
	}
	if len(groups) == 0 {
		groups = []string{"*"}
	}
	return enc(w, map[string]any{"grants": gs, "count": len(gs),
		"query": map[string]any{"verb": verb, "resource": resource, "api_groups": groups}}, incomplete)
}

func JSONInventory(w io.Writer, counts map[string]int, incomplete []string) error {
	return enc(w, map[string]any{"subjects": sorted(counts), "count": len(counts)}, incomplete)
}

func JSONFindings(w io.Writer, fs []model.Finding, incomplete []string) error {
	if fs == nil {
		fs = []model.Finding{}
	}
	return enc(w, map[string]any{"findings": fs, "count": len(fs)}, incomplete)
}

func enc(w io.Writer, v map[string]any, incomplete []string) error {
	if incomplete == nil {
		incomplete = []string{}
	}
	v["complete"], v["not_checked"] = len(incomplete) == 0, incomplete
	e := json.NewEncoder(w)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	return e.Encode(v)
}
