package output

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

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
		return c("1;31", s.String())
	case model.SevWarning:
		return c("1;33", s.String())
	default:
		return c("36", s.String())
	}
}

func kindColor(kind string) string {
	switch kind {
	case "User":
		return c("1;35", kind)
	case "Group":
		return c("1;34", kind)
	case "ServiceAccount":
		return c("36", kind)
	}
	return kind
}

// WhoCan table.
func Grants(w io.Writer, verb, resource string, gs []model.Grant) {
	if len(gs) == 0 {
		fmt.Fprintf(w, "No subject can %s %s.\n", c("1", verb), c("1", resource))
		return
	}
	fmt.Fprintf(w, "Subjects that can %s %s:\n\n", c("1", verb), c("1", resource))
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, c("1", "KIND\tSUBJECT\tSCOPE\tVIA"))
	for _, g := range gs {
		scope := g.Namespace
		if g.ClusterWide {
			scope = c("33", "cluster-wide")
		}
		name := g.Subject.Name
		if g.Subject.Kind == "ServiceAccount" {
			name = g.Subject.Namespace + "/" + g.Subject.Name
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", kindColor(g.Subject.Kind), name, scope, strings.Join(g.Via, " → "))
	}
	tw.Flush()
	fmt.Fprintf(w, "\n%d grant path(s).\n", len(gs))
}

// Inventory of all subjects.
func Inventory(w io.Writer, counts map[string]int) {
	type kv struct {
		id string
		n  int
	}
	var rows []kv
	for id, n := range counts {
		rows = append(rows, kv{id, n})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].n != rows[j].n {
			return rows[i].n > rows[j].n
		}
		return rows[i].id < rows[j].id
	})
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, c("1", "BINDINGS\tSUBJECT"))
	for _, r := range rows {
		fmt.Fprintf(tw, "%d\t%s\n", r.n, r.id)
	}
	tw.Flush()
}

// Policy findings.
func Findings(w io.Writer, fs []model.Finding, explain bool) {
	if len(fs) == 0 {
		fmt.Fprintln(w, c("32", "No policy deviations found."))
		return
	}
	if !explain {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, c("1", "SEVERITY\tRULE\tSUBJECT/OBJECT\tISSUE"))
		for _, f := range fs {
			who := f.Subject
			if who == "" {
				who = f.Object
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", sevColor(f.Severity), f.Rule, who, f.Title)
		}
		tw.Flush()
		fmt.Fprintf(w, "\n%d finding(s). Run with 'explain' for detail.\n", len(fs))
		return
	}
	for i, f := range fs {
		if i > 0 {
			fmt.Fprintln(w)
		}
		who := f.Subject
		if who == "" {
			who = f.Object
		}
		fmt.Fprintf(w, "%s  %s\n%s  rule=%s\n", sevColor(f.Severity), c("1", f.Title), who, f.Rule)
		fmt.Fprintln(w, "\n"+f.Detail)
		if len(f.Via) > 0 {
			fmt.Fprintln(w, "\n"+c("1", "PATH")+"  "+strings.Join(f.Via, " → "))
		}
		if f.Remedy != "" {
			fmt.Fprintln(w, "\n"+c("1", "SUGGESTION")+"\n"+f.Remedy)
		}
	}
}

func JSONGrants(w io.Writer, gs []model.Grant) error {
	if gs == nil {
		gs = []model.Grant{}
	}
	return enc(w, map[string]any{"grants": gs, "count": len(gs)})
}

func JSONFindings(w io.Writer, fs []model.Finding) error {
	if fs == nil {
		fs = []model.Finding{}
	}
	return enc(w, map[string]any{"findings": fs, "count": len(fs)})
}

func enc(w io.Writer, v any) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(v)
}
