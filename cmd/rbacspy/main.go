// Command rbacspy answers who can do what in a cluster, and through which binding.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"

	"github.com/vikozs/rbacspy/internal/collect"
	"github.com/vikozs/rbacspy/internal/model"
	"github.com/vikozs/rbacspy/internal/output"
	"github.com/vikozs/rbacspy/internal/policy"
	"github.com/vikozs/rbacspy/internal/query"
)

// version is set by the release build.
var version = ""

const (
	exitOK         = 0
	exitFindings   = 1 // --fail-on threshold reached
	exitUsage      = 2 // bad command line
	exitIncomplete = 3 // the scan failed, or something could not be checked
)

const usage = `rbacspy - who can do what in the cluster, and through which binding.

USAGE
  rbacspy can <verb> <resource> [flags]  Every subject with the permission, and why
  rbacspy subjects [flags]               Every bound subject
  rbacspy audit --policy [flags]         Check RBAC against hygiene conventions
  rbacspy rules                          List the policy checks
  rbacspy version

RESOURCES
  secrets, deploy, pods/exec, deployments.apps, widgets.example.com, '*'
  Built-in names imply their API group. Any other bare name is looked up in all
  groups. Verb '*' means any verb, resource '*' any resource.

FLAGS
  -n <namespace>       (can) Only grants that apply in this namespace
  --from <dir>         Read an offline dump instead of a live cluster
  --kubectl <bin>      CLI to use (default: oc, then kubectl)
  --context <ctx>      kubeconfig context
  -o <format>          table | json (default table)
  --no-color           Disable ANSI colour
  --allow-incomplete   Exit 0 even if something could not be read
  (audit)
  --policy             Required: turns the opinionated checks on
  --allow-writers <s>  Exempt a subject, for example Group:platform-admins or
                       ServiceAccount:argocd/argocd-application-controller.
                       Exact match, or a prefix ending in *. Repeat it or
                       separate entries with commas
  --rule <id,...>      Only run these checks
  --explain            Full detail for each finding
  --fail-on <sev>      Exit 1 if a finding at or above this severity exists
                       (critical | warning | info)

EXIT CODES
  0 done   1 --fail-on reached   2 bad command line   3 failed or incomplete

rbacspy never writes to your cluster.
`

func main() {
	if fi, err := os.Stdout.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 || os.Getenv("NO_COLOR") != "" {
		output.Color = false
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	switch cmd := args[0]; cmd {
	case "can":
		if len(args) < 3 || strings.HasPrefix(args[1], "-") || strings.HasPrefix(args[2], "-") {
			return bad(stderr, "usage: rbacspy can <verb> <resource> [flags]")
		}
		return whoCan(args[1], args[2], args[3:], stdout, stderr)
	case "subjects":
		return subjects(args[1:], stdout, stderr)
	case "audit":
		return audit(args[1:], stdout, stderr)
	case "rules":
		for _, r := range policy.Rules {
			fmt.Fprintf(stdout, "%-22s %s\n", r[0], r[1])
		}
		return exitOK
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "rbacspy "+buildVersion())
		return exitOK
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		return bad(stderr, "unknown command %q", cmd)
	}
}

func buildVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "dev"
}

func bad(stderr io.Writer, format string, a ...any) int {
	fmt.Fprintf(stderr, "error: "+format+"\nRun 'rbacspy help' for usage.\n", a...)
	return exitUsage
}

// common holds the flags every command shares.
type common struct {
	fs                        *flag.FlagSet
	from, kubectl, kctx, form *string
	noColor, allowIncomplete  *bool
	stdout, stderr            io.Writer
}

func newCommon(cmd string, stdout, stderr io.Writer) *common {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return &common{
		fs: fs, stdout: stdout, stderr: stderr,
		from: fs.String("from", "", ""), kubectl: fs.String("kubectl", "", ""), kctx: fs.String("context", "", ""),
		form: fs.String("o", "table", ""), noColor: fs.Bool("no-color", false, ""),
		allowIncomplete: fs.Bool("allow-incomplete", false, ""),
	}
}

// parse reads and validates the shared flags. done means the caller must return
// code at once.
func (c *common) parse(args []string) (code int, done bool) {
	if err := c.fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(c.stdout, usage)
			return exitOK, true
		}
		return bad(c.stderr, "%v", err), true
	}
	if c.fs.NArg() > 0 {
		return bad(c.stderr, "unexpected argument %q", c.fs.Arg(0)), true
	}
	if *c.form != "table" && *c.form != "json" {
		return bad(c.stderr, "unknown format %q (table, json)", *c.form), true
	}
	if *c.noColor {
		output.Color = false
	}
	return 0, false
}

func (c *common) warn(msg string) { fmt.Fprintln(c.stderr, "warning: "+output.Clean(msg)) }

func (c *common) collect() (model.State, bool) {
	var src collect.Source = &collect.KubectlSource{Bin: *c.kubectl, Context: *c.kctx}
	if *c.from != "" {
		src = collect.DirSource{Dir: *c.from}
	}
	st, err := collect.Collect(src, c.warn)
	if err != nil {
		fmt.Fprintln(c.stderr, "error: "+output.Clean(err.Error()))
		return st, false
	}
	return st, true
}

// finish turns the result of printing and the state into an exit code.
func (c *common) finish(st model.State, err error) int {
	if err != nil {
		fmt.Fprintln(c.stderr, "error: "+err.Error())
		return exitIncomplete
	}
	if len(st.Incomplete) > 0 && !*c.allowIncomplete {
		return exitIncomplete
	}
	return exitOK
}

func whoCan(verb, resource string, args []string, stdout, stderr io.Writer) int {
	c := newCommon("can", stdout, stderr)
	ns := c.fs.String("n", "", "")
	c.fs.StringVar(ns, "namespace", "", "")
	if code, done := c.parse(args); done {
		return code
	}
	spec, err := query.ParseResource(resource)
	if err != nil {
		return bad(stderr, "%v", err)
	}
	spec.Verb, spec.Namespace = strings.ToLower(verb), *ns
	if !query.KnownVerb(spec.Verb) {
		c.warn(fmt.Sprintf("%q is not a standard RBAC verb, so mostly wildcard roles will match", verb))
	}
	if len(spec.Groups) == 0 && spec.Resource != "*" {
		c.warn(fmt.Sprintf("%q is not a built-in resource; matching the name in every API group (use <resource>.<group> to be exact)", resource))
	}
	st, ok := c.collect()
	if !ok {
		return exitIncomplete
	}
	grants := query.WhoCan(st, spec)
	if *c.form == "json" {
		err = output.JSONGrants(stdout, spec.Verb, spec.Resource, spec.Groups, grants, st.Incomplete)
	} else {
		output.Grants(stdout, spec.Verb, spec.Resource, spec.GroupsText(), grants, st.Incomplete)
	}
	return c.finish(st, err)
}

func subjects(args []string, stdout, stderr io.Writer) int {
	c := newCommon("subjects", stdout, stderr)
	if code, done := c.parse(args); done {
		return code
	}
	st, ok := c.collect()
	if !ok {
		return exitIncomplete
	}
	var err error
	if *c.form == "json" {
		err = output.JSONInventory(stdout, query.Subjects(st), st.Incomplete)
	} else {
		output.Inventory(stdout, query.Subjects(st), st.Incomplete)
	}
	return c.finish(st, err)
}

func audit(args []string, stdout, stderr io.Writer) int {
	c := newCommon("audit", stdout, stderr)
	cfg := policy.Default()
	on := c.fs.Bool("policy", false, "")
	explain := c.fs.Bool("explain", false, "")
	ruleList := c.fs.String("rule", "", "")
	failOn := c.fs.String("fail-on", "", "")
	c.fs.Func("allow-writers", "", func(v string) error {
		for _, e := range strings.Split(v, ",") {
			e = strings.TrimSpace(e)
			if err := policy.CheckAllowEntry(e); err != nil {
				return err
			}
			cfg.AllowWriters = append(cfg.AllowWriters, e)
		}
		return nil
	})
	if code, done := c.parse(args); done {
		return code
	}
	if !*on {
		return bad(stderr, "audit applies opinionated checks; confirm that with --policy")
	}
	threshold, gate := map[string]model.Severity{
		"info": model.SevInfo, "warning": model.SevWarning, "critical": model.SevCritical,
	}[strings.ToLower(*failOn)]
	if *failOn != "" && !gate {
		return bad(stderr, "unknown severity %q for --fail-on (critical, warning, info)", *failOn)
	}
	known, only := map[string]bool{}, map[string]bool{}
	for _, r := range policy.Rules {
		known[r[0]] = true
	}
	for _, id := range strings.Split(*ruleList, ",") {
		if id = strings.TrimSpace(id); id == "" {
			continue
		}
		if !known[id] {
			return bad(stderr, "unknown rule %q (see 'rbacspy rules')", id)
		}
		only[id] = true
	}

	st, ok := c.collect()
	if !ok {
		return exitIncomplete
	}
	var found []model.Finding
	for _, f := range policy.Lint(st, cfg) {
		if len(only) == 0 || only[f.Rule] {
			found = append(found, f)
		}
	}
	var err error
	if *c.form == "json" {
		err = output.JSONFindings(stdout, found, st.Incomplete)
	} else {
		output.Findings(stdout, found, *explain, st.Incomplete)
	}
	if err == nil && gate {
		for _, f := range found {
			if f.Severity >= threshold {
				return exitFindings
			}
		}
	}
	return c.finish(st, err)
}
