package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vikozs/rbacspy/internal/output"
)

const dump = "../../testdata/basic"

func cli(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	output.Color = false
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func partial(t *testing.T, without string) string {
	t.Helper()
	d := t.TempDir()
	files, _ := filepath.Glob(dump + "/*.json")
	for _, f := range files {
		if filepath.Base(f) == without+".json" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, filepath.Base(f)), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func TestBadCommandLines(t *testing.T) {
	for _, args := range [][]string{
		{}, {"nope"}, {"can"}, {"can", "delete"}, {"can", "delete", "pods/"}, {"can", "delete", "pods", "extra"},
		{"audit"}, {"audit", "--policy", "--fail-on", "warn"}, {"audit", "--policy", "--rule", "x"},
		{"audit", "--policy", "--allow-writers", ""}, {"audit", "--policy", "--allow-writers", "bob"},
		{"subjects", "-o", "yaml"}, {"subjects", "--nope"},
	} {
		if code, out, errb := cli(t, args...); code != exitUsage || out != "" || errb == "" {
			t.Errorf("%v: code %d, stdout %q, stderr %q", args, code, out, errb)
		}
	}
}

func TestIncompleteDumpIsAnError(t *testing.T) {
	broken := partial(t, "")
	if err := os.WriteFile(filepath.Join(broken, "rolebindings.json"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dirs := []string{filepath.Join(t.TempDir(), "typo"), broken}
	for _, r := range []string{"roles", "clusterroles", "rolebindings", "clusterrolebindings"} {
		dirs = append(dirs, partial(t, r))
	}
	for _, d := range dirs {
		if code, out, errb := cli(t, "can", "delete", "secrets", "--from", d); code != exitIncomplete || out != "" || !strings.Contains(errb, "error:") {
			t.Errorf("%s: code %d, stdout %q, stderr %q", d, code, out, errb)
		}
	}
	if code, _, errb := cli(t, "can", "delete", "secrets", "--from", partial(t, "groups")); code != exitOK || !strings.Contains(errb, "group members") {
		t.Errorf("groups are optional: code %d, %s", code, errb)
	}
}

func TestLiveCluster(t *testing.T) {
	d := t.TempDir()
	oc := filepath.Join(d, "oc")
	stub := func(groups string) {
		body := "#!/bin/sh\necho \"$*\" >> " + d + "/calls\ncase \"$2\" in groups*) echo '" + groups + "' >&2; exit 1;; esac; echo '{\"items\":[]}'\n"
		if err := os.WriteFile(oc, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	stub("error: the server doesn'\\''t have a resource type")
	if code, out, errb := cli(t, "subjects", "--kubectl", oc); code != exitOK {
		t.Errorf("no groups API: code %d, %s%s", code, out, errb)
	}
	stub("Forbidden")
	if code, out, _ := cli(t, "can", "get", "pods", "--kubectl", oc); code != exitIncomplete || !strings.Contains(out, "NOT CHECKED") {
		t.Errorf("forbidden groups: code %d, %s", code, out)
	}
	calls, _ := os.ReadFile(filepath.Join(d, "calls"))
	if !strings.Contains(string(calls), "get rolebindings.rbac.authorization.k8s.io -o json --all-namespaces") {
		t.Errorf("%s", calls)
	}
}

func TestJSONAndGate(t *testing.T) {
	var got struct {
		Complete bool
		Count    int
		Query    struct {
			Groups []string `json:"api_groups"`
		}
	}
	code, out, _ := cli(t, "can", "delete", "secret", "-n", "payments", "-o", "json", "--from", dump)
	if err := json.Unmarshal([]byte(out), &got); err != nil || code != exitOK || !got.Complete || got.Count != 5 || len(got.Query.Groups) != 1 {
		t.Errorf("code %d, err %v\n%s", code, err, out)
	}
	if code, _, _ := cli(t, "audit", "--policy", "--from", dump, "--fail-on", "critical"); code != exitFindings {
		t.Errorf("code %d", code)
	}
	if code, _, _ := cli(t, "audit", "--policy", "--from", dump, "--fail-on", "critical", "--allow-writers", "Group:platform-admins"); code != exitOK {
		t.Errorf("code %d", code)
	}
}

func TestForgedSubjectNameStaysOnItsLine(t *testing.T) {
	d := partial(t, "rolebindings")
	body := `{"items":[{"metadata":{"namespace":"a","name":"b"},"roleRef":{"kind":"ClusterRole","name":"edit"},"subjects":[{"kind":"User","name":"x\u001b[1A\u001b[2K\ny"}]}]}`
	if err := os.WriteFile(filepath.Join(d, "rolebindings.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"can", "delete", "secrets"}, {"subjects"}, {"audit", "--policy"}, {"audit", "--policy", "--explain"}} {
		_, out, _ := cli(t, append(args, "--from", d)...)
		if strings.Contains(out, "\x1b") || !strings.Contains(out, `x\x1b[1A\x1b[2K\x0ay`) {
			t.Errorf("%v:\n%q", args, out)
		}
	}
}
