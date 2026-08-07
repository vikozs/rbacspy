package collect

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/vikozs/rbacspy/internal/model"
)

type Source interface {
	Get(resource string) ([]byte, error)
	Describe() string
}

type KubectlSource struct {
	Bin     string
	Context string
}

func (k *KubectlSource) bin() (string, error) {
	if k.Bin != "" {
		return k.Bin, nil
	}
	for _, c := range []string{"oc", "kubectl"} {
		if p, err := exec.LookPath(c); err == nil {
			k.Bin = p
			return p, nil
		}
	}
	return "", fmt.Errorf("neither oc nor kubectl found on PATH; use --from <dir>")
}

func (k *KubectlSource) Describe() string { return "live cluster" }

func (k *KubectlSource) Get(resource string) ([]byte, error) {
	bin, err := k.bin()
	if err != nil {
		return nil, err
	}
	args := []string{"get", resource, "-o", "json"}
	// Groups are cluster-scoped OpenShift objects; the rest we want all namespaces.
	if resource != "groups" {
		args = append(args, "--all-namespaces")
	}
	if k.Context != "" {
		args = append(args, "--context", k.Context)
	}
	cmd := exec.Command(bin, args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := stderr.String()
		if strings.Contains(msg, "the server doesn't have a resource type") ||
			strings.Contains(msg, "NotFound") {
			return []byte(`{"items":[]}`), nil // e.g. groups on vanilla k8s
		}
		return nil, fmt.Errorf("get %s: %v: %s", resource, err, strings.TrimSpace(msg))
	}
	return out, nil
}

type DirSource struct{ Dir string }

func (d DirSource) Describe() string { return "offline dump " + d.Dir }

func (d DirSource) Get(resource string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(d.Dir, resource+".json"))
	if os.IsNotExist(err) {
		return []byte(`{"items":[]}`), nil
	}
	return b, err
}

type list[T any] struct {
	Items []T `json:"items"`
}

func decode[T any](b []byte) ([]T, error) {
	var l list[T]
	err := json.Unmarshal(b, &l)
	return l.Items, err
}

func get[T any](s Source, resource string, warn func(string)) []T {
	b, err := s.Get(resource)
	if err != nil {
		warn(fmt.Sprintf("could not read %s: %v", resource, err))
		return nil
	}
	items, err := decode[T](b)
	if err != nil {
		warn(fmt.Sprintf("could not parse %s: %v", resource, err))
		return nil
	}
	return items
}

func Collect(s Source, warn func(string)) (model.State, error) {
	st := model.State{
		Roles:               get[model.Role](s, "roles", warn),
		ClusterRoles:        get[model.ClusterRole](s, "clusterroles", warn),
		RoleBindings:        get[model.RoleBinding](s, "rolebindings", warn),
		ClusterRoleBindings: get[model.ClusterRoleBinding](s, "clusterrolebindings", warn),
		Groups:              get[model.Group](s, "groups", warn),
	}
	st.Index()
	return st, nil
}
