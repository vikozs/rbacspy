package collect

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/vikozs/rbacspy/internal/model"
)

// qualified names the exact API: other operators ship resources called "groups"
// or "roles".
var qualified = map[string]string{
	"roles":               "roles.rbac.authorization.k8s.io",
	"clusterroles":        "clusterroles.rbac.authorization.k8s.io",
	"rolebindings":        "rolebindings.rbac.authorization.k8s.io",
	"clusterrolebindings": "clusterrolebindings.rbac.authorization.k8s.io",
	"groups":              "groups.user.openshift.io",
}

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
	args := []string{"get", qualified[resource], "-o", "json"}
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
		// Only OpenShift has groups. RBAC itself exists everywhere, so for the
		// rest the same message means something is wrong.
		if resource == "groups" && (strings.Contains(msg, "the server doesn't have a resource type") ||
			strings.Contains(msg, "NotFound")) {
			return []byte(`{"items":[]}`), nil
		}
		return nil, fmt.Errorf("get %s: %v: %s", resource, err, strings.TrimSpace(msg))
	}
	return out, nil
}

type DirSource struct{ Dir string }

func (d DirSource) Describe() string { return "offline dump " + d.Dir }

func (d DirSource) Get(resource string) ([]byte, error) {
	return os.ReadFile(filepath.Join(d.Dir, resource+".json"))
}

type list[T any] struct {
	Items []T `json:"items"`
}

func decode[T any](b []byte) ([]T, error) {
	var l list[T]
	err := json.Unmarshal(b, &l)
	return l.Items, err
}

func get[T any](s Source, resource string) ([]T, error) {
	b, err := s.Get(resource)
	if err != nil {
		return nil, fmt.Errorf("could not read %s: %w", resource, err)
	}
	items, err := decode[T](b)
	if err != nil {
		return nil, fmt.Errorf("could not parse %s: %w", resource, err)
	}
	return items, nil
}

// Collect reads the RBAC graph. Roles and bindings are all required: with any of
// them missing, "no subject can" would be a guess. Groups only add the members
// of a group, so without them the answer is still right, just less detailed.
func Collect(s Source, warn func(string)) (model.State, error) {
	var st model.State
	var err error
	if st.Roles, err = get[model.Role](s, "roles"); err != nil {
		return st, err
	}
	if st.ClusterRoles, err = get[model.ClusterRole](s, "clusterroles"); err != nil {
		return st, err
	}
	if st.RoleBindings, err = get[model.RoleBinding](s, "rolebindings"); err != nil {
		return st, err
	}
	if st.ClusterRoleBindings, err = get[model.ClusterRoleBinding](s, "clusterrolebindings"); err != nil {
		return st, err
	}
	st.Groups, err = get[model.Group](s, "groups")
	switch {
	case errors.Is(err, os.ErrNotExist):
		warn("no groups.json in the dump, so group members are not listed (fine on plain Kubernetes)")
	case err != nil:
		msg := err.Error() + "; group members are not listed"
		st.Incomplete = append(st.Incomplete, msg)
		warn(msg)
	}
	st.Index()
	return st, nil
}
