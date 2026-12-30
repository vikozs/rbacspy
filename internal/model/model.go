// Package model holds the RBAC types rbacspy reads and the answer types its
// query engine produces. No client-go: everything comes from
// `kubectl get -o json` and is reasoned about as plain structs.
package model

// ---------- shared meta ----------

type Meta struct {
	Name      string            `json:"name"`
	Namespace string            `json:"namespace,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
}

// ---------- rules ----------

type PolicyRule struct {
	APIGroups       []string `json:"apiGroups,omitempty"`
	Resources       []string `json:"resources,omitempty"`
	ResourceNames   []string `json:"resourceNames,omitempty"`
	Verbs           []string `json:"verbs"`
	NonResourceURLs []string `json:"nonResourceURLs,omitempty"`
}

type Role struct {
	Meta  Meta         `json:"metadata"`
	Rules []PolicyRule `json:"rules"`
}

type ClusterRole struct {
	Meta            Meta         `json:"metadata"`
	Rules           []PolicyRule `json:"rules"`
	AggregationRule *struct {
		ClusterRoleSelectors []map[string]any `json:"clusterRoleSelectors"`
	} `json:"aggregationRule,omitempty"`
}

// ---------- bindings ----------

type RoleRef struct {
	Kind string `json:"kind"` // Role | ClusterRole
	Name string `json:"name"`
}

type Subject struct {
	Kind      string `json:"kind"` // User | Group | ServiceAccount
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

func (s Subject) ID() string {
	if s.Kind == "ServiceAccount" {
		return "ServiceAccount:" + s.Namespace + "/" + s.Name
	}
	return s.Kind + ":" + s.Name
}

type RoleBinding struct {
	Meta     Meta      `json:"metadata"`
	RoleRef  RoleRef   `json:"roleRef"`
	Subjects []Subject `json:"subjects"`
}

type ClusterRoleBinding struct {
	Meta     Meta      `json:"metadata"`
	RoleRef  RoleRef   `json:"roleRef"`
	Subjects []Subject `json:"subjects"`
}

// ---------- OpenShift Groups (optional) ----------

type Group struct {
	Meta  Meta     `json:"metadata"`
	Users []string `json:"users"`
}

// ---------- assembled state ----------

type State struct {
	Roles               []Role
	ClusterRoles        []ClusterRole
	RoleBindings        []RoleBinding
	ClusterRoleBindings []ClusterRoleBinding
	Groups              []Group

	roleIdx    map[string]Role        // ns/name
	clusterIdx map[string]ClusterRole // name
	groupIdx   map[string][]string    // group name -> users

	// Incomplete lists what should have been read but was not.
	Incomplete []string
}

func (s *State) Index() {
	s.roleIdx = map[string]Role{}
	for _, r := range s.Roles {
		s.roleIdx[r.Meta.Namespace+"/"+r.Meta.Name] = r
	}
	s.clusterIdx = map[string]ClusterRole{}
	for _, r := range s.ClusterRoles {
		s.clusterIdx[r.Meta.Name] = r
	}
	s.groupIdx = map[string][]string{}
	for _, g := range s.Groups {
		s.groupIdx[g.Meta.Name] = g.Users
	}
}

func (s *State) Role(ns, name string) (Role, bool) { r, ok := s.roleIdx[ns+"/"+name]; return r, ok }
func (s *State) ClusterRole(name string) (ClusterRole, bool) {
	r, ok := s.clusterIdx[name]
	return r, ok
}
func (s *State) GroupUsers(name string) []string { return s.groupIdx[name] }

// ---------- query results ----------

// Grant is one path by which a subject obtains a permission.
type Grant struct {
	Subject   Subject `json:"subject"`
	Verb      string  `json:"verb"`
	Resource  string  `json:"resource"`
	Namespace string  `json:"namespace,omitempty"` // "" == cluster-wide
	// The chain that produced it, e.g. binding -> role -> rule, or
	// group membership -> binding -> role.
	Via         []string `json:"via"`
	ClusterWide bool     `json:"cluster_wide"`
	// ResourceNames limits the grant to these objects. Empty means all of them.
	ResourceNames []string `json:"resource_names,omitempty"`
	// FromGroup is set when a user has the permission only as a group member.
	FromGroup string `json:"from_group,omitempty"`
}

// Finding is a policy-lint result (only in --policy mode).
type Severity int

const (
	SevInfo Severity = iota
	SevWarning
	SevCritical
)

func (s Severity) String() string {
	switch s {
	case SevCritical:
		return "CRITICAL"
	case SevWarning:
		return "WARNING"
	default:
		return "INFO"
	}
}

type Finding struct {
	Rule        string   `json:"rule"`
	Subject     string   `json:"subject,omitempty"`
	Object      string   `json:"object,omitempty"`
	Severity    Severity `json:"-"`
	SeverityStr string   `json:"severity"`
	Title       string   `json:"title"`
	Detail      string   `json:"detail"`
	// Paths lists every chain that leads to the finding, widest scope first.
	Paths  [][]string `json:"paths,omitempty"`
	Remedy string     `json:"remedy,omitempty"`
}
