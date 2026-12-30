package query

import (
	"fmt"
	"strings"
)

// builtin describes the resources every cluster has: plural, singular, short
// names, API groups and scope. It answers two questions a bare name leaves open:
// which API group is meant, and whether a RoleBinding can grant it at all.
//
// Format per line: plural singular shorts groups scope. "-" means none, "core"
// is the group without a name, and scope is ns or cluster.
const builtinTable = `
bindings binding - core ns
componentstatuses componentstatus cs core cluster
configmaps configmap cm core ns
endpoints endpoints ep core ns
events event ev core,events.k8s.io ns
limitranges limitrange limits core ns
namespaces namespace ns core cluster
nodes node no core cluster
persistentvolumeclaims persistentvolumeclaim pvc core ns
persistentvolumes persistentvolume pv core cluster
pods pod po core ns
podtemplates podtemplate - core ns
replicationcontrollers replicationcontroller rc core ns
resourcequotas resourcequota quota core ns
secrets secret - core ns
serviceaccounts serviceaccount sa core ns
services service svc core ns
controllerrevisions controllerrevision - apps ns
daemonsets daemonset ds apps ns
deployments deployment deploy apps ns
replicasets replicaset rs apps ns
statefulsets statefulset sts apps ns
horizontalpodautoscalers horizontalpodautoscaler hpa autoscaling ns
cronjobs cronjob cj batch ns
jobs job - batch ns
certificatesigningrequests certificatesigningrequest csr certificates.k8s.io cluster
leases lease - coordination.k8s.io ns
endpointslices endpointslice - discovery.k8s.io ns
flowschemas flowschema - flowcontrol.apiserver.k8s.io cluster
prioritylevelconfigurations prioritylevelconfiguration - flowcontrol.apiserver.k8s.io cluster
ingressclasses ingressclass - networking.k8s.io cluster
ingresses ingress ing networking.k8s.io ns
networkpolicies networkpolicy netpol networking.k8s.io ns
runtimeclasses runtimeclass - node.k8s.io cluster
poddisruptionbudgets poddisruptionbudget pdb policy ns
clusterrolebindings clusterrolebinding - rbac.authorization.k8s.io,authorization.openshift.io cluster
clusterroles clusterrole - rbac.authorization.k8s.io,authorization.openshift.io cluster
rolebindings rolebinding - rbac.authorization.k8s.io,authorization.openshift.io ns
roles role - rbac.authorization.k8s.io,authorization.openshift.io ns
priorityclasses priorityclass pc scheduling.k8s.io cluster
csidrivers csidriver - storage.k8s.io cluster
csinodes csinode - storage.k8s.io cluster
csistoragecapacities csistoragecapacity - storage.k8s.io ns
storageclasses storageclass sc storage.k8s.io cluster
volumeattachments volumeattachment - storage.k8s.io cluster
mutatingwebhookconfigurations mutatingwebhookconfiguration - admissionregistration.k8s.io cluster
validatingwebhookconfigurations validatingwebhookconfiguration - admissionregistration.k8s.io cluster
validatingadmissionpolicies validatingadmissionpolicy - admissionregistration.k8s.io cluster
validatingadmissionpolicybindings validatingadmissionpolicybinding - admissionregistration.k8s.io cluster
customresourcedefinitions customresourcedefinition crd,crds apiextensions.k8s.io cluster
apiservices apiservice - apiregistration.k8s.io cluster
tokenreviews tokenreview - authentication.k8s.io cluster
subjectaccessreviews subjectaccessreview - authorization.k8s.io cluster
securitycontextconstraints securitycontextconstraints scc security.openshift.io cluster
projects project - project.openshift.io cluster
routes route - route.openshift.io ns
`

type builtin struct {
	plural  string
	groups  []string
	cluster bool
}

var byName = func() map[string]builtin {
	m := map[string]builtin{}
	for _, line := range strings.Split(strings.TrimSpace(builtinTable), "\n") {
		f := strings.Fields(line)
		b := builtin{plural: f[0], cluster: f[4] == "cluster"}
		for _, g := range strings.Split(f[3], ",") {
			if g == "core" {
				g = ""
			}
			b.groups = append(b.groups, g)
		}
		m[f[0]], m[f[1]] = b, b
		if f[2] != "-" {
			for _, s := range strings.Split(f[2], ",") {
				m[s] = b
			}
		}
	}
	return m
}()

// ParseResource reads "secrets", "deploy", "pods/exec", "deployments.apps",
// "deployments.apps/scale", "secrets." (explicitly the core group) or "*".
func ParseResource(s string) (Spec, error) {
	name, sub, hasSub := strings.Cut(strings.ToLower(strings.TrimSpace(s)), "/")
	name, group, hasGroup := strings.Cut(name, ".")
	if name == "" || hasSub && (sub == "" || strings.Contains(sub, "/")) {
		return Spec{}, fmt.Errorf("cannot read resource %q", s)
	}
	spec := Spec{Resource: name}
	if hasGroup {
		spec.Groups = []string{group}
	}
	if b, ok := byName[name]; ok && (!hasGroup || contains(b.groups, group)) {
		spec.Resource, spec.clusterScoped = b.plural, b.cluster
		if !hasGroup {
			spec.Groups = b.groups
		}
	}
	if hasSub {
		spec.Resource += "/" + sub
	}
	return spec, nil
}

// GroupsText names the API groups a question covers.
func (s Spec) GroupsText() string {
	if len(s.Groups) == 0 {
		return "any API group"
	}
	var out []string
	for _, g := range s.Groups {
		if g == "" {
			g = "core"
		}
		out = append(out, g)
	}
	return "API group " + strings.Join(out, " or ")
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

// KnownVerb reports whether the API server or a built-in component uses the verb.
func KnownVerb(v string) bool {
	return contains([]string{"*", "get", "list", "watch", "create", "update", "patch", "delete", "deletecollection",
		"bind", "escalate", "impersonate", "approve", "sign", "attest", "use", "proxy"}, v)
}
