# rbacspy

**"Who can delete secrets in production?" — and can you prove it?**

Kubernetes RBAC is easy to write and nearly impossible to read back. Permissions
arrive through RoleBindings and ClusterRoleBindings, point at Roles or
ClusterRoles, get widened by wildcards, and reach people through Group
membership synced from an identity provider. To answer one simple question —
*who can actually do this?* — you have to trace all of that by hand.

rbacspy does the tracing. Ask it a question in plain terms and it shows you every
subject that has the permission **and the exact path that grants it**:

```
$ rbacspy can delete secrets -n payments

KIND    SUBJECT           SCOPE         VIA
Group   platform-admins   cluster-wide  ClusterRoleBinding/admins → ClusterRole/cluster-admin
User    alice             cluster-wide  ClusterRoleBinding/admins → ClusterRole/cluster-admin → via Group/platform-admins
User    contractor-jones  payments      RoleBinding/payments/contractor-edit → ClusterRole/edit (namespaced)
```

That last column is the point. It's not enough to know *that* someone has access
— for an audit you need to show *how*, so you can remove exactly the right
binding.

## Two modes

**Neutral (default): report who can do what.** No opinions, just the facts of the
RBAC graph. Good for answering questions and for evidence.

```sh
rbacspy can delete secrets            # every subject + path, cluster-wide
rbacspy can delete secrets -n payments
rbacspy can '*' secrets               # anyone who can do anything to secrets
rbacspy can create pods/exec          # subresources are separate permissions
rbacspy can delete widgets.example.com  # a custom resource, by API group
rbacspy subjects                      # inventory of every bound subject
```

**Opinionated (`--policy`): lint against hygiene conventions.** Off by default.
When you turn it on, rbacspy flags deviations from a least-privilege, GitOps-run
posture:

```sh
rbacspy audit --policy
rbacspy audit --policy --allow-writers ServiceAccount:argocd/argocd-application-controller
```

```
SEVERITY  RULE                 SUBJECT/OBJECT                                                ISSUE
CRITICAL  cluster-admin-grant  Group:platform-admins in ClusterRoleBinding/admins            Group is bound to cluster-admin
WARNING   human-write-access   User:contractor-jones                                         User has write access (namespace payments)
WARNING   wildcard-role        ClusterRole/cluster-admin                                     Role grants all verbs on all resources
INFO      user-direct-binding  User:contractor-jones in RoleBinding/payments/contractor-edit  Binding grants access to an individual user
```

Add `--explain` for the full detail and every path, `--rule` to run single checks,
and `--fail-on critical` to use it as a gate.

The policy defaults encode conventions common in regulated, GitOps-run clusters:

- **human-write-access** — humans (Users/Groups) should be read-only; changes go
  through a CD service account after review, not from people on the cluster.
  Exempt break-glass subjects with `--allow-writers`.
- **user-direct-binding** — prefer Groups synced from the IdP over binding
  individual users, so joiner/leaver changes are automatic and access doesn't
  outlive people.
- **wildcard-role**: flags Roles granting all verbs on all resources. Limited to
  one API group, such as an operator that owns its own, it is informational.
- **cluster-admin-grant**: every subject with cluster-admin or a role that equals
  it, with human subjects raised to critical. Bound in one namespace, it is one
  level lower.
- **broad-group-write**: everyone who is logged in, anonymous clients, or every
  service account can change something.

`--allow-writers` takes subjects as the output shows them, such as
`Group:platform-admins` or `ServiceAccount:argocd/argocd-application-controller`.
The match is exact. End an entry in `*` for a prefix (`ServiceAccount:argocd/*`).
Allowing a group also covers what its members can do through it. Kubernetes' own
component identities (`system:kube-scheduler` and so on) are not treated as people.

If your conventions differ, the neutral mode still gives you everything; the
policy layer is opt-in and its allow-list is yours to set.

## Why the path matters for compliance

Segregation-of-duties and least-privilege controls (Solvency II, ISO 27001,
SOC 2) don't just ask whether access is limited — they ask you to demonstrate it.
`rbacspy can <verb> <resource> -o json` produces a subject-by-subject grant list
with the binding chain for each, which is exactly the evidence an auditor wants
and exactly what `kubectl auth can-i --list` won't give you across all subjects at
once.

## Safe by design

rbacspy **never writes to your cluster.** It reads RBAC objects (Roles,
ClusterRoles, bindings, and OpenShift Groups) through your existing `oc`/`kubectl`
credentials and reasons about them locally. There is no mutating command in the
tool at all.

It runs fully offline too. Point it at a directory of `kubectl get -o json` dumps:

```sh
(
  set -euo pipefail
  umask 077
  mkdir dump
  for r in roles clusterroles rolebindings clusterrolebindings; do
    oc get "$r" -A -o json > "dump/$r.json"
  done
  # OpenShift only. Leave this line out on plain Kubernetes.
  oc get groups -o json > dump/groups.json
)
rbacspy can delete secrets --from ./dump
rbacspy audit --policy --from ./dump
```

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Everything was read, and `--fail-on` was not reached |
| 1 | A policy finding at or above the `--fail-on` severity exists |
| 2 | Bad command line, for example an unknown rule |
| 3 | Roles or bindings could not be read, or group members are missing |

Without all roles and bindings there is no answer at all: "no subject can" would
be a guess. If only the groups cannot be read, the answer is shown with a note, and
`--allow-incomplete` turns the exit code back to 0.

## Install

```sh
go install github.com/vikozs/rbacspy/cmd/rbacspy@latest
```

Or grab a binary from the [releases](https://github.com/vikozs/rbacspy/releases).

## How it resolves access

- Expands every RoleBinding and ClusterRoleBinding to its Role/ClusterRole and
  rules.
- Follows the API server's matching: `*` verbs and resources, `*/scale` for a
  subresource of everything. A rule on `pods` does not grant `pods/exec`.
- Honours API groups. Built-in names (`secrets`, `deploy`) imply their group; for
  anything else use `<resource>.<group>`, or a bare name to search all groups.
- Shows `resourceNames`: a grant limited to named objects says so in the table
  and in JSON (`resource_names`).
- Resolves OpenShift **Group** subjects to their member users, so a person who
  gets access only through a group still shows up — with `via Group/...` in the
  path.
- Treats ClusterRoleBindings as cluster-wide and RoleBindings as namespaced,
  including the common case of a RoleBinding that references a ClusterRole. Such a
  binding never grants cluster-scoped resources like `nodes`.

### Limitations

- Group resolution uses OpenShift `Group` objects. On vanilla Kubernetes, group
  membership comes from the authenticator (OIDC/tokens) and isn't in the API, so
  rbacspy reports the group subject but can't enumerate its users.
- Aggregated ClusterRoles are read as-is (their effective rules, as the API
  server has already aggregated them, appear on the object).
- rbacspy reasons about RBAC only. It does not evaluate admission webhooks, SCCs,
  or NetworkPolicies.

## What it is not

rbacspy is a read-only auditor, not an RBAC manager. It doesn't create, modify,
or remove bindings. It tells you what your RBAC currently means so you can change
it deliberately, in Git.

## License

Apache-2.0.
