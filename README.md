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
User    zun_contractor1   payments      RoleBinding/payments/contractor-edit → ClusterRole/edit (namespaced)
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
SEVERITY  RULE                 SUBJECT/OBJECT             ISSUE
CRITICAL  cluster-admin-grant  Group:platform-admins      Group is bound to cluster-admin
WARNING   human-write-access   User:zun_contractor1       User has write access (namespace payments)
WARNING   wildcard-role        ClusterRole/cluster-admin  Role grants all verbs on all resources
INFO      user-direct-binding  User:zun_contractor1       Binding grants access to an individual user
```

The policy defaults encode conventions common in regulated, GitOps-run clusters:

- **human-write-access** — humans (Users/Groups) should be read-only; changes go
  through a CD service account after review, not from people on the cluster.
  Exempt legitimate automation with `--allow-writers`.
- **user-direct-binding** — prefer Groups synced from the IdP over binding
  individual users, so joiner/leaver changes are automatic and access doesn't
  outlive people.
- **wildcard-role** — flags Roles granting all verbs on all resources.
- **cluster-admin-grant** — every cluster-admin subject, with human subjects
  raised to critical.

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
mkdir dump
for r in roles clusterroles rolebindings clusterrolebindings groups; do
  oc get $r $( [ "$r" = groups ] || echo --all-namespaces ) -o json > dump/$r.json
done
rbacspy can delete secrets --from ./dump
rbacspy audit --policy --from ./dump
```

## Install

```sh
go install github.com/vikozs/rbacspy/cmd/rbacspy@latest
```

Or grab a binary from the [releases](https://github.com/vikozs/rbacspy/releases).

## How it resolves access

- Expands every RoleBinding and ClusterRoleBinding to its Role/ClusterRole and
  rules.
- Honours RBAC wildcards: `*` verbs and `*` resources match, and subresources
  (`pods/exec`) match their base resource.
- Resolves OpenShift **Group** subjects to their member users, so a person who
  gets access only through a group still shows up — with `via Group/...` in the
  path.
- Treats ClusterRoleBindings as cluster-wide and RoleBindings as namespaced,
  including the common case of a RoleBinding that references a ClusterRole.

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
