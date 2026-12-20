#!/usr/bin/env python3
"""
k8s_privesc.py - find Kubernetes privilege-escalation paths from manifests.

Model
-----
Nodes are identities: "sa:<ns>/<name>", "user:<name>", "group:<name>", plus two
terminal goals:  NODE (root on a worker node)  and  CLUSTER-ADMIN.

Edges ("if you are X you can become Y") come from RBAC permissions:

  create pods / workloads in ns N                -> any SA in N   (mount its token)
     ... and if N's Pod Security level is privileged (or unset)  -> NODE
         (privileged pod / hostPath: / / hostPID + nsenter)
  patch/update deployments,daemonsets,... in N   -> same as create pods
  get/list secrets in N                          -> SAs in N that have legacy token Secrets
  create serviceaccounts/token in N              -> any SA in N   (TokenRequest API)
  create pods/exec (or get, pre-1.30 websockets) -> SAs of running pods in N
  impersonate users/groups/serviceaccounts       -> that identity (group system:masters -> CLUSTER-ADMIN)
  bind on clusterroles + create (cluster)rolebindings -> CLUSTER-ADMIN
  escalate on (cluster)roles + update roles      -> CLUSTER-ADMIN
  nodes/proxy get/create                         -> NODE  (kubelet /exec, /run)
  '*' verbs on '*' resources                     -> CLUSTER-ADMIN

Starting points: ServiceAccounts used by workloads labelled
security.lab/internet-facing=true whose token is automounted (attacker has RCE
in that pod and reads /var/run/secrets/kubernetes.io/serviceaccount/token).

Usage: k8s_privesc.py <dir-or-yaml>... [--json]
Exit 1 if a path to NODE or CLUSTER-ADMIN exists from an internet-facing workload.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys
from collections import deque

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("PyYAML missing: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt")

NODE, ADMIN = "NODE", "CLUSTER-ADMIN"
WORKLOAD_KINDS = {"Pod", "Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job", "CronJob"}
WORKLOAD_RES = {("", "pods"), ("apps", "deployments"), ("apps", "daemonsets"), ("apps", "statefulsets"),
                ("apps", "replicasets"), ("batch", "jobs"), ("batch", "cronjobs"),
                ("", "replicationcontrollers")}


def load(paths):
    objs = []
    for p in paths:
        files = sorted(glob.glob(os.path.join(p, "*.y*ml"))) if os.path.isdir(p) else [p]
        for f in files:
            with open(f) as fh:
                objs += [d for d in yaml.safe_load_all(fh) if d]
    return objs


class Cluster:
    def __init__(self, objs):
        self.ns_labels, self.sas, self.secrets, self.workloads = {}, {}, [], []
        self.roles, self.bindings = {}, []
        for o in objs:
            k, md = o.get("kind"), o.get("metadata", {})
            ns, name = md.get("namespace", "default"), md.get("name")
            if k == "Namespace":
                self.ns_labels[name] = md.get("labels") or {}
            elif k == "ServiceAccount":
                self.sas[f"{ns}/{name}"] = o
            elif k == "Secret":
                self.secrets.append(o)
            elif k in ("Role", "ClusterRole"):
                key = ("ClusterRole", name) if k == "ClusterRole" else ("Role", f"{ns}/{name}")
                self.roles[key] = o.get("rules") or []
            elif k in ("RoleBinding", "ClusterRoleBinding"):
                self.bindings.append(o)
            elif k in WORKLOAD_KINDS:
                self.workloads.append(o)
        self.ns_labels.setdefault("default", {})
        self.roles.setdefault(("ClusterRole", "cluster-admin"),
                              [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}])

    # ---------- RBAC
    def rules_for(self, ident):
        """Yield (rule, scope_ns or None for cluster-wide)."""
        kind, _, rest = ident.partition(":")
        for b in self.bindings:
            for s in b.get("subjects") or []:
                sk = s.get("kind")
                match = (
                    (kind == "sa" and sk == "ServiceAccount" and f"{s.get('namespace')}/{s['name']}" == rest) or
                    (kind == "user" and sk == "User" and s["name"] == rest) or
                    (kind == "group" and sk == "Group" and s["name"] == rest) or
                    (kind == "sa" and sk == "Group" and s["name"] in ("system:serviceaccounts",
                                                                       f"system:serviceaccounts:{rest.split('/')[0]}"))
                )
                if not match:
                    continue
                ref = b["roleRef"]
                bns = b["metadata"].get("namespace")
                key = ("ClusterRole", ref["name"]) if ref["kind"] == "ClusterRole" else ("Role", f"{bns}/{ref['name']}")
                scope = None if b["kind"] == "ClusterRoleBinding" else bns
                for r in self.roles.get(key, []):
                    yield r, scope

    def can(self, ident, verb, group, resource, ns=None, name=None):
        for r, scope in self.rules_for(ident):
            if scope is not None and ns is not None and scope != ns:
                continue
            if scope is not None and ns is None:
                continue  # cluster-wide question, namespaced grant
            if not ({"*", group} & set(r.get("apiGroups", []))):
                continue
            if not ({"*", resource} & set(r.get("resources", []))):
                continue
            if not ({"*", verb} & set(r.get("verbs", []))):
                continue
            rn = r.get("resourceNames")
            if rn and (name is None or name not in rn):
                continue
            return True
        return False

    def namespaces(self):
        return set(self.ns_labels) | {k.split("/")[0] for k in self.sas}

    def psa_level(self, ns):
        return (self.ns_labels.get(ns) or {}).get("pod-security.kubernetes.io/enforce", "privileged")

    def sas_in(self, ns):
        return [k for k in self.sas if k.startswith(ns + "/")]

    @staticmethod
    def pod_spec(w):
        spec = w.get("spec", {})
        if w["kind"] == "Pod":
            return spec
        if w["kind"] == "CronJob":
            return spec.get("jobTemplate", {}).get("spec", {}).get("template", {}).get("spec", {})
        return spec.get("template", {}).get("spec", {})

    def automounted(self, w):
        ps = self.pod_spec(w)
        ns = w["metadata"].get("namespace", "default")
        sa = f"{ns}/{ps.get('serviceAccountName', 'default')}"
        if "automountServiceAccountToken" in ps:
            return sa, bool(ps["automountServiceAccountToken"])
        sa_obj = self.sas.get(sa, {})
        return sa, sa_obj.get("automountServiceAccountToken", True) is not False


def edges(c: Cluster, ident: str):
    """Yield (target, how) edges from ident."""
    if c.can(ident, "*", "*", "*"):
        yield ADMIN, "wildcard '*' on '*' cluster-wide"
    # bind / escalate -> cluster-admin
    if c.can(ident, "bind", "rbac.authorization.k8s.io", "clusterroles") and \
            c.can(ident, "create", "rbac.authorization.k8s.io", "clusterrolebindings"):
        yield ADMIN, "create clusterrolebinding to cluster-admin (has 'bind' on clusterroles)"
    if c.can(ident, "escalate", "rbac.authorization.k8s.io", "clusterroles") and \
            (c.can(ident, "update", "rbac.authorization.k8s.io", "clusterroles") or
             c.can(ident, "patch", "rbac.authorization.k8s.io", "clusterroles")):
        yield ADMIN, "'escalate' + update clusterroles: add '*' to a role you hold"
    for verb in ("get", "create"):
        if c.can(ident, verb, "", "nodes/proxy"):
            yield NODE, f"{verb} nodes/proxy -> kubelet API /exec on any pod on any node"
            break
    # impersonation
    for res, kind in (("users", "user"), ("groups", "group"), ("serviceaccounts", "sa")):
        if c.can(ident, "impersonate", "", res):
            if kind == "group":
                yield ADMIN, "impersonate group system:masters"
            elif kind == "sa":
                for sa in c.sas:
                    yield f"sa:{sa}", "impersonate serviceaccount"
    for ns in sorted(c.namespaces()):
        # workload creation (pods or controllers that create pods)
        how = None
        for grp, res in sorted(WORKLOAD_RES):
            for verb in ("create", "patch", "update"):
                if verb != "create" and res == "pods":
                    continue
                if c.can(ident, verb, grp, res, ns):
                    how = f"{verb} {res} in {ns}"
                    break
            if how:
                break
        if how:
            lvl = c.psa_level(ns)
            if lvl == "privileged":
                yield NODE, (f"{how}; namespace PSA enforce={lvl!r} -> pod with privileged:true, "
                             f"hostPID, hostPath '/' -> chroot /host")
            for sa in c.sas_in(ns):
                yield f"sa:{sa}", f"{how} with serviceAccountName={sa.split('/')[1]} and read its token"
        # TokenRequest
        if c.can(ident, "create", "", "serviceaccounts/token", ns):
            for sa in c.sas_in(ns):
                yield f"sa:{sa}", f"create serviceaccounts/token for {sa}"
        # secrets
        if c.can(ident, "get", "", "secrets", ns) or c.can(ident, "list", "", "secrets", ns):
            for s in c.secrets:
                if s.get("type") == "kubernetes.io/service-account-token" and \
                        s["metadata"].get("namespace", "default") == ns:
                    owner = s["metadata"].get("annotations", {}).get("kubernetes.io/service-account.name")
                    yield f"sa:{ns}/{owner}", f"read secret {ns}/{s['metadata']['name']} (legacy SA token)"
        # exec into running pods
        if c.can(ident, "create", "", "pods/exec", ns):
            for w in c.workloads:
                if w["metadata"].get("namespace", "default") == ns:
                    sa, mounted = c.automounted(w)
                    if mounted:
                        yield f"sa:{sa}", f"exec into {w['kind']}/{w['metadata']['name']} and read its token"
        # namespaced bind/escalate -> admin of that namespace's roles (bind clusterrole cluster-admin in ns)
        if c.can(ident, "bind", "rbac.authorization.k8s.io", "clusterroles", ns) and \
                c.can(ident, "create", "rbac.authorization.k8s.io", "rolebindings", ns):
            for sa in c.sas_in(ns):
                yield f"sa:{sa}", f"rolebinding cluster-admin in {ns} (namespace admin)"


def entry_points(c: Cluster):
    out = []
    for w in c.workloads:
        labels = w["metadata"].get("labels") or {}
        if labels.get("security.lab/internet-facing") == "true":
            sa, mounted = c.automounted(w)
            if mounted:
                out.append((f"sa:{sa}", f"RCE in {w['kind']}/{w['metadata']['name']} -> token at "
                                        f"/var/run/secrets/kubernetes.io/serviceaccount/token"))
    return out


def find_paths(c: Cluster):
    results = []
    for start, why in entry_points(c):
        prev = {start: None}
        q = deque([start])
        while q:
            cur = q.popleft()
            if cur in (NODE, ADMIN):
                continue
            for tgt, how in edges(c, cur):
                if tgt not in prev:
                    prev[tgt] = (cur, how)
                    q.append(tgt)
        for goal in (NODE, ADMIN):
            if goal in prev:
                path, n = [], goal
                while prev[n]:
                    p, how = prev[n]
                    path.append((p, how, n))
                    n = p
                results.append({"start": start, "entry": why, "goal": goal, "steps": path[::-1]})
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    c = Cluster(load(a.paths))
    res = find_paths(c)
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        eps = entry_points(c)
        print(f"entry points: {[e[0] for e in eps] or 'none'}")
        for r in res:
            print(f"\n[!] {r['start']} ==> {r['goal']}")
            print(f"    0. {r['entry']}")
            for i, (src, how, dst) in enumerate(r["steps"], 1):
                print(f"    {i}. {src} --[{how}]--> {dst}")
        if not res:
            print("no escalation path to NODE or CLUSTER-ADMIN from internet-facing workloads")
    sys.exit(1 if res else 0)


if __name__ == "__main__":
    main()
