# Lab 14a — Kubernetes RBAC escalation analyzer

**Difficulty:** ★★★☆☆ · **Time:** 2–3 hours · **Needs:** Python 3 + PyYAML (`test.sh` builds a venv if PyYAML is missing)

## Goal

You have RCE in the internet-facing `frontend` pod, maybe through a deserialization bug from Module 07. You read `/var/run/secrets/kubernetes.io/serviceaccount/token`. Where can that token take you?

1. Model the cluster in `vulnerable/cluster.yaml` (Namespaces, ServiceAccounts, Roles, Bindings, Secrets, Deployments) as a graph of "identity X can become identity Y".
2. Find the paths from the frontend's ServiceAccount to **NODE** (root on a worker) and **CLUSTER-ADMIN**.
3. Prove that `patched/cluster.yaml` removes every path while the app keeps working.

```
sa:web/frontend ──create pods in web (PSA: none)──► privileged pod + hostPath:/ ──► NODE
        │
        └─create pods with serviceAccountName=deploy-bot──► sa:web/deploy-bot
                                       ──bind clusterroles + create clusterrolebindings──► CLUSTER-ADMIN
        (also: get secrets in web ──► legacy deploy-bot-token Secret ──► sa:web/deploy-bot)
```

## Setup

```bash
cd modules/14-containers-kubernetes/labs/rbac-escalation-analyzer
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python analyzer/k8s_privesc.py vulnerable/
.venv/bin/python exploit/escalate.py vulnerable/
bash test.sh
```

## Steps

1. Read `vulnerable/cluster.yaml` and write down, by hand, every permission `system:serviceaccount:web:frontend` has. That's what `kubectl auth can-i --list --as=system:serviceaccount:web:frontend -n web` would print.
2. For each permission, ask: "does this let me run code as someone else, or change who I am?" The analyzer's docstring lists the edges. Which of them apply here?
3. Run the analyzer. Then comment out the `pods` rule in the Role. Is there still a path? (Yes, two. The analyzer now uses **`patch deployments`**: patching the frontend Deployment's pod template gives a privileged pod (→ NODE) or a pod running as `deploy-bot` (→ CLUSTER-ADMIN). Comment out the `deployments` rule too and it falls back to `get secrets` → the legacy `deploy-bot-token` Secret → `deploy-bot`. Run with `--json` to see each path.)
4. Write the patch yourself before reading `patched/cluster.yaml`. Constraints: frontend still needs to read the `frontend-config` ConfigMap, and the deploy bot still needs to roll out Deployments in `web`.
5. Extend the analyzer with one more edge from the hints, add a vulnerable YAML that uses it, and check that the analyzer finds it.

## Hints

<details><summary>Hint 1: why is <code>create pods</code> equivalent to "become any SA in the namespace"?</summary>

A pod spec names its `serviceAccountName`. The kubelet mounts a token for that SA. The API server checks that *you* may create pods in the namespace. It does **not** check whether you may "use" that SA, because there is no such verb. So `create pods` in a namespace = every SA in that namespace. On top of that, if admission allows `privileged`/`hostPath`/`hostPID`, `create pods` = root on whichever node the pod lands on, and `nodeName` lets you pick that node.
</details>

<details><summary>Hint 2: the RBAC escalation verbs</summary>

The API server's RBAC escalation check refuses to let you create a (Cluster)Role or binding that grants permissions you don't already have, **unless** you hold `escalate` (on roles) or `bind` (on the referenced role). So `bind` on `clusterroles` combined with `create clusterrolebindings` means you can bind `cluster-admin` to yourself. Also dangerous: `impersonate` (users/groups/serviceaccounts), `nodes/proxy` (the kubelet API, including `/exec` on any pod), `serviceaccounts/token create` (mint a token for any SA), `pods/exec`, `certificatesigningrequests/approval` with `signers`, and `patch` on `validatingwebhookconfigurations` (switch off policy).
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Patch (patched/cluster.yaml)</summary>

- `web` namespace: `pod-security.kubernetes.io/enforce: restricted`. Even a principal that *can* create pods can't create privileged, hostPath, hostPID or root pods.
- `frontend` SA: only `get/watch` on `configmaps` with `resourceNames: [frontend-config]`. It never needed pods or secrets; restarts belong to CI.
- `deploy-bot` moves to the `ci` namespace with no long-lived token Secret (CI gets short-lived tokens via OIDC federation or TokenRequest; see Module 15). Its Role is **namespaced** to `web` and covers Deployments/ConfigMaps/Services only, with no RBAC and no Secrets. `automountServiceAccountToken: false`.
- The Deployment runs non-root with `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`, a read-only root filesystem, and a digest-pinned image.

Residual risk to note: `deploy-bot` can still `patch deployments` in `web`, which means it can run any image as any SA in `web`. With PSA `restricted` that isn't node takeover, but it **is** code execution as the frontend SA. That's acceptable only because CI is the deploy boundary anyway.
</details>

## Why the patch works

Every edge needs either an RBAC permission or a weak admission level. The patch removes the RBAC permissions (pods, secrets, bind) that formed the edges from the internet-facing identity, and PSA `restricted` breaks the pod → NODE edge for **anyone** who can create pods in `web`. That second layer matters: the next RBAC mistake won't turn straight into node takeover.

Not covered: kernel or container-runtime CVEs (a restricted pod can still exploit something like CVE-2022-0185 if seccomp allows `unshare`), cloud-metadata credential theft from the node (block 169.254.169.254 with NetworkPolicy), and over-privileged DaemonSets that already run on every node (CNI, logging agents, monitoring).

## Detection idea

API server audit log (`audit.k8s.io/v1`, level `RequestResponse` for these resources):

```yaml
# Sigma-style logic
selection_create_priv_pod:
  verb: create
  objectRef.resource: pods
  requestObject.spec.containers[*].securityContext.privileged: true
selection_hostpath_root:
  requestObject.spec.volumes[*].hostPath.path: ["/", "/etc", "/var/run/docker.sock", "/run/containerd/containerd.sock"]
selection_crb_admin:
  verb: create
  objectRef.resource: clusterrolebindings
  requestObject.roleRef.name: cluster-admin
selection_sa_from_pod_ip_creating_pods:   # a workload SA suddenly creating pods
  user.username|startswith: "system:serviceaccount:"
  verb: create
  objectRef.resource: pods
condition: 1 of selection_*
```

## Running it on a real cluster (kind)

Use a **throwaway local cluster you own**:

```bash
kind create cluster --name rbac-lab
kubectl apply -f vulnerable/cluster.yaml
kubectl auth can-i --list --as=system:serviceaccount:web:frontend -n web
# act as the frontend SA:
TOKEN=$(kubectl -n web create token frontend)
kubectl --token "$TOKEN" -n web auth can-i create pods                   # yes
kubectl --token "$TOKEN" -n web get secret deploy-bot-token -o jsonpath='{.data.token}' | base64 -d
# audit tools
kubectl krew install who-can rbac-tool && kubectl who-can create clusterrolebindings
kubectl rbac-tool analysis            # built-in risky-permission rules
kubeaudit all                         # Shopify/kubeaudit: privileged, root, caps, automount, etc.
kube-hunter --pod                     # run as a pod: what can an attacker inside the cluster see?
kind delete cluster --name rbac-lab
```

`kubeaudit autofix -f vulnerable/cluster.yaml` rewrites manifests with secure defaults. Compare its output with the patched file.

## Stretch goals

1. Add the `nodes/proxy` → NODE edge to a test fixture and confirm that the analyzer catches it.
2. Support `aggregationRule` ClusterRoles, `system:authenticated` group bindings, and `Group` subjects for all SAs in a namespace.
3. Consume live output: `kubectl get ... -A -o yaml > live.yaml` and run the analyzer on it in your kind cluster.
4. Compare with KubiScan, `rbac-police` (Palo Alto, Rego-based) and `krane`.
