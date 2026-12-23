# Lab 14b — An admission webhook that actually stops container escapes

**Difficulty:** ★★★☆☆ · **Time:** 2 hours · **Needs:** Python 3 (stdlib only)

## Goal

`vulnerable/webhook.py` is a hand-rolled validating admission webhook meant to block privileged pods, `hostPath` and root. It has **five** realistic bugs, and it never looks at several escape-relevant fields at all. `exploit/submit_pods.py` sends thirteen malicious `AdmissionReview`s. Each is an escape primitive on a real cluster, or removes one isolation layer an escape chain needs (host PID, `/proc` masking, sysctl isolation, AppArmor). In the vulnerable version all thirteen are admitted. Fix the webhook so all thirteen are rejected **and** a properly hardened pod is still admitted. An optional strict mode adds a fourteenth pod for user namespaces.

```
kubectl apply ──► API server ──authn──authz(RBAC)──► mutating admission ──► schema validation
                                                         ──► validating admission ──► etcd
                                                                │ POST /validate (AdmissionReview)
                                                                ▼
                                                        your webhook: allowed true/false
```

## Setup

```bash
cd modules/14-containers-kubernetes/labs/admission-webhook
python3 vulnerable/webhook.py 20141 &
WH_PID=$!
sleep 1
python3 exploit/submit_pods.py http://127.0.0.1:20141
kill $WH_PID          # test.sh starts its own webhook on the same port
bash test.sh
```

## Steps

1. Read `vulnerable/webhook.py` and list the bugs before you read the comments in the code.
2. For each malicious pod in `exploit/submit_pods.py`, write one sentence on **how it becomes node root** on a real cluster (for pods 8 and 10–13: which isolation layer it removes, and what second bug it would need).
3. Patch the webhook. Rules: check every container type; reject privileged, `allowPrivilegeEscalation` other than `false`, added capabilities beyond `NET_BIND_SERVICE`, any `hostPath`, `hostPID`/`hostIPC`/`hostNetwork`, `hostPort`, and root (effective `runAsNonRoot` must be `true`, and `runAsUser`/`runAsGroup` must not be 0). Require a seccomp profile. Reject AppArmor `Unconfined` wherever it can be set (pod field, container field, and the legacy `container.apparmor.security.beta.kubernetes.io/<name>` annotation). Require `procMount` to be `Default` (reject `Unmasked`). Allow only the Kubernetes **safe** sysctls. **Fail closed.**
4. Optional: add a `--require-user-namespaces` mode that also rejects any pod without `hostUsers: false`. Test it with `submit_pods.py <url> --userns` (adds pod 14, `no-userns`) and `--userns --benign` (the hardened pod with `hostUsers: false`, which must be admitted).
5. Run `test.sh`. The benign check makes sure you didn't "fix" it by denying everything. The benign pod sets a safe sysctl and `RuntimeDefault` AppArmor, so an over-strict policy fails too.
6. Compare your logic with the built-in **Pod Security Admission** `restricted` profile and with the Kyverno and Gatekeeper equivalents below.

## Hints

<details><summary>Hint: the five bugs</summary>

1. Only `spec.containers` is checked. `initContainers` and `ephemeralContainers` (via `kubectl debug`) run on the same node with the same privileges.
2. Root is checked only via container-level `runAsUser == 0`. Pod-level `securityContext.runAsUser`, and the image's default `USER root` (no `runAsUser` anywhere), both get through.
3. `hostPath` is denied only when it's exactly `/`. `/etc`, `/var/run/docker.sock`, `/run/containerd/containerd.sock`, `/var/lib/kubelet` and `//` all work.
4. `except: allowed = True`, so it **fails open**. `securityContext: null` crashes it.
5. A namespace exemption hard-coded in the policy. Exemptions belong in `namespaceSelector`, owned by cluster admins.
</details>

<details><summary>Hint: the fields the vulnerable webhook never reads (pods 10–13)</summary>

- `securityContext.procMount` on each container. Anything except `Default` (or unset) should be a denial, so unknown values fail closed too.
- `spec.securityContext.sysctls` on the **pod**. Use an allowlist of the PSS baseline "safe" set (`kernel.shm_rmid_forced`, `net.ipv4.ip_local_port_range`, `net.ipv4.ip_unprivileged_port_start`, `net.ipv4.tcp_syncookies`, `net.ipv4.ping_group_range`, and the newer `net.ipv4.*` additions). Names can use `/` instead of `.`.
- AppArmor lives in **three** places: `spec.securityContext.appArmorProfile`, each container's `securityContext.appArmorProfile`, and the legacy annotation `container.apparmor.security.beta.kubernetes.io/<container>` (`unconfined`, `runtime/default`, `localhost/<name>`).
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>See patched/webhook.py. The equivalent policy in the real engines:</summary>

**Built-in (preferred baseline):** label the namespace.
```bash
kubectl label ns web pod-security.kubernetes.io/enforce=restricted pod-security.kubernetes.io/enforce-version=latest
```

**Kyverno**
```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata: { name: no-escapes }
spec:
  validationFailureAction: Enforce
  background: true
  rules:
  - name: restricted
    match: { any: [ { resources: { kinds: [Pod] } } ] }
    validate:
      podSecurity: { level: restricted, version: latest }
  - name: no-hostpath-any-path
    match: { any: [ { resources: { kinds: [Pod] } } ] }
    validate:
      message: "hostPath volumes are forbidden"
      pattern:
        spec:
          =(volumes):
          - X(hostPath): "null"
```

**OPA Gatekeeper** (ConstraintTemplate Rego, abbreviated)
```rego
package k8sdenyescapes
import rego.v1
containers contains c if { some c in input.review.object.spec.containers }
containers contains c if { some c in input.review.object.spec.initContainers }
containers contains c if { some c in input.review.object.spec.ephemeralContainers }
violation contains {"msg": sprintf("privileged container %v", [c.name])} if {
  some c in containers; c.securityContext.privileged
}
violation contains {"msg": "hostPath volume"} if {
  some v in input.review.object.spec.volumes; v.hostPath
}
violation contains {"msg": sprintf("%v must set runAsNonRoot", [c.name])} if {
  some c in containers
  not object.get(c, ["securityContext","runAsNonRoot"], object.get(input.review.object.spec, ["securityContext","runAsNonRoot"], false))
}
```

**ValidatingAdmissionPolicy (CEL, GA in 1.30)**, which runs in-process with no webhook to keep available:
```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: { name: no-hostpath }
spec:
  failurePolicy: Fail
  matchConstraints: { resourceRules: [ { apiGroups: [""], apiVersions: ["v1"], operations: ["CREATE","UPDATE"], resources: ["pods"] } ] }
  validations:
  - expression: "!has(object.spec.volumes) || object.spec.volumes.all(v, !has(v.hostPath))"
    message: "hostPath is forbidden"
  - expression: >-
      (object.spec.containers + (has(object.spec.initContainers) ? object.spec.initContainers : []))
      .all(c, !has(c.securityContext) || !has(c.securityContext.privileged) || c.securityContext.privileged == false)
```
</details>

## Why the patch works

Every path from "I can create a pod" to "I'm root on the node" goes through one of the fields we now constrain: privileged mode, capabilities, host namespaces, host filesystem, or UID 0 together with privilege escalation. The patched webhook checks the **effective** value (container overrides pod), checks **all** container lists, and treats anything unexpected as a denial. It also closes the layers an escape chain leans on: AppArmor can't be turned off in any of its three places, `/proc` stays masked (`procMount: Default`), and only sysctls that Kubernetes isolates per pod are allowed. In `--require-user-namespaces` mode every pod must also use `hostUsers: false`, so container root maps to an unprivileged UID on the node.

Not covered: SELinux options, kernel exploits from a restricted pod (seccomp `RuntimeDefault` cuts a lot of that attack surface, but not all of it), pods created in namespaces the webhook's `namespaceSelector` excludes, the webhook being **deleted** by someone with `delete validatingwebhookconfigurations` (audit that verb), `failurePolicy: Ignore` combined with a DoS on the webhook, and workloads (Deployments) that are admitted fine while their Pods get rejected, so validate Pods, not just controllers.

## Detection idea

- Audit-log events where `annotations["pod-security.kubernetes.io/audit-violations"]` is set (PSA `audit` mode). Run `audit` and `warn` at `restricted` before you `enforce`.
- Any change to `validatingwebhookconfigurations`/`mutatingwebhookconfigurations`/`validatingadmissionpolicies` outside your GitOps controller.
- Falco: `Launch Privileged Container`, `Mount Sensitive Host Path`, `Create HostNetwork Pod`.

## Running it on a real cluster (kind)

```bash
kind create cluster --name adm-lab
# fastest real control: built-in PSA
kubectl create ns web && kubectl label ns web pod-security.kubernetes.io/enforce=restricted
kubectl -n web run x --image=busybox --overrides='{"spec":{"containers":[{"name":"x","image":"busybox","securityContext":{"privileged":true}}]}}'
#   -> Error: violates PodSecurity "restricted:latest": privileged ...
# your own webhook: serve patched/webhook.py behind TLS (e.g. cert-manager or a self-signed CA),
# register deploy/webhook-config.yaml with the CA bundle, then retry the malicious pods.
# audit the cluster:
kubeaudit all -n web
kind delete cluster --name adm-lab
```

## Stretch goals

1. Add TLS to the webhook with `ssl` and a self-signed CA (see Module 15's mTLS lab) and register it in kind.
2. Add a **mutating** webhook that injects `seccompProfile: RuntimeDefault` and `allowPrivilegeEscalation: false` defaults, then explain why validation still has to run after mutation.
3. Add image policy: only `ghcr.io/acme/*@sha256:` images, plus a cosign signature check (Kyverno `verifyImages`).
