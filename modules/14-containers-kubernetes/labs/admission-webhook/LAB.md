# Lab 14b — An admission webhook that actually stops container escapes

**Difficulty:** ★★★☆☆ · **Time:** 2 hours · **Needs:** Python 3 (stdlib only)

## Goal

`vulnerable/webhook.py` is a hand-rolled validating admission webhook meant to block privileged pods, `hostPath` and root. It has **five** realistic bugs. `exploit/submit_pods.py` sends nine malicious `AdmissionReview`s, each a working escape primitive on a real cluster, and in the vulnerable version all nine are admitted. Fix the webhook so all nine are rejected **and** a properly hardened pod is still admitted.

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
python3 exploit/submit_pods.py http://127.0.0.1:20141
bash test.sh
```

## Steps

1. Read `vulnerable/webhook.py` and list the bugs before you read the comments in the code.
2. For each malicious pod in `exploit/submit_pods.py`, write one sentence on **how it becomes node root** on a real cluster.
3. Patch the webhook. Rules: check every container type; reject privileged, `allowPrivilegeEscalation` other than `false`, added capabilities beyond `NET_BIND_SERVICE`, any `hostPath`, `hostPID`/`hostIPC`/`hostNetwork`, `hostPort`, and root (effective `runAsNonRoot` must be `true`, and `runAsUser`/`runAsGroup` must not be 0). Require a seccomp profile. **Fail closed.**
4. Run `test.sh`. The benign check makes sure you didn't "fix" it by denying everything.
5. Compare your logic with the built-in **Pod Security Admission** `restricted` profile and with the Kyverno and Gatekeeper equivalents below.

## Hints

<details><summary>Hint: the five bugs</summary>

1. Only `spec.containers` is checked. `initContainers` and `ephemeralContainers` (via `kubectl debug`) run on the same node with the same privileges.
2. Root is checked only via container-level `runAsUser == 0`. Pod-level `securityContext.runAsUser`, and the image's default `USER root` (no `runAsUser` anywhere), both get through.
3. `hostPath` is denied only when it's exactly `/`. `/etc`, `/var/run/docker.sock`, `/run/containerd/containerd.sock`, `/var/lib/kubelet` and `//` all work.
4. `except: allowed = True`, so it **fails open**. `securityContext: null` crashes it.
5. A namespace exemption hard-coded in the policy. Exemptions belong in `namespaceSelector`, owned by cluster admins.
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

Every path from "I can create a pod" to "I'm root on the node" goes through one of the fields we now constrain: privileged mode, capabilities, host namespaces, host filesystem, or UID 0 together with privilege escalation. The patched webhook checks the **effective** value (container overrides pod), checks **all** container lists, and treats anything unexpected as a denial.

Not covered: kernel exploits from a restricted pod (seccomp `RuntimeDefault` cuts a lot of that attack surface, but not all of it), pods created in namespaces the webhook's `namespaceSelector` excludes, the webhook being **deleted** by someone with `delete validatingwebhookconfigurations` (audit that verb), `failurePolicy: Ignore` combined with a DoS on the webhook, and workloads (Deployments) that are admitted fine while their Pods get rejected, so validate Pods, not just controllers.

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
