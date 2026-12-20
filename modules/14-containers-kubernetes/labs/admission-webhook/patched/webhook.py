#!/usr/bin/env python3
"""
PATCHED validating admission webhook. Same interface (POST /validate, AdmissionReview v1).

Policy (roughly the Pod Security Standards "restricted" profile, for the fields that matter for escapes):
  * every container in containers + initContainers + ephemeralContainers is checked
  * no privileged, no allowPrivilegeEscalation, capabilities must drop ALL and may add only NET_BIND_SERVICE
  * no hostPath volumes at all; no hostPID / hostIPC / hostNetwork; no hostPort
  * must run as non-root: effective runAsNonRoot == true (container overrides pod) and
    effective runAsUser != 0 if set; runAsGroup/fsGroup 0 rejected
  * seccompProfile must be RuntimeDefault or Localhost (pod or container)
  * FAIL CLOSED: malformed objects and internal errors are denials
  * no namespace exemptions inside the policy (exemptions belong in the webhook's
    namespaceSelector, controlled by cluster admins, and kube-system pods are created by admins)
Also: deployed with failurePolicy: Fail, sideEffects: None, timeoutSeconds: 5, and the webhook's own
namespace excluded via namespaceSelector so the cluster can't deadlock.

Usage: webhook.py <port>
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALLOWED_ADD_CAPS = {"NET_BIND_SERVICE"}


def _d(x):
    """Treat null as empty but reject wrong types (fail closed)."""
    if x is None:
        return {}
    if not isinstance(x, dict):
        raise ValueError("expected object")
    return x


def review(pod: dict):
    spec = _d(pod.get("spec"))
    psc = _d(spec.get("securityContext"))
    for k in ("hostPID", "hostIPC", "hostNetwork"):
        if spec.get(k):
            return False, f"{k} is not allowed"
    for v in spec.get("volumes") or []:
        if "hostPath" in _d(v):
            return False, f"hostPath volume {v.get('name')!r} is not allowed"
    for k in ("runAsGroup", "fsGroup"):
        if psc.get(k) == 0:
            return False, f"pod {k}=0 is not allowed"
    containers = [("container", c) for c in spec.get("containers") or []] + \
                 [("initContainer", c) for c in spec.get("initContainers") or []] + \
                 [("ephemeralContainer", c) for c in spec.get("ephemeralContainers") or []]
    if not spec.get("containers"):
        return False, "pod has no containers"
    for kind, c in containers:
        c = _d(c)
        name = c.get("name", "?")
        sc = _d(c.get("securityContext"))
        if sc.get("privileged"):
            return False, f"{kind} {name}: privileged"
        if sc.get("allowPrivilegeEscalation", True) is not False:
            return False, f"{kind} {name}: allowPrivilegeEscalation must be false"
        caps = _d(sc.get("capabilities"))
        if "ALL" not in [x.upper() for x in caps.get("drop") or []]:
            return False, f"{kind} {name}: must drop ALL capabilities"
        extra = {x.upper().removeprefix("CAP_") for x in caps.get("add") or []} - ALLOWED_ADD_CAPS
        if extra:
            return False, f"{kind} {name}: adds capabilities {sorted(extra)}"
        non_root = sc.get("runAsNonRoot", psc.get("runAsNonRoot"))
        uid = sc.get("runAsUser", psc.get("runAsUser"))
        if non_root is not True:
            return False, f"{kind} {name}: runAsNonRoot must be true"
        if uid == 0:
            return False, f"{kind} {name}: runAsUser 0"
        if sc.get("runAsGroup", psc.get("runAsGroup")) == 0:
            return False, f"{kind} {name}: runAsGroup 0"
        sp = _d(sc.get("seccompProfile") or psc.get("seccompProfile"))
        if sp.get("type") not in ("RuntimeDefault", "Localhost"):
            return False, f"{kind} {name}: seccompProfile must be RuntimeDefault or Localhost"
        for p in c.get("ports") or []:
            if _d(p).get("hostPort"):
                return False, f"{kind} {name}: hostPort not allowed"
    return True, "ok"


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        uid = None
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            req = body["request"]
            uid = req.get("uid")
            if req.get("kind", {}).get("kind") != "Pod":
                allowed, msg = False, "webhook only reviews Pods"
            else:
                allowed, msg = review(req["object"])
        except Exception as e:  # noqa: BLE001  - fail CLOSED
            allowed, msg = False, f"denied: could not evaluate policy ({type(e).__name__})"
        out = {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
               "response": {"uid": uid, "allowed": allowed,
                            "status": {"code": 200 if allowed else 403, "message": msg}}}
        b = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 20141), H).serve_forever()
