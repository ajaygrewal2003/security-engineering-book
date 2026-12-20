#!/usr/bin/env python3
"""
VULNERABLE validating admission webhook (the policy a team hand-rolled before adopting
Pod Security Admission / Kyverno / Gatekeeper).

The API server POSTs an AdmissionReview (admission.k8s.io/v1) to /validate for every
Pod CREATE; we answer allowed true/false. Intended policy:
    no privileged containers, no hostPath volumes, no running as root.

It has five realistic bugs. Find them.

Usage: webhook.py <port>   (plain HTTP on 127.0.0.1 for the lab; real webhooks must be HTTPS)
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def review(pod: dict):
    spec = pod.get("spec", {})
    for c in spec.get("containers", []):                         # BUG 1: initContainers / ephemeralContainers ignored
        sc = c.get("securityContext", {})
        if sc.get("privileged") is True:
            return False, f"container {c['name']} is privileged"
        if sc.get("runAsUser") == 0:                              # BUG 2: pod-level runAsUser ignored; image default
            return False, f"container {c['name']} runs as root"   #        (USER root, no runAsNonRoot) ignored
    for v in spec.get("volumes", []):
        if "hostPath" in v and v["hostPath"].get("path") == "/":  # BUG 3: only exactly "/" - /etc, /var/run/docker.sock, // pass
            return False, "hostPath / is not allowed"
    return True, "ok"


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        req = body.get("request", {})
        try:
            allowed, msg = review(req.get("object", {}))
        except Exception as e:                                    # BUG 4: fail OPEN on anything unexpected
            allowed, msg = True, f"policy error ignored: {e}"     #        (e.g. "securityContext": null)
        if req.get("namespace") == "kube-system":                 # BUG 5: namespace exemption the attacker can use
            allowed, msg = True, "kube-system exempt"             #        if they can create pods there
        out = {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
               "response": {"uid": req.get("uid"), "allowed": allowed,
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
