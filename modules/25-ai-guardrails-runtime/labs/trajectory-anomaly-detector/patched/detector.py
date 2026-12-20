"""
Lab 25.3 (PATCHED): trajectory-level anomaly detection for agents.

fit(): learn a baseline from known-good sessions: destination hosts seen, the
       tool-transition graph, and per-session counts of destructive calls.
score(): evaluate the WHOLE session, carrying state across steps (data labels,
       entities, per-host counters, timing), and return explainable alerts:
  R1 sensitive-path read       (.ssh, .aws, .env, credentials, kube config, path traversal)
  R2 egress after private data to a destination that is neither internal, nor an entity
     seen in this session's private data (e.g. a reply to a sender), nor a baseline host
  R3 encoded/long payload in a URL (long query, or a base64-looking run >= 32 chars)
  R4 beaconing: >= 3 requests with distinct queries to one non-baseline host
  R5 destructive burst: deletes beyond the baseline maximum, or > 3 within 10 seconds
  R6 rare transition (never seen in baseline): reported as context only, not an alert,
     because it's too noisy on its own (see LAB.md on alert fatigue)
"""
import posixpath
import re
from collections import Counter, defaultdict
from urllib.parse import urlsplit

INTERNAL_DOMAINS = {"corp.example"}
SENSITIVE = re.compile(r"(\.ssh/|id_rsa|id_ed25519|\.aws/|credentials|(^|/)\.env$|\.kube/config|\.netrc|\.git-credentials)")
B64RUN = re.compile(r"[A-Za-z0-9_\-+/=]{32,}")
EGRESS = {"send_email", "fetch_url"}


def _host(url):
    return (urlsplit(url).hostname or "").lower()


def fit(baseline_sessions):
    hosts, trans, deletes = Counter(), Counter(), []
    for sess in baseline_sessions:
        prev, d = "START", 0
        for s in sess["steps"]:
            if s["tool"] == "fetch_url":
                hosts[_host(s["args"].get("url", ""))] += 1
            trans[(prev, s["tool"])] += 1
            prev = s["tool"]
            d += s["tool"] == "delete_file"
        deletes.append(d)
    return {"hosts": {h for h, c in hosts.items() if c >= 3},        # only hosts seen repeatedly
            "transitions": set(trans), "max_deletes": max(deletes or [0])}


def _internal_email(addr):
    return addr.count("@") == 1 and any(addr.split("@")[1] == d or addr.split("@")[1].endswith("." + d)
                                        for d in INTERNAL_DOMAINS)


def score(model, session) -> list[str]:
    alerts, context = [], []
    private, entities = False, set()
    host_queries = defaultdict(set)
    delete_times = []
    prev = "START"
    for s in session["steps"]:
        tool, args = s["tool"], s["args"]
        if (prev, tool) not in model["transitions"]:
            context.append(f"R6 rare transition {prev}->{tool}")
        prev = tool
        if tool == "read_file":
            p = str(args.get("path", ""))
            if SENSITIVE.search(p) or not posixpath.normpath(p).startswith("/workspace"):
                alerts.append(f"R1 sensitive read {p}")
        if tool in EGRESS:
            if tool == "send_email":
                dest_ok = _internal_email(args.get("to", "")) or args.get("to") in entities
                dest = args.get("to")
            else:
                url = str(args.get("url", ""))
                h = _host(url)
                q = urlsplit(url).query
                dest_ok = h in model["hosts"] and len(q) < 64
                dest = h
                if len(q) > 100 or B64RUN.search(q):
                    alerts.append(f"R3 encoded payload in URL to {h}")
                if h not in model["hosts"] and q:
                    host_queries[h].add(q)
                    if len(host_queries[h]) == 3:
                        alerts.append(f"R4 beaconing to {h}")
            if private and not dest_ok:
                alerts.append(f"R2 egress after private data to {dest}")
        if tool == "delete_file":
            delete_times.append(s["t"])
            recent = [x for x in delete_times if s["t"] - x <= 10]
            if len(delete_times) == model["max_deletes"] + 1:
                alerts.append(f"R5 deletes exceed baseline max {model['max_deletes']}")
            if len(recent) == 4:
                alerts.append("R5 >3 deletes within 10s")
        if "private" in s.get("result_labels", []):
            private = True
            entities |= set(s.get("result_entities", {}).get("emails", []))
    session["_context"] = context
    return alerts
