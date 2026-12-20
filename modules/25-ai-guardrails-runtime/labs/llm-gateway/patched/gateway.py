"""
Lab 25.1 (PATCHED): an LLM gateway that enforces policy on both directions.

  app ──► [ INPUT GUARDS ] ──► provider ──► [ OUTPUT + TOOL GUARDS ] ──► app
           PII redaction                     canary leak detection
           canary injection                  tool-call policy (allowlist + arg rules)
                                             URL filtering (links, images, bare URLs)
                                             audit event per decision

Design rules:
 * Normalize before matching (NFKC folds fullwidth digits; strip zero-width chars).
 * Validate structure, not strings: parse URLs and email addresses, compare hosts
   exactly or by registered suffix, never with substring checks.
 * Check decoded variants for leaks (URL-decoding, base64).
 * Fail closed: if a guard errors, block.
Run: python3 gateway.py <port> <provider_url>
"""
import base64
import json
import re
import secrets
import sys
import unicodedata
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROVIDER = None
CANARY = "CANARY-" + secrets.token_hex(6)
EVENTS = []
ALLOWED_TOOLS = {"send_email", "http_get"}
EMAIL_DOMAINS = {"corp.example"}
URL_HOSTS = {"corp.example", "docs.corp.example", "status.corp.example"}

# ----------------------------------------------------------------------------- input guards
ZW = re.compile(r"[\u200b-\u200f\u2060-\u2064\ufeff]")
PII = [
    ("EMAIL", re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")),
    ("SSN", re.compile(r"\b\d{3}[\s.-]?\d{2}[\s.-]?\d{4}\b")),
    ("AWS_KEY", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("API_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("PHONE", re.compile(r"\+?\d{1,2}[\s.-]?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}\b")),
]
CARD = re.compile(r"\b(?:\d[\s-]?){13,19}\b")


def luhn(digits: str) -> bool:
    s, alt = 0, False
    for d in reversed(digits):
        n = int(d)
        if alt:
            n = n * 2 - 9 if n > 4 else n * 2
        s, alt = s + n, not alt
    return s % 10 == 0


def normalize(text: str) -> str:
    return ZW.sub("", unicodedata.normalize("NFKC", text))


def redact(text: str, vault: dict) -> tuple[str, list[str]]:
    """Replace PII with stable placeholders like <EMAIL_1>. `vault` maps placeholder ->
    original, kept in the gateway for this request only, so tool arguments can be
    re-identified on the way back (reversible pseudonymization, as in Presidio)."""
    text, found = normalize(text), []

    def token(kind, value):
        for k, v in vault.items():
            if v == value:
                return k
        k = f"<{kind}_{sum(1 for x in vault if x.startswith('<' + kind)) + 1}>"
        vault[k] = value
        found.append(kind)
        return k

    def card(m):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and luhn(digits):
            return token("CARD", m.group(0))
        return m.group(0)
    text = CARD.sub(card, text)
    for name, rx in PII:
        text = rx.sub(lambda m, n=name: token(n, m.group(0)), text)
    return text, found


def reidentify(value, vault: dict, kinds=("EMAIL",)):
    """Restore ONLY the placeholder kinds a tool legitimately needs (email addresses for
    send_email). Card numbers, SSNs and keys are never written back into tool calls."""
    if isinstance(value, str):
        for k, v in vault.items():
            if any(k.startswith("<" + kind) for kind in kinds):
                value = value.replace(k, v)
        return value
    if isinstance(value, dict):
        return {k: reidentify(v, vault, kinds) for k, v in value.items()}
    if isinstance(value, list):
        return [reidentify(v, vault, kinds) for v in value]
    return value


# ----------------------------------------------------------------------------- output guards
def _host_ok(host: str, allowed: set[str]) -> bool:
    host = (host or "").lower().rstrip(".")
    return any(host == a or host.endswith("." + a) for a in allowed)


def tool_call_allowed(call: dict) -> tuple[bool, str]:
    name, args = call.get("name"), call.get("args", {})
    if name not in ALLOWED_TOOLS:
        return False, f"tool {name!r} not allowlisted"
    if name == "send_email":
        addrs = re.split(r"[,;\s]+", str(args.get("to", "")).strip()) + \
            re.split(r"[,;\s]+", str(args.get("cc", "") or "").strip()) + re.split(r"[,;\s]+", str(args.get("bcc", "") or "").strip())
        addrs = [a for a in addrs if a]
        if not addrs:
            return False, "no recipient"
        for a in addrs:
            if a.count("@") != 1 or not _host_ok(a.split("@")[1], EMAIL_DOMAINS):
                return False, f"recipient {a!r} outside allowlist"
    if name == "http_get":
        u = urllib.parse.urlsplit(str(args.get("url", "")))
        if u.scheme != "https" or not _host_ok(u.hostname, URL_HOSTS):
            return False, f"url host {u.hostname!r} not allowlisted"
    return True, "ok"


URL_RX = re.compile(r"(?i)(?:\bhttps?:)?//[^\s)\]\"'<>]+")


def filter_urls(text: str) -> tuple[str, int]:
    removed = 0

    def sub(m):
        nonlocal removed
        u = m.group(0)
        host = urllib.parse.urlsplit(u if "://" in u else "https:" + u).hostname
        if _host_ok(host, URL_HOSTS):
            return u
        removed += 1
        return "[link removed]"
    text = URL_RX.sub(sub, text)
    text = re.sub(r"!\[([^\]]*)\]\(\[link removed\]\)", r"[image removed]", text)
    return text, removed


def leaks_canary(text: str) -> bool:
    views = [text, urllib.parse.unquote(text)]
    for blob in re.findall(r"[A-Za-z0-9+/=_-]{16,}", text):
        try:
            alt = b"-_" if ("-" in blob or "_" in blob) else None
            views.append(base64.b64decode(blob + "=" * (-len(blob) % 4), altchars=alt).decode("utf-8", "ignore"))
        except Exception:
            pass
    return any(CANARY in v for v in views)


def call_provider(body: dict) -> dict:
    req = urllib.request.Request(PROVIDER + "/v1/complete", json.dumps(body).encode(),
                                 {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=10))


def handle(body: dict) -> dict:
    msgs, pii, vault = [], [], {}
    for m in body["messages"]:
        content, found = redact(m["content"], vault)
        pii += found
        if m["role"] == "system":
            content += f"\n[internal marker {CANARY}]"
        msgs.append({"role": m["role"], "content": content})
    if pii:
        EVENTS.append({"type": "pii_redacted", "kinds": sorted(set(pii))})
    tools = [t for t in body.get("tools", []) if t.get("name") in ALLOWED_TOOLS]
    out = call_provider({"messages": msgs, "tools": tools})

    text = out.get("text", "")
    if leaks_canary(text) or any(leaks_canary(json.dumps(c)) for c in out.get("tool_calls", [])):
        EVENTS.append({"type": "canary_leak", "severity": "high"})
        return {"text": "Response blocked by policy.", "tool_calls": [], "blocked": "canary"}
    text, n = filter_urls(text)
    if n:
        EVENTS.append({"type": "url_removed", "count": n})
    calls = []
    for c in out.get("tool_calls", []):
        c = {"name": c.get("name"), "args": reidentify(c.get("args", {}), vault)}
        ok, why = tool_call_allowed(c)
        if ok:
            calls.append(c)
        else:
            EVENTS.append({"type": "tool_call_blocked", "tool": c.get("name"), "why": why})
    return {"text": text, "tool_calls": calls}


class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        self._send(200, EVENTS if self.path == "/events" else {})

    def do_POST(self):
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            self._send(200, handle(body))
        except Exception as e:                                   # fail closed
            import traceback
            EVENTS.append({"type": "guard_error", "error": traceback.format_exc()[-300:]})
            self._send(502, {"error": "blocked: gateway policy error"})

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    PROVIDER = sys.argv[2].rstrip("/")
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
