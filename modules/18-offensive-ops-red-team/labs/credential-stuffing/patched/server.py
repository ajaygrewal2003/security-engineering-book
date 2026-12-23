#!/usr/bin/env python3
"""PATCHED login endpoint (same interface, localhost only, stdlib only).

Four defenses against credential stuffing, layered:

  1. Per-IP throttle with exponential backoff. After THRESHOLD failures from one
     IP, each further attempt is rejected with 429 + Retry-After, and the lockout
     doubles each time. A single source cannot spray a combo list.
     The IP is the TCP PEER address. X-Forwarded-For is client-controlled, so it is
     honoured only when the direct peer is a configured trusted proxy
     (TRUSTED_PROXIES, empty by default). Then the client is the right-most XFF
     entry that is not itself a trusted proxy -- the hop our own proxy appended.
  2. Per-account throttle (same mechanism keyed by username) to blunt targeted
     brute force spread across IPs.
  3. Global failed-login rate signal. Failed + throttled logins across ALL sources
     are counted in a sliding window; above GLOBAL_ALERT the server logs an ALERT
     line (in production: page the SOC, turn on a challenge). This still fires
     when an attacker does get many source IPs (real proxies, a botnet).
  4. Breached-password check at registration AND login. Registration refuses a
     password on the corpus. Login: if the password is correct but known-breached,
     the response is byte-for-byte the same 401 as a wrong password (so the
     attacker learns nothing), no session is issued, and the account is flagged
     for a password reset through an OUT-OF-BAND channel (simulated: a log line
     and the RESET_REQUIRED set) -- NIST 800-63B compromised-credential screening.

A legitimate user with a strong, non-breached password still logs in fine. No
command execution. Users and the breach corpus are synthetic.

usage: server.py [PORT]        (default 21020, binds 127.0.0.1 only)
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from urllib.parse import parse_qs

SALT = b"demo-salt-not-secret"
THRESHOLD = 5            # free attempts before backoff engages
BASE_BACKOFF = 2.0       # seconds, doubles each failure past the threshold
MAX_BACKOFF = 3600.0
WINDOW = 900.0           # failures older than this fall out of the count
GLOBAL_WINDOW = 60.0     # seconds, sliding window for the fleet-wide signal
GLOBAL_ALERT = 20        # failed/throttled logins per GLOBAL_WINDOW, all sources

# Proxies whose X-Forwarded-For we believe. Empty in the lab: nothing sits in front
# of this server, so XFF is just attacker-controlled text. In production, list your
# load balancer / reverse proxy addresses here (or via the env var, comma-separated).
TRUSTED_PROXIES: set[str] = {p.strip() for p in os.environ.get("TRUSTED_PROXIES", "").split(",") if p.strip()}


def _h(pw: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), SALT, 50_000)


def _load_breached() -> set[str]:
    path = os.path.join(os.path.dirname(__file__), "..", "data", "breached_passwords.txt")
    out = set()
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                out.add(line.lower())
    return out


BREACHED = _load_breached()
USERS = {
    "victim@example.com": _h("hunter2-breached"),   # reused a breached password
    "alice@example.com": _h("T6!vq9_xZr2wPmK"),     # strong, unique
}

_DUMMY = _h("dummy-for-unknown-users")
_lock = Lock()
# key -> {"fails": [timestamps], "locked_until": epoch}
_state_ip: dict[str, dict] = {}
_state_acct: dict[str, dict] = {}
_global_fails: list[float] = []
_global_alerting = False
RESET_REQUIRED: set[str] = set()   # accounts that must reset via the out-of-band flow
INVALID = (401, {"error": "invalid credentials"})   # the ONE failure response


def log(msg: str):
    print(f"[patched] {msg}", file=sys.stderr, flush=True)


def client_ip(peer: str, xff: str | None) -> str:
    """Source IP for throttling. Trust XFF only when the TCP peer is our own proxy."""
    if peer not in TRUSTED_PROXIES or not xff:
        return peer
    hops = [h.strip() for h in xff.split(",") if h.strip()]
    for hop in reversed(hops):            # right-most = appended by the nearest proxy
        if hop not in TRUSTED_PROXIES:
            return hop
    return peer


def _record_global_fail():
    """Fleet-wide signal: many failures across all sources = distributed stuffing."""
    global _global_alerting
    now = time.time()
    _global_fails[:] = [t for t in _global_fails if now - t < GLOBAL_WINDOW] + [now]
    if len(_global_fails) > GLOBAL_ALERT and not _global_alerting:
        _global_alerting = True
        log(f"ALERT global failed-login rate {len(_global_fails)}/{int(GLOBAL_WINDOW)}s "
            f"exceeds {GLOBAL_ALERT}: possible distributed credential stuffing")
    elif len(_global_fails) <= GLOBAL_ALERT // 2:
        _global_alerting = False


def _check_locked(table, key) -> float:
    """Return seconds remaining if locked, else 0."""
    st = table.get(key)
    if not st:
        return 0.0
    rem = st.get("locked_until", 0) - time.time()
    return rem if rem > 0 else 0.0


def _record_fail(table, key):
    now = time.time()
    st = table.setdefault(key, {"fails": [], "locked_until": 0.0})
    st["fails"] = [t for t in st["fails"] if now - t < WINDOW] + [now]
    over = len(st["fails"]) - THRESHOLD
    if over >= 0:
        backoff = min(MAX_BACKOFF, BASE_BACKOFF * (2 ** over))
        st["locked_until"] = now + backoff


def _record_success(table, key):
    table.pop(key, None)


class Handler(BaseHTTPRequestHandler):
    server_version = "auth/2.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _client_ip(self) -> str:
        return client_ip(self.client_address[0], self.headers.get("X-Forwarded-For"))

    def _json(self, status, obj, extra=None):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(n).decode() if n else ""
        return {k: v[0] for k, v in parse_qs(body).items()}

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        form = self._form()
        user, pw = form.get("username", ""), form.get("password", "")
        ip = self._client_ip()

        if path == "/register":
            if pw.lower() in BREACHED:
                self._json(422, {"error": "password appears in a breach corpus; choose another"})
            elif user in USERS:
                self._json(409, {"error": "exists"})
            else:
                USERS[user] = _h(pw)
                self._json(201, {"ok": True})
            return

        if path == "/login":
            with _lock:
                rem = max(_check_locked(_state_ip, ip), _check_locked(_state_acct, user))
                if rem > 0:
                    _record_global_fail()
                    self._json(429, {"error": "too many attempts", "retry_after": round(rem, 1)},
                               extra=[("Retry-After", str(int(rem) + 1))])
                    return
            stored = USERS.get(user)
            cand = _h(pw)                    # always hash: same cost for unknown users
            ok = hmac.compare_digest(cand, stored if stored is not None else _DUMMY) and stored is not None
            if ok and pw.lower() in BREACHED:
                # Correct, but the credential is known-compromised. Answer EXACTLY like a
                # wrong password (status, body, throttle accounting), so the response is
                # not an oracle that confirms the pair. The real owner is told through a
                # channel the attacker doesn't control (email on file, simulated here).
                with _lock:
                    _record_fail(_state_ip, ip)
                    _record_fail(_state_acct, user)
                    _record_global_fail()
                    if user not in RESET_REQUIRED:
                        RESET_REQUIRED.add(user)
                        log(f"OOB password reset required for {user}: correct password is in the "
                            f"breach corpus; reset link sent to the address on file (simulated)")
                self._json(*INVALID)
                return
            if ok:
                with _lock:
                    _record_success(_state_ip, ip)
                    _record_success(_state_acct, user)
                self._json(200, {"ok": True, "session": "sess-" + hashlib.sha256(user.encode()).hexdigest()[:16]})
                return
            with _lock:
                _record_fail(_state_ip, ip)
                _record_fail(_state_acct, user)
                _record_global_fail()
            self._json(*INVALID)
            return
        self._json(404, {"error": "not found"})


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 21020
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    log(f"listening on http://127.0.0.1:{port}; trusted proxies: {sorted(TRUSTED_PROXIES) or 'none'}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
