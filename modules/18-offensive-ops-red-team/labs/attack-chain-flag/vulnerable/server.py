#!/usr/bin/env python3
"""VULNERABLE toy app for the attack-chain lab (localhost only, stdlib only).

The whole application directory is served as static content, so a config *backup*
(`/config.bak`) sits one guess away from any visitor. That backup contains the
admin API token, and the admin API trusts that static token. Chain:

    GET /config.bak   -> leaks ADMIN_API_TOKEN=...
    GET /admin/flag   with  Authorization: Bearer <that token>   -> the secret flag

No command execution anywhere. This models an *information-disclosure ->
broken-access-control* chain, which is the overwhelmingly common real pattern,
without any weaponization.

Every request is written to the JSON access log (env ACCESS_LOG, else silent),
one object per line, so the purple-team lab can detect this chain in telemetry.
Behind a load balancer apps log the client IP from X-Forwarded-For; we honour it
so the detection's join key is meaningful on localhost.

usage: server.py [PORT]        (default 21010, binds 127.0.0.1 only)
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# --- "secrets" (synthetic) -------------------------------------------------
FLAG = "FLAG{backup_file_leaked_the_admin_token}"
ADMIN_API_TOKEN = "adm_live_7f3c9a1e2b8d4f60"  # fake, 16 hex chars

# The real config the app loads at boot. The token lives in config (mistake #1).
CONFIG = {
    "service": "widgets-api",
    "env": "production",
    "db": {"host": "127.0.0.1", "port": 5432, "name": "widgets"},
    "admin_api_token": ADMIN_API_TOKEN,
    "feature_flags": {"new_ui": True},
}

# A stale backup of the config, left in the web root (mistake #2). The static
# handler serves ANY path that maps to a key here -> /config.bak is reachable.
CONFIG_BAK = (
    "# config.bak  -- automatic backup, DO NOT SHIP\n"
    "service = widgets-api\n"
    "env = production\n"
    "db_host = 127.0.0.1\n"
    f"ADMIN_API_TOKEN = {ADMIN_API_TOKEN}\n"
    "log_level = info\n"
)

INDEX_HTML = (
    "<!doctype html><title>Widgets</title>"
    "<h1>Widgets API</h1><p>Public marketing page. Nothing to see here.</p>"
)

# The vulnerability: the backup is in the served map, next to the index.
STATIC = {
    "/": ("text/html", INDEX_HTML),
    "/index.html": ("text/html", INDEX_HTML),
    "/config.bak": ("text/plain", CONFIG_BAK),
}


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class Handler(BaseHTTPRequestHandler):
    server_version = "widgets/1.0"
    protocol_version = "HTTP/1.1"

    # -- access log --------------------------------------------------------
    def log_message(self, *a):  # silence the default stderr spam
        pass

    def _client_ip(self) -> str:
        xff = self.headers.get("X-Forwarded-For")
        if xff:
            return xff.split(",")[0].strip()
        return self.client_address[0]

    def _access(self, status: int, session=None):
        path = os.environ.get("ACCESS_LOG")
        if not path:
            return
        rec = {
            "ts": now(),
            "src_ip": self._client_ip(),
            "method": self.command,
            "path": self.path,
            "status": status,
            "session": session,
            "user_agent": self.headers.get("User-Agent", ""),
        }
        with open(path, "a") as fh:
            fh.write(json.dumps(rec) + "\n")

    def _send(self, status: int, body: bytes, ctype="application/json", session=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self._access(status, session)

    def _json(self, status, obj, session=None):
        self._send(status, json.dumps(obj).encode(), "application/json", session)

    # -- routes ------------------------------------------------------------
    def do_GET(self):
        raw = self.path.split("?", 1)[0]  # the app ignores the query string...
        if raw in STATIC:                 # ...but logs the full path verbatim.
            ctype, text = STATIC[raw]
            self._send(200, text.encode(), ctype)
            return
        if raw == "/admin/flag":
            auth = self.headers.get("Authorization", "")
            token = auth[7:] if auth.startswith("Bearer ") else ""
            if token == CONFIG["admin_api_token"]:          # trusts the static token
                self._json(200, {"flag": FLAG}, session="admin-token")
            else:
                self._json(401, {"error": "unauthorized"})
            return
        self._json(404, {"error": "not found"})

    def do_HEAD(self):
        self.do_GET()


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 21010
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"[vulnerable] listening on http://127.0.0.1:{port}", file=sys.stderr)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
