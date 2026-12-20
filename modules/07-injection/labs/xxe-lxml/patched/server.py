#!/usr/bin/env python3
"""PATCHED order-import endpoint: POST /import

Fix: parse with defusedxml, which refuses DTDs with entity declarations,
external entities and external DTD retrieval (raising EntitiesForbidden /
DTDForbidden / ExternalReferenceForbidden) before any entity is expanded.
That also stops billion-laughs style entity-expansion DoS.

If you must stay on lxml, the equivalent hardened parser is:
    etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True, huge_tree=False)
and reject any document that contains a DOCTYPE at all.

Same interface as vulnerable/server.py.
"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import defusedxml.ElementTree as SafeET
from defusedxml import DefusedXmlException

MAX_BODY = 64 * 1024


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, text):
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != "/import":
            return self.send(404, "not found")
        n = int(self.headers.get("Content-Length", 0))
        if n > MAX_BODY:
            return self.send(413, "too large")
        data = self.rfile.read(n)
        try:
            root = SafeET.fromstring(data, forbid_dtd=True)
        except DefusedXmlException as e:
            return self.send(400, f"rejected: {type(e).__name__}")
        except SafeET.ParseError:
            return self.send(400, "bad xml")
        item = root.findtext("item")
        qty = root.findtext("qty") or "1"
        self.send(200, f"Imported {qty} x {item}")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19075
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
