#!/usr/bin/env python3
"""VULNERABLE order-import endpoint: POST /import with an XML body.

    <order><item>Teapot</item><qty>2</qty></order>   ->  "Imported 2 x Teapot"

The parser is lxml with options that a developer turned on "so entities work":
  load_dtd=True, resolve_entities=True. External entities (SYSTEM "file:///...")
  are then fetched and their content is substituted into the document.

Honest note: lxml >= 5 does NOT resolve external entities by default
(resolve_entities='internal'), and Python's stdlib xml.etree / expat does not
fetch external entities at all. XXE in Python today almost always comes from
explicitly enabling it, as here, or from old library versions. In Java
(DocumentBuilderFactory, SAXParserFactory, XMLInputFactory) and older PHP/.NET
the dangerous behaviour was historically the default.

Usage: python3 server.py <port>      (needs lxml; test.sh creates a venv)
"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lxml import etree

PARSER = etree.XMLParser(load_dtd=True, resolve_entities=True, no_network=False)  # BUG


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
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        try:
            root = etree.fromstring(data, PARSER)
        except etree.XMLSyntaxError as e:
            return self.send(400, f"bad xml: {e}")
        item = root.findtext("item")
        qty = root.findtext("qty") or "1"
        self.send(200, f"Imported {qty} x {item}")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19075
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
