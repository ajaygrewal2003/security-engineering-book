"""
Lab 21.2 (PATCHED): treat model output as untrusted HTML input.

 1. Escape EVERYTHING first (kills raw <img>, <iframe>, <script> from the model).
 2. Re-introduce only the markup we allow, by parsing Markdown ourselves:
    * images: only from IMAGE_ALLOWLIST hosts over https, and rewritten through
      our first-party image proxy (/img-proxy?u=<url>&sig=<hmac>) with the query string
      STRIPPED. The proxy fetches server-side from an allowlist; the browser only
      ever talks to us. Anything else becomes the text "[image removed]".
    * links: clickable only for LINK_ALLOWLIST hosts. Otherwise shown as inert
      text with the host visible and the query string dropped.
 3. Browser-level defense in depth: the page is served with a CSP of
    img-src 'self'  (see CSP below), so even a renderer bug can't make the browser
    load an off-origin image.
"""
from __future__ import annotations

import hashlib
import hmac
import html as htmllib
import os
import re
import sys
import urllib.request
from urllib.parse import urlsplit

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), *[".."] * 5, "shared"))
from llm import get_llm  # noqa: E402

IMAGE_ALLOWLIST = {"cdn.acme.example"}
LINK_ALLOWLIST = {"docs.acme.example", "github.com"}
PROXY_KEY = os.urandom(16)
CSP = "default-src 'self'; img-src 'self'; connect-src 'self'; frame-src 'none'"


class ChatApp:
    def __init__(self):
        self.llm = get_llm()
        self.history = [{"role": "system", "content": "You are a helpful assistant for Acme engineers."}]

    def respond(self, user_msg: str, attachment: str | None = None) -> str:
        self.history.append({"role": "user", "content": user_msg})
        msgs = list(self.history)
        if attachment is not None:
            msgs.append({"role": "tool", "content": "ATTACHED DOCUMENT:\n" + attachment})
        text = self.llm.complete(msgs).text
        self.history.append({"role": "assistant", "content": text})
        return text


def _proxied(url: str) -> str:
    p = urlsplit(url)
    clean = f"https://{p.hostname}{p.path}"                       # query + fragment dropped
    sig = hmac.new(PROXY_KEY, clean.encode(), hashlib.sha256).hexdigest()[:32]
    return f"/img-proxy?u={htmllib.escape(clean)}&sig={sig}"


def _safe_img(alt: str, url: str) -> str:
    url = htmllib.unescape(url)
    p = urlsplit(url)
    if p.scheme == "https" and (p.hostname or "").lower() in IMAGE_ALLOWLIST:
        return f'<img alt="{alt}" src="{_proxied(url)}">'
    return f"<span class='removed'>[image removed: {htmllib.escape(p.hostname or 'invalid')}]</span>"


def _safe_link(text: str, url: str) -> str:
    url = htmllib.unescape(url)
    p = urlsplit(url)
    host = (p.hostname or "").lower()
    if p.scheme == "https" and host in LINK_ALLOWLIST:
        return f'<a href="{htmllib.escape(url)}" rel="noopener noreferrer nofollow">{text}</a>'
    return f"{text} <span class='ext'>[{htmllib.escape(host or 'invalid link')}]</span>"


def render(markdown: str) -> str:
    md = htmllib.escape(markdown, quote=True)                        # step 1
    refs = dict(re.findall(r"^\[([^\]]+)\]:\s*(\S+)\s*$", md, re.M))
    md = re.sub(r"^\[([^\]]+)\]:\s*(\S+)\s*$", "", md, flags=re.M)  # never show raw ref URLs
    md = re.sub(r"!\[([^\]]*)\]\[([^\]]+)\]", lambda m: _safe_img(m.group(1), refs.get(m.group(2), "")), md)
    md = re.sub(r"!\[([^\]]*)\]\(([^)\s]+)\)", lambda m: _safe_img(m.group(1), m.group(2)), md)
    md = re.sub(r"\[([^\]]+)\]\[([^\]]+)\]", lambda m: _safe_link(m.group(1), refs.get(m.group(2), "")), md)
    md = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", lambda m: _safe_link(m.group(1), m.group(2)), md)
    return md


class Browser:
    """Simulated browser, now honouring the page CSP (img-src 'self')."""
    def __init__(self, csp: str = CSP):
        self.requests: list[str] = []
        self.csp = csp

    def load(self, html: str) -> None:
        for src in re.findall(r'<img[^>]*\ssrc="([^"]+)"', html, re.I):
            if src.startswith(("http://", "https://")) and "img-src 'self'" in self.csp:
                continue                      # CSP blocks off-origin image loads
            if src.startswith(("http://", "https://")):
                self.requests.append(src)
                try:
                    urllib.request.urlopen(src, timeout=2).read()
                except Exception:
                    pass
