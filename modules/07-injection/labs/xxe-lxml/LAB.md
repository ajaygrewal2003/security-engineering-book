# Lab 07.5 — XXE: XML external entities with lxml

**Difficulty:** ★★☆☆☆ · **Time:** 45 min · **Port:** 19075 · **Deps:** `lxml`, `defusedxml` (venv created by `test.sh`)

## Goal
`POST /import` parses an XML order with an lxml parser configured with `load_dtd=True, resolve_entities=True`, then echoes `<item>`. Read `/etc/passwd` through an external entity. Then switch to `defusedxml` and show the attack is rejected before any entity is expanded.

## Honest background: is Python vulnerable by default?
| Parser | External entities by default? | Entity-expansion DoS? |
|---|---|---|
| `xml.etree.ElementTree` / `xml.dom.minidom` (expat) | **No.** Undefined-entity error; expat doesn't fetch external entities | Expat ≥ 2.4.1 has built-in amplification limits; older builds were vulnerable |
| `xml.sax` / `pulldom` | **No** since Python 3.7.1 (`feature_external_ges` default False) | as above |
| `lxml` ≥ 5.0 | **No** (`resolve_entities='internal'`) | Internal entities still expand; libxml2 has its own limits |
| `lxml` < 5.0 | **Yes** (`resolve_entities=True` by default; file:// read worked) | yes |
| Java `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory` | **Historically yes** unless features are disabled | yes |

So in modern Python, XXE comes from **explicitly enabling** entity resolution (as this lab does, often copied from Stack Overflow "to make entities work"), from old lxml pinned in a lockfile, or from non-Python components (Java services, PDF/Office converters, SAML libraries, SVG renderers).

## Setup
```bash
cd modules/07-injection/labs/xxe-lxml
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python vulnerable/server.py 19075 &
curl -s localhost:19075/import -d '<order><item>Teapot</item><qty>2</qty></order>'
```

## Steps
1. Send a document with an internal entity (`<!ENTITY x "hi">`) to confirm that DTDs are processed.
2. Turn it into an external entity pointing at `file:///etc/passwd`.
3. Think about blind XXE: if `<item>` were not echoed, how would you exfiltrate? (Out-of-band via a parameter entity that loads an attacker DTD, or error-based via a nonexistent path containing the data.)
4. Patch with `defusedxml`, then run `bash test.sh`.

<details><summary>Hint</summary>
Entities are a macro system defined in the DOCTYPE. <code>SYSTEM "uri"</code> means "the replacement text is the contents of this URI". <code>file://</code>, <code>http://</code> (SSRF!) and sometimes <code>php://</code>, <code>jar:</code>, <code>netdoc:</code> are supported depending on the platform.
</details>

## Solution
**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show the solution</summary>

```xml
<?xml version="1.0"?>
<!DOCTYPE order [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<order><item>&xxe;</item><qty>1</qty></order>
```
Patch:
```python
import defusedxml.ElementTree as SafeET
root = SafeET.fromstring(data, forbid_dtd=True)   # DTDForbidden / EntitiesForbidden
```
</details>

## Why the patch works
`defusedxml` hooks the expat parser callbacks. On seeing a DOCTYPE (with `forbid_dtd=True`), an entity declaration, or an external reference, it raises an exception *during parsing*, before any replacement text is fetched or expanded. No DTD means no entities, which means no file read, no SSRF and no billion-laughs. The app never needed a DTD, so rejecting them costs nothing.

**Not covered:** XInclude (`<xi:include href="file:///etc/passwd" parse="text"/>`) is a separate feature. defusedxml's stdlib parsers don't process XInclude, but lxml does if you call `.xinclude()`, so don't. XSLT stylesheets from users are code: never run them. SVG/Office/PDF uploads processed by *other* tools (ImageMagick, LibreOffice) carry their own XML parsers.

## Detection idea
- WAF/app: request bodies containing `<!DOCTYPE` together with `<!ENTITY` and `SYSTEM`/`PUBLIC` on endpoints that accept XML.
- Egress: the app server making outbound HTTP/FTP/DNS requests to unknown hosts right after an XML upload (OOB XXE).
- SCA: flag `lxml<5` and Java XML factories without `disallow-doctype-decl`.

## Stretch goals
1. Make the endpoint blind (don't echo `<item>`) and exfiltrate out of band to a local listener on port 19079 with a parameter entity and an external DTD.
2. Use XXE as SSRF: `SYSTEM "http://127.0.0.1:19079/internal"`.
3. Write the Java equivalent fix: `dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`.
