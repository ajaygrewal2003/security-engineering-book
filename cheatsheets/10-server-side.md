# Module 10 cheat sheet: Server-side attacks

> Plain-English notes for [Module 10](../modules/10-server-side/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every important fact, payload, number and lab answer is here, explained simply.
>
> **Spoiler note:** the lab answers (part 4) are written out in full.

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [Mental model: the confused deputy (README §1)](#31-mental-model-the-confused-deputy-readme-1)
   - [SSRF (§2)](#32-ssrf-readme-2)
   - [Path traversal and LFI (§3)](#33-path-traversal-and-lfi-readme-3)
   - [Zip slip and archive extraction (§4)](#34-zip-slip-and-archive-extraction-readme-4)
   - [File upload attacks (§5)](#35-file-upload-attacks-readme-5)
   - [Race conditions (§6)](#36-race-conditions-readme-6)
   - [Business logic flaws (§7)](#37-business-logic-flaws-readme-7)
   - [ReDoS (§8)](#38-redos-readme-8)
   - [Putting it together: "import from URL" (§9)](#39-putting-it-together-import-from-url-readme-9)
4. [Labs, with full answers](#4-labs-with-full-answers)
5. [Commands to remember](#5-commands-to-remember)
6. [Defense in depth](#6-defense-in-depth)
7. [Common mistakes](#7-common-mistakes)
8. [Interview questions, with short answers](#8-interview-questions-with-short-answers)
9. [If you remember nothing else](#9-if-you-remember-nothing-else)

---

## 1. What this module is about

Your server is a **privileged citizen** of the network. It lives inside the private cloud network (the VPC), it can reach the cloud's metadata service, it holds cloud login credentials, it reads files from disk, and it handles many requests at once. Server-side attacks turn each of those privileges against you:

| Attack | Which server privilege it abuses |
|---|---|
| **SSRF** | its network position (it can reach things the attacker can't) |
| **Path traversal / zip slip** | its filesystem access |
| **Race conditions** | its ability to do many things at once |
| **Business-logic flaws** | its own rules |
| **ReDoS** | its CPU |

None of these are exotic. **Capital One's 2019 breach** was SSRF to the metadata service (data on over 100 million people). Double-spend races show up in bug-bounty programs every week.

> **The one big idea:** the server is a **confused deputy** — it has authority and acts on instructions from a less-trusted party without checking that the *requester* should be able to cause that action. Every defense in this module does one of three things:
> (a) **narrow** what the deputy can be asked to do (allowlists, containment);
> (b) **remove** the deputy's excess authority (egress controls, IMDSv2, least-privilege roles, read-only filesystems);
> (c) make the deputy's actions **atomic and idempotent**.

**Before this module:** Module 02 (IP addressing, DNS), Module 03 (Linux filesystem, permissions), Module 06 (URL parsing differences), Module 07 (injection mindset). All labs use **Python 3.10+** standard library only.

**After this module you should be able to:** explain SSRF and its targets and why blocklists fail; exploit SSRF with IP-encoding tricks, redirects and DNS, and explain DNS rebinding; design a robust outbound-request layer (parse once, allowlist, resolve-then-check, pin the IP, no redirects, plus egress proxy and IMDSv2); exploit and patch path traversal and zip slip with canonicalization and containment; identify file-upload attack vectors and design a safe pipeline; exploit a double-spend race and patch it with atomic database operations and idempotency; recognize business-logic flaws and test for them; explain ReDoS and fix vulnerable regexes.

---

## 2. Key terms

| Term | Plain meaning |
|---|---|
| **Confused deputy** | A privileged program tricked into using its authority for an attacker who shouldn't have it. |
| **SSRF** (Server-Side Request Forgery) | Making the *server* send a request to a destination the attacker chose. |
| **Basic vs blind SSRF** | Basic returns the response to the attacker; blind doesn't, but side effects, timing and DNS still leak information. |
| **IMDS** | The cloud **Instance Metadata Service** at `169.254.169.254`. It hands out temporary credentials for the machine's cloud role. The #1 SSRF target. |
| **IMDSv1 / IMDSv2** | v1: a plain GET returns credentials. v2: you must first `PUT` for a session token and send it as a header on every GET. |
| **IAM role / credentials** | A cloud identity (and its temporary keys) that says what the machine is allowed to do in the cloud. |
| **Allowlist / blocklist** | Allowlist = "only these are allowed" (a closed set). Blocklist = "everything except these" (open-ended, always leaky). |
| **Resolve** | Turn a hostname into an IP address via DNS. |
| **Pinning** | Connect to the exact IP you already checked, so no second DNS lookup can change the destination. |
| **DNS rebinding** | A TOCTOU trick: the name resolves to a public IP when you check it, then to an internal IP when the library connects. |
| **TOCTOU** | Time-of-check to time-of-use: the state changes between when you check it and when you act on it. |
| **Egress proxy** | A gateway that all outbound traffic goes through, which enforces the address policy centrally and logs every decision (e.g. Stripe's Smokescreen). |
| **Path traversal / LFI** | Using `../` or absolute paths to read files outside the intended directory. LFI = Local File Inclusion. |
| **Canonicalization** | Turning a path into its one true form (`realpath`): resolves `.`, `..` and symlinks. |
| **Containment** | Checking the canonical path is still under the base directory (`commonpath`, not `startswith`). |
| **Zip slip** | Archive entries with names like `../../x` or `/etc/x` that write outside the extraction folder. |
| **Zip bomb** | A tiny archive that decompresses to a huge size, to exhaust memory or disk. |
| **Polyglot** | One file that is valid as two formats at once (e.g. a GIF that is also a JAR). |
| **Race condition** | A bug where concurrent requests interleave between a *check* and an *act* on shared state. |
| **Idempotency key** | A unique token a client sends so a retried request runs at most once. |
| **ReDoS** | Regular-expression denial of service: a crafted input makes a backtracking regex engine burn huge CPU. |
| **Backtracking engine** | A regex engine (Python `re`, JS, Java, PCRE, .NET) that tries many ways to match; some patterns explode to exponential work. |
| **RESP** | The Redis wire protocol, plain text over TCP. |
| **VPC** | Virtual Private Cloud: your private network inside a cloud provider. |
| **CGNAT / ULA / link-local** | Special IP ranges (`100.64/10`, `fc00::/7`, `169.254/16` and `fe80::/10`) that must be treated as non-public. |

---

## 3. Topic by topic

### 3.1 Mental model: the confused deputy (README §1)

**The idea in one line:** the server has power (network reach, credentials, file access, threads, CPU) and does what it's told, so an attacker who can influence *what* it's told borrows that power.

A picture of the five ways it goes wrong (all from one web app acting as the "deputy"):

```
 attacker: "please fetch http://X for me"  ──►  web app (the deputy)
   the app then does, on the attacker's behalf:
     GET http://169.254.169.254/...   ──►  cloud metadata service (hands out credentials!)   [SSRF]
     GET http://10.0.3.7:8500/...     ──►  internal admin APIs (Consul, etc.)                 [SSRF]
     GET http://localhost:6379        ──►  Redis                                              [SSRF]
     open("/srv/files/" + name)       ──►  ../../etc/passwd                                   [path traversal]
     20 concurrent "withdraw 100"     ──►  balance checks race each other                     [race]
     re.match(r"(a+)+$", "aaaa…!")    ──►  100% CPU                                            [ReDoS]
```

**Why "confused deputy":** the app has the authority; the attacker supplies the instruction; nobody checks that the *requester* is allowed to cause that action. Hold on to the three defense shapes from §1 (narrow / remove authority / make atomic) — every fix below is one of them.

---

### 3.2 SSRF (README §2)

#### How it works (§2.1)

**One-line idea:** any feature where the server fetches a URL that the user influenced can be pointed at the server's own internal network.

**Everyday analogy:** you ask the office mailroom clerk to "go pick up a package from this address". The clerk has a key to the whole building. If you write an *internal* room number on the slip, the clerk fetches from inside the building for you — something you were never allowed to enter.

**Features that are secretly URL-fetchers:** link previews and unfurling, "import from URL", webhooks, PDF/HTML renderers, image proxies and resizers, XML parsers with external entities, SVG/office converters, OAuth/OIDC discovery (`jwks_uri`, `request_uri`), headless browsers for screenshots, and LLM agents with a "browse" tool.

**Two flavours:**
- **Basic SSRF:** the response body comes back to the attacker (they read what the server read).
- **Blind SSRF:** no body comes back, but the attacker can still trigger internal state-changing GETs, port-scan by timing/error differences, or exfiltrate data over DNS.

#### Targets (§2.2)

**Cloud metadata services** (link-local address, reachable from every instance):

| Cloud | URL | Catch |
|---|---|---|
| **AWS** | `http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>` | IMDSv1 = plain GET, nothing else needed. IPv6: `http://[fd00:ec2::254]/...` |
| **GCP** | `http://metadata.google.internal/computeMetadata/v1/...` | needs header `Metadata-Flavor: Google` |
| **Azure** | `http://169.254.169.254/metadata/identity/oauth2/token?...` | needs header `Metadata: true` |

The GCP/Azure header requirements already defeat SSRF that can't set headers. **AWS IMDSv1 needed nothing** — hence Capital One: a web application firewall with an SSRF bug fetched the role's credentials, which were then used to list and download S3 buckets with data on over 100 million people.

**Internal services:** admin panels on `localhost:8080`, Kubernetes API/kubelet (port `10250`), Consul, etcd, Elasticsearch, the Docker socket over TCP (`2375`), Redis/Memcached, and internal APIs that trust the network ("if it's from `10.0.0.0/8` it must be authenticated").

**Other URL schemes:** `file:///etc/passwd`, `gopher://` (sends arbitrary raw bytes to a TCP port), `dict://`, `ftp://`, `jar:`, `netdoc:`.

#### How naive defenses break (§2.3)

The core mistake: **your code checks a string, but the resolver and the HTTP client decide the real destination later.** Six ways past a string check:

**(a) IP representation tricks** — all of these spell the same address. `getaddrinfo`/`inet_aton` accept 1-, 2-, 3- and 4-part forms, and each part may be decimal, octal (leading `0`) or hex (`0x`):

```
127.0.0.1  =  127.1  =  127.0.1  =  2130706433  =  0x7f000001  =  0x7f.1  =  0177.0.0.1  =  017700000001
[::1]  [::ffff:127.0.0.1]  [::ffff:7f00:1]       and  0.0.0.0 often means localhost on Linux
169.254.169.254  =  2852039166  =  0xa9fea9fe  =  [::ffff:a9fe:a9fe]
```
Explained: in `127.1`, the `1` fills the last 24 bits, so it's `127.0.0.1`. A single number is the whole 32-bit address. `2130706433` = `0x7f000001` = 127·2²⁴ + 1.

**(b) DNS:** any hostname can resolve to an internal address: `localtest.me` → `127.0.0.1`, `169.254.169.254.nip.io`, or the attacker's own domain with an A record pointing at `10.0.0.5`.

**(c) Redirects:** the first URL passes the check; the HTTP client follows a `302 Location: http://169.254.169.254/...` without re-checking the new target.

**(d) DNS rebinding (TOCTOU):** the attacker's DNS answers with a public IP (TTL 0) when the app validates, and with `127.0.0.1` when the library resolves *again* to connect.
```
 app: resolve("evil.example") -> 93.184.216.34  (public, passes the check)
 app: urlopen("http://evil.example/...") -> library resolves AGAIN -> 127.0.0.1 (fetched internal)
```

**(e) URL parser differentials** (Orange Tsai, Black Hat 2017): the validator and the fetcher parse the same string differently.
```
http://evil.com\@good.com/      validator thinks host=good.com, fetcher thinks host=evil.com
http://good.com#@evil.com/      some parsers read host=evil.com
http://good.com%2F@evil.com/    percent-decoded userinfo confuses the split
http://①②⑦.⓪.⓪.①/              fancy unicode digits normalize to 127.0.0.1 in some stacks
```

**(f) Protocol smuggling:** CRLF (carriage-return/line-feed) injection in the URL path in clients that don't encode control characters, e.g. `http://127.0.0.1:6379/%0D%0ASET%20x%201%0D%0A` smuggles a Redis command.

#### Vulnerable code (§2.4) and exploit (§2.5)

```python
BLOCKLIST = {"localhost", "127.0.0.1", "0.0.0.0", "169.254.169.254", "metadata.google.internal", "::1"}
host = (urlsplit(url).hostname or "").lower()
if host in BLOCKLIST:
    return 403
body = urllib.request.urlopen(url, timeout=5).read()   # follows redirects, resolves on its own
```
Two bugs: it checks the hostname *string*, and `urlopen` follows redirects and resolves names itself. Example exploit URLs: `http://127.1:.../latest/...`, `http://2130706433:.../latest/...`, `http://attacker.lab:.../r` (which 302-redirects inside), `http://partner.lab:.../latest/...` (a name that resolves inside).

#### Patched code: resolve, check, pin, don't follow (§2.6)

```python
def vet(url):
    u = urlsplit(url)                                              # 1. parse ONCE
    if u.scheme not in {"http","https"} or u.username is not None: raise Blocked
    host = (u.hostname or "").rstrip(".").lower()
    if host not in ALLOWED_HOSTS: raise Blocked                    # 2. allowlist (closed set)
    port = u.port or DEFAULT[u.scheme]
    addrs = {ip_address(i[4][0]) for i in socket.getaddrinfo(host, port, type=SOCK_STREAM)}
    if any(not is_public(a) for a in addrs): raise Blocked         # 3. check EVERY resolved address
    return u, host, port, pick(addrs)

class PinnedHTTPConnection(http.client.HTTPConnection):            # 4. connect to the vetted IP
    def connect(self):
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)

r = conn.getresponse()
if 300 <= r.status < 400: raise Blocked                            # 5. no redirects
body = r.read(MAX_BYTES)                                           # 6. size / time limits
```
The six steps, in order (**order matters**): (1) parse once and reuse that result everywhere; (2) hostname **allowlist** turns "anything except…" into a closed set; (3) resolve and reject if **any** address is non-public; (4) **pin** — connect to exactly the IP you checked; (5) treat 3xx redirects as errors; (6) cap bytes and time.

`is_public` must reject loopback, RFC 1918 private (`10/8`, `172.16/12`, `192.168/16`), link-local (`169.254/16`, `fe80::/10`), CGNAT (`100.64/10`), unique-local (`fc00::/7`), multicast, reserved, unspecified, **and the IPv4-mapped IPv6 forms of all of these**.

For HTTPS, pinning means connecting to the IP but still sending the SNI and verifying the certificate against the *hostname* (`wrap_socket(sock, server_hostname=host)`).

**Why it works:** the decision is made on the *resolved addresses*, after the resolver has normalized every spelling, and the connection goes to exactly the address that was checked. Redirects can't introduce a new, unchecked destination, and there's no second DNS lookup for rebinding to race.

**What it doesn't cover:** SSRF inside components that do their own fetching (PDF/HTML renderers, XML parsers, ffmpeg, ImageMagick); allowlisted hosts that are themselves open proxies or have open redirects; attacks on the allowlisted host itself; blind SSRF used for port scanning.

#### Defense in depth at the infrastructure level (§2.7)

```
 app (vet + pin)  ──►  egress proxy (Smokescreen-style)  ──►  network (security groups)  ──►  internet
                       resolves, denies private IPs,           deny 169.254.169.254 and
                       per-service host allowlists, logs       10/8 from fetcher subnet
```
- **Egress proxy:** all user-influenced outbound traffic goes through one proxy that enforces the policy centrally and logs it. The app's own checks become a second layer. Stripe open-sourced theirs (**Smokescreen**).
- **IMDSv2:** a session token must be obtained with `PUT /latest/api/token` plus an `X-aws-ec2-metadata-token-ttl-seconds` header, then sent as `X-aws-ec2-metadata-token` on every GET. Most SSRF can only send header-less GETs, so it can't do the PUT. Set `HttpPutResponseHopLimit=1` so the token can't cross a network hop (out of a container through a proxy); the PUT with `X-Forwarded-For` is rejected. Enforce `HttpTokens=required` org-wide (via a Service Control Policy / account defaults).
- **Network:** block metadata access from pods that don't need it (Kubernetes NetworkPolicy; or use EKS Pod Identity / IRSA instead of node roles); separate fetcher workers into their own subnet.
- **Least privilege:** scope the role so stolen credentials are boring.

#### Detecting SSRF in production (§2.8)

- Egress-proxy denials and fetches to private ranges from user-driven fetchers.
- AWS: CloudTrail showing instance-role credentials used from IPs outside your VPC (**GuardDuty `InstanceCredentialExfiltration`**); IMDSv1 calls (`MetadataNoToken` CloudWatch metric).
- App logs: fetch URLs with numeric/hex hosts, `@` in the authority, non-http schemes, or redirects to private ranges.

#### Three escalation patterns (§2.9)

**(1) `gopher://` to Redis: SSRF becomes remote code execution.** If the fetcher speaks `gopher://` (old libcurl, some PHP), the URL path is sent as raw bytes to any TCP port. An attacker encodes a sequence of Redis (RESP) commands into one gopher URL: flush the database, write a malicious value, then point Redis's save directory and filename at the web root and tell it to save — so Redis writes an attacker-controlled file into a place the web server will execute. The same trick works against Memcached, SMTP and FastCGI (php-fpm on port 9000). **Defense:** allow only `http`/`https` schemes; build fetchers on libraries that don't speak other protocols; set Redis `protected-mode`, require auth, bind to a socket, rename the `CONFIG` command.

**(2) Blind SSRF as a network scanner.** No body comes back, but timing and error wording differ:
```
http://10.0.0.5:22/   -> "connection reset / invalid response" in 3 ms  -> port OPEN  (SSH isn't HTTP)
http://10.0.0.5:23/   -> "connection refused" in 1 ms                   -> CLOSED
http://10.0.0.99:80/  -> timeout after 5 s                              -> host down / filtered
```
That maps the internal network and lists services to hit with blind state-changing GETs (old Jenkins `/script`, Solr admin, Docker API on 2375). **Defense:** the same resolve-check-pin, plus uniform error messages and timings.

**(3) SSRF in headless browsers and renderers.** HTML-to-PDF services (wkhtmltopdf, headless Chrome) render attacker HTML on your server: `<iframe src="http://169.254.169.254/...">`, `<img src=file:///etc/passwd>`, or `<script>` that fetches internal URLs and writes the results into the PDF. **Defense:** run renderers in a network-isolated sandbox with an egress proxy, disable local-file access (`--disable-local-file-access`), turn JavaScript off where possible, and give them no cloud credentials.

#### Worked example: SSRF in a webhook feature (§2.10)

Webhook senders are SSRF *by design* — the user gives you a URL and you POST to it. A safe sender: (1) validates the URL at registration **and** at every delivery (DNS changes); (2) sends through the egress proxy with private-address denial; (3) doesn't follow redirects; (4) caps response size and doesn't show response bodies to the user (blind is safer than read-back); (5) rate-limits per destination and disables endpoints that keep failing.

---

### 3.3 Path traversal and LFI (README §3)

#### How it works / breaks (§3.1)

**One-line idea:** if a filename from the user is joined to a base directory and opened, `../` or an absolute path lets the user escape the directory and read any file the process can read.

**Analogy:** you ask a librarian for "the book on shelf B". If you say "the book two shelves *up* from B, in the staff-only room", and the librarian just follows the directions, you get the restricted book.

The vulnerable patterns across languages:
```python
open(os.path.join(BASE, request.args["file"]))     # Python
path.join(BASE, req.query.file)                     // Node: join normalizes but doesn't contain
new File(BASE, request.getParameter("file"))        // Java
include($_GET['page'] . '.php');                    // PHP LFI -> code execution
```
**Payloads, each explained:**

| Payload | What it does |
|---|---|
| `../../etc/passwd` | plain traversal up two levels |
| `..%2f..%2f` | URL-encoded `../` (for filters that check before decoding) |
| `%252e%252e%252f` | double-encoded, for apps that decode twice |
| `..\..\` | Windows separators |
| `....//` | survives a **non-recursive** `../`-removing filter (see lab 10.2) |
| `/etc/passwd` | absolute path — `os.path.join` and `pathlib` **discard the base** |
| `../../etc/passwd%00.png` | NUL-byte truncation (historically PHP/C) |
| a symlink inside the served dir | points out of the directory |

**LFI → RCE** (mostly PHP/legacy): include a file whose contents the attacker controls — log poisoning (put `<?php ... ?>` in the User-Agent, then include the access log), `/proc/self/environ`, uploaded files, session files, `php://filter` / `data://` wrappers.

**High-value files to read:** `/proc/self/environ` (secrets in env vars), `/proc/self/cmdline`, app config (`.env`, `settings.py`), `~/.aws/credentials`, the Kubernetes service-account token (`/var/run/secrets/kubernetes.io/serviceaccount/token`), SSH keys, source code (to find more bugs).

#### Patched code (§3.2)

```python
def resolve(name):
    if not name or "\x00" in name or os.path.isabs(name):
        return None
    full = os.path.realpath(os.path.join(BASE, name))     # canonicalize: .., ., symlinks
    if os.path.commonpath([BASE, full]) != BASE or not os.path.isfile(full):
        return None                                       # containment, component by component
    return full
```
- **Why `commonpath`, not `startswith`:** `"/srv/public-backup/x".startswith("/srv/public")` is `True` even though it's a different directory. `commonpath` compares whole path **components**, so `public-backup` isn't mistaken for `public`.
- **Why `realpath`, not `normpath`:** `normpath` only cleans up text; it doesn't know about symlinks. `realpath` asks the filesystem and follows links, so the check sees the true target.
- **TOCTOU caveat:** an attacker who can create symlinks inside BASE can race check-then-open. On Linux, `openat2(dirfd, name, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` makes the **kernel** enforce containment atomically. Otherwise, don't let users write into served directories.
- **Best design:** no user-supplied paths at all. Map opaque IDs to files in a database, or store objects in a bucket keyed by random IDs.

**Detection:** decoded parameters containing traversal sequences (`../`, `..\`, `%2e%2e`, `%252e`, absolute paths); file-access auditing (eBPF/auditd) for the web process opening files outside its own directories.

---

### 3.4 Zip slip and archive extraction (README §4)

**One-line idea:** an archive entry's *name* is an attacker-controlled string. Extraction code that writes each entry to `join(dest, entry.name)` writes wherever the name points.

**Analogy:** a moving company unpacks every box into the room written on its label. If a box is labelled "put me in the neighbour's house", and they follow labels blindly, your stuff ends up next door.

Attacker entry names and what they do:
```
"../../../../home/app/.ssh/authorized_keys"   relative traversal out of the folder
"/etc/cron.d/backdoor"                         absolute path (join discards dest)
"link" -> symlink to /etc ; then "link/passwd" two-step symlink escape (tar especially)
entry with mode 04755 / device files (tar)     setuid binaries, device nodes when run as root
```

**Ecosystem notes (who sanitizes and who doesn't):**
- Python's `zipfile.extractall` **does** sanitize names (strips leading `/`, drive letters, `..`). The bug comes from **re-implementing** extraction.
- Python's `tarfile.extractall` did **not** sanitize until extraction **filters** were added (3.12, backported) and made default (`filter="data"`) in **Python 3.14**. On older versions always pass `filter="data"`. (This is CVE-2007-4559, unfixed for 15 years.)
- Java's `ZipInputStream`, Node's `adm-zip`/`unzipper` (historically), Go's `archive/zip`, .NET's `ZipArchive` all leave safety to the caller.

**Patched pattern (all of it matters):** validate **all** entries first (so a hostile archive is rejected atomically, not half-extracted); canonicalize each target and require containment; refuse symlinks, hard links and device entries; enforce entry-count, per-file and total-size limits **while streaming** (zip bombs lie about declared sizes); extract into a fresh private temp directory; never overwrite (`open(..., "xb")`).

Snyk's 2018 "Zip Slip" disclosure found the pattern in thousands of projects across Java, JavaScript, .NET, Go and Ruby. (A famous zip bomb, 42.zip: 42 KB → 4.5 petabytes.)

---

### 3.5 File upload attacks (README §5)

#### How uploads go wrong (§5.1)

| Vector | Mechanism | Example |
|---|---|---|
| **Executable upload** | File saved under the web root with an extension the server runs | `shell.php`, `.php5`, `.phtml`, `.jsp`, `.aspx`; a `.htaccess` that maps `.jpg` to PHP |
| **Extension tricks** | Validation and handling disagree about the extension | `shell.php.jpg`, `shell.php%00.jpg`, `shell.php.`, `shell.php::$DATA` (Windows), case `SHELL.PhP` |
| **Content-type trust** | Server trusts the client's `Content-Type` header | `Content-Type: image/png` on a PHP file |
| **Stored XSS** | HTML/SVG served from your origin runs script | `avatar.svg` with `<script>`; `.html` uploads; sniffed content without `nosniff` |
| **Polyglots** | One file valid as two formats | GIFAR (GIF+JAR), JPEG with JS/PHP in EXIF, PDF+HTML |
| **Parser exploits** | The processing library is the target | ImageTragick (CVE-2016-3714), Ghostscript RCEs, libwebp heap overflow (CVE-2023-4863), ffmpeg HLS SSRF/LFI, XXE in DOCX/XLSX/SVG |
| **Path manipulation** | Filename used as a path | `../../app/config.py` (see §3.3) |
| **Resource exhaustion** | Huge files, zip/decompression bombs | 10 GB upload; a PNG claiming 100k×100k pixels |
| **Metadata leaks** | EXIF GPS in user photos | privacy |

#### A safe upload pipeline (§5.2)

```
client -> size limit at the edge (e.g. 10 MB)
       -> store raw bytes in a QUARANTINE bucket under a RANDOM key (no user filename in the path)
       -> async worker in a SANDBOX (no network, seccomp, separate container):
            detect type from MAGIC BYTES (not extension, not Content-Type) against an allowlist
            DECODE + RE-ENCODE (decode image -> re-encode PNG/JPEG), stripping metadata
              (re-encoding destroys polyglots and most payloads)
            malware scan if relevant
       -> store the sanitized object in a SERVING bucket on a SEPARATE origin
            (usercontent.example-cdn.com), Content-Type set by you,
            X-Content-Type-Options: nosniff, Content-Disposition: attachment for non-inline,
            CSP sandbox for HTML/SVG
       -> the DB keeps {id, owner, original_name (display only), sanitized_key, type}
```
**Why a separate origin:** even if an HTML/SVG upload slips through, its script runs on `usercontent...`, not your app's origin, so it can't read your cookies or call your APIs as the user. (This is why Google uses `googleusercontent.com`.)

**Detection:** magic-byte vs extension mismatches; uploads containing `<?php`, `<script`, `<!ENTITY`; worker sandbox violations; web servers executing files from upload directories.

---

### 3.6 Race conditions (README §6)

#### How it works (§6.1)

**One-line idea:** any **check-then-act** on shared state is a bug if other requests can slip between the check and the act.

**Analogy:** three people look in the same bank account, all see $100, and all withdraw $100 "because the balance was enough". The check was true for everyone before anyone acted.

```
thread A: read balance (100) ─┐                     ┌─ write 0, pay 100
thread B: read balance (100) ─┼── all pass check ──┼─ write 0, pay 100
thread C: read balance (100) ─┘                     └─ write 0, pay 100   -> paid 300 from 100
```
**Classic instances:** double spend and withdrawals; coupon/gift-card reuse ("limit overrun"); one-time token reuse (password reset, email verification, MFA codes); "one vote/like/trial per user"; inventory overselling; balance transfers both directions at once; filesystem TOCTOU (`access()` then `open()`, symlink races in `/tmp`).

#### Exploitation technique (§6.2)

Maximize overlap: send N requests that arrive together.
- **Python threads with `threading.Barrier`** are enough when the window is milliseconds (lab 10.3 widens it with a 50 ms fraud check).
- For tight windows: HTTP/1.1 **last-byte synchronization** (send all but the final byte of each request, then flush all final bytes at once), or the **HTTP/2 single-packet attack** (James Kettle, Black Hat 2023) — 20–30 complete requests in one TCP packet, removing network jitter.

#### Vulnerable / patched (§6.3)

```python
# Vulnerable: check and act are separate statements with latency between them
(balance,) = c.execute("SELECT balance FROM wallets WHERE id='alice'").fetchone()
fraud_check()                                      # ~50 ms
if balance >= amount:
    c.execute("UPDATE wallets SET balance = ? WHERE id='alice'", (balance - amount,))
    c.execute("INSERT INTO payouts ...")

# Patched: the database checks the condition and writes in one atomic statement
fraud_check()                                      # slow work OUTSIDE the critical section
c.execute("BEGIN IMMEDIATE")
cur = c.execute("UPDATE wallets SET balance = balance - ? WHERE id='alice' AND balance >= ?", (amount, amount))
if cur.rowcount != 1: c.execute("ROLLBACK"); return 409
c.execute("INSERT INTO payouts (wallet, amount, idem_key) VALUES (?, ?, ?)", ...)
c.execute("COMMIT")
```

**Toolbox for correct concurrency:**

| Technique | When to use it |
|---|---|
| Conditional atomic update (`UPDATE ... WHERE balance >= ?`, check rowcount) | single-row invariants — simplest and best |
| `SELECT ... FOR UPDATE` in a transaction | multi-statement logic on rows you lock (PostgreSQL/MySQL) |
| `SERIALIZABLE` isolation + retry on failure | complex invariants across rows/tables |
| Unique constraints | "at most once" rules (one redemption per coupon, one trial per user) |
| Optimistic concurrency (`version` column) | low-contention updates; retry on conflict |
| Idempotency keys (unique) | client retries and duplicate submissions |
| Distributed lock with **fencing tokens** | cross-service critical sections (plain locks break under GC pauses — Kleppmann's Redlock critique) |
| CHECK constraints (`balance >= 0`) | last-line backstop |

> **Pitfall:** `threading.Lock` or `asyncio.Lock` "fixes" a race in development and fails in production with multiple workers/processes/hosts. Put the invariant **where the shared state lives**.

**Detection:** ledger reconciliation (payouts vs balance deltas); bursts of identical state-changing requests from one session within milliseconds; unique-constraint violations on financial tables.

---

### 3.7 Business logic flaws (README §7)

**One-line idea:** every line of code "works", but the *rules* are wrong or incomplete. Scanners can't find these — they need an understanding of intent.

| Pattern | Example | Fix pattern |
|---|---|---|
| Trusting client-side values | price/discount/total sent from the browser; `{"price": 0.01}` | server computes prices from SKU IDs |
| Negative / extreme numbers | transfer `-1000` (reverses direction), quantity `-1` lowers the total, `2^63` overflow | validate ranges; decimal types; check invariants |
| Workflow skipping | call `/checkout/confirm` without `/checkout/pay`; skip email verification | server-side state machine; each step checks the previous one |
| Replay / reuse | reuse a single-use coupon, refund twice, apply a discount per item *and* per cart | unique constraints, idempotency, explicit "consumed" flags |
| Rounding | transfer 0.005 a thousand times, each rounding in your favour | fixed-point/decimal, consistent rounding, minimums |
| Feature interaction | "free shipping over $50" + return some items keeps free shipping | re-evaluate offers on every state change |
| Multi-tenancy boundaries | invite a user to org A with a role that only exists in org B | scope every identifier by tenant |
| Account recovery | reset token works for any user ID passed in the request | bind tokens to the user server-side |
| Limits per identity | "3 free trials" per email, bypassed with `alice+1@`, `a.lice@gmail.com` | normalize identities; bind to payment instrument/device |

**Methodology:** write the **invariants** down ("sum of ledger entries = 0", "a coupon is redeemed at most once", "an order can't ship unless paid") and turn each into a test, a database constraint where possible, and a monitoring query.

---

### 3.8 ReDoS (README §8)

#### How it works (§8.1)

**One-line idea:** most regex engines (Python `re`, JavaScript, Java, PCRE, .NET) **backtrack** — for some patterns, a non-matching input forces them to try exponentially many ways to split the input.

**Analogy:** a bouncer with a bad checklist who, every time the end fails, goes back and re-tries every earlier combination of guesses. One tricky guest keeps him busy for hours.

```
pattern  ^(a+)+$    input "aaaaaaaaaaaaaaaaaaaaaaaaaaaa!"
(a+)+ can split n a's into groups in 2^(n-1) ways; the trailing "!" makes every split fail -> ~2^n steps
n=30 -> ~10^9 steps -> seconds to minutes of CPU, per request
```
**Dangerous shapes:** nested quantifiers `(a+)+`, `(a*)*`, `(\w+\s?)+`; overlapping alternation `(a|a)+`, `(\w|\d)+`; adjacent overlapping quantifiers `\d+\d+$`; `.*` followed by another `.*` with a failing suffix.

**Real incidents:** Stack Overflow's 2016 outage (a whitespace-trimming regex, `\s+$`-style, on a post with 20,000 spaces); **Cloudflare's global outage on 2 July 2019** (`.*(?:.*=.*)` in a WAF rule); many npm CVEs (`ms`, `moment`, `ua-parser-js`).

#### Vulnerable / patched (§8.2)

```python
# Vulnerable email "validation"
EMAIL = re.compile(r"^([a-zA-Z0-9]+\.?)+@example\.com$")
EMAIL.match("a" * 40 + "!")                        # catastrophic backtracking

# Patched options
EMAIL = re.compile(r"^[a-zA-Z0-9]+(?:\.[a-zA-Z0-9]+)*@example\.com$")  # each char has ONE parse
# + input length limit before matching (len(s) <= 254)
# + a linear-time engine for untrusted patterns/inputs: RE2 (google-re2), Rust regex, Go regexp
# + Python 3.11+: atomic groups (?>...) and possessive quantifiers (a++) forbid backtracking
```
**Why it works:** in the rewritten pattern, every character can be consumed only one way, so failure is detected in **linear time**. RE2-class engines guarantee linear time by construction (they build automata and don't support backreferences).

**Verified while writing this sheet** (Python 3.15): the vulnerable pattern on `"a"*n+"!"` takes 0.014 s at n=18, 0.052 s at n=20, 0.204 s at n=22, 0.859 s at n=24 — doubling with each 2 extra characters. The patched pattern matches 100,000 characters in about 0.002 s.

**Detection:** CPU spikes on specific endpoints with long inputs; request timeouts; static analyzers (`regexploit`, `safe-regex`, CodeQL's ReDoS queries) in CI.

Note: ReDoS doesn't stop **other** algorithmic-complexity DoS (hash flooding, XML bombs).

---

### 3.9 Putting it together: "import from URL" (README §9)

A product spec: "Users paste a URL to a ZIP of images; we download it, extract it, generate thumbnails, add them to their album." Every stage in this one feature is a different attack from this module:

```
 URL -> [fetch] -> zip -> [extract] -> files -> [thumbnail via ImageMagick] -> album (DB + storage)
        SSRF          zip slip, bombs       parser RCE, polyglots,        race: album quota check,
        (metadata,    symlinks              SVG XSS, EXIF leaks           IDOR on album_id
        internal)
```

| Stage | Threat | Control |
|---|---|---|
| fetch | SSRF to IMDS/internal, huge downloads, slowloris | egress proxy + vet/pin/no-redirects, size and time caps, IMDSv2 |
| extract | zip slip, symlinks, bombs | validate all entries, containment, streaming limits, private temp dir |
| thumbnail | ImageMagick/Ghostscript RCE, SVG external refs, decompression bombs | sandbox worker (no network, seccomp, read-only FS), `policy.xml` allowing only PNG/JPEG/WebP, pixel limits, libvips |
| store | stored XSS (SVG/HTML), path tricks | re-encode, random keys, serve from user-content origin with nosniff |
| album | quota race, IDOR | atomic quota update, authorization on `album_id` (Module 09) |

---

## 4. Labs, with full answers

Run all four: `make test-labs M=10` from the repo root (on the Mac, in the `lab` VM or in the container). Each lab follows the same pattern: the exploit must **succeed against `vulnerable/` and fail against `patched/`**, and `test.sh` also runs a functional check that the patched version still works normally. All labs bind to `127.0.0.1`.

> **Verified on this Mac (Dec 2026).** I ran each lab's `bash test.sh` directly from its folder. **All four print `PASS`.** The real output is quoted below.

### Lab 10.1: SSRF to cloud metadata, past a naive blocklist

[LAB.md](../modules/10-server-side/labs/ssrf-metadata/LAB.md) · [SOLUTION.md](../modules/10-server-side/labs/ssrf-metadata/SOLUTION.md) · ★★★☆☆ · 60–90 min · ports 19101 (app), 19102 (fake metadata), 19103 (attacker redirector) · folder `modules/10-server-side/labs/ssrf-metadata`

**Goal:** `GET /fetch?url=` fetches a URL server-side. It blocks a few hostnames **as strings**. A fake metadata service (IMDS) on `127.0.0.1:19102` plays `http://169.254.169.254` and hands out fake IAM credentials. Steal them five ways, then patch.

**The lab network** (`support/labdns.py` monkey-patches `socket.getaddrinfo` so both apps share a "resolver"): `attacker.lab` → `127.0.0.1` (read as "a public host the attacker owns"), `partner.lab` → `127.0.0.1` (read as "an allowlisted partner whose DNS now points inside your network" — a dangling record or takeover).

**The bug** (`vulnerable/server.py` lines 23, 44, 47):
```python
BLOCKLIST = {"localhost", "127.0.0.1", "0.0.0.0", "169.254.169.254", "metadata.google.internal", "::1"}
host = (urlsplit(url).hostname or "").lower()
if host in BLOCKLIST:                               # BUG: string blocklist
    return self.send(403, f"blocked host {host}")
with urllib.request.urlopen(url, timeout=5) as r:   # BUG: resolves itself + follows redirects
```

**The attack, step by step** (from `exploit/exploit.py`, which only ever talks to the app's own `/fetch`):
1. **Control:** `http://127.0.0.1:19102/latest/...` → `403 blocked host 127.0.0.1` (the blocklist exists).
2. **`127.1` shorthand** → credentials. The resolver turns `127.1` into `127.0.0.1`, but the string `"127.1"` isn't in the set.
3. **Decimal `2130706433`** and **hex `0x7f000001`** → credentials. Same address, different spelling.
4. **Open redirect:** `http://attacker.lab:19103/r`. The attacker's server answers `302 Location: http://127.0.0.1:19102/latest/meta-data/iam/security-credentials/app-role`. The blocklist saw only `attacker.lab`; `urlopen` follows the 302 without re-checking.
5. **Internal DNS:** `http://partner.lab:19102/...`. No IP, no suspicious word — DNS decides where it goes, so no string check can stop it.
6. A sixth payload (`http://partner.lab/...` on port 80) exists only to exercise the patched server's resolved-address check; it fails here because nothing listens on 127.0.0.1:80.

The stolen credentials JSON (`SecretAccessKey` is the success marker):
```
{ "Code": "Success", "AccessKeyId": "ASIAFAKEKEYFORLAB0001",
  "SecretAccessKey": "lab/SECRET/do-not-use-0123456789abcdef",
  "Token": "FwoGZXIvYXdzE...lab", "Expiration": "2099-01-01T00:00:00Z" }
```

**The fix** (`patched/server.py`) is the six-layer `vet()` from §3.2. Each payload is stopped by a different layer, in the order `vet()` applies them — scheme, userinfo, allowlist, port, then resolve-and-check. The heart is `is_public()` (lines 43–47): it maps IPv4-mapped IPv6 back to IPv4, then rejects private, loopback, link-local, multicast, reserved, unspecified and CGNAT. Verified: `127.0.0.1`, `169.254.169.254`, `10.0.0.5`, `100.64.1.1`, `::1`, `::ffff:127.0.0.1`, `::ffff:169.254.169.254` are all `public=False`; `8.8.8.8` and `93.184.216.34` are `True`.

**IMDSv2 step (LAB step 5):** restart the fake IMDS with `--imdsv2` and attack `vulnerable/` again. Now every payload gets `502 ... HTTP Error 401: Unauthorized`. The SSRF still *reaches* the metadata service (we get its 401, not the app's 403), but v2 requires a token obtained with a `PUT` plus a custom header, which a GET-only SSRF can't send. **Lesson:** IMDSv2 is an infrastructure layer, not an app fix — the app can still reach every other internal service.

**What the fix doesn't cover:** SSRF through other fetchers (renderers, XML, image libs, headless browsers); blind SSRF port-scanning against allowlisted hosts; allowlisted hosts that are open proxies or compromised; exotic ranges like NAT64 `64:ff9b::/96`. Production needs the network layer too (egress proxy, IMDSv2 hop limit 1, least-privilege roles).

**What test.sh checks:** it starts the IMDS (v1 mode) and redirector itself, runs the exploit against `vulnerable/` (must exit 0 = SUCCEEDED) then `patched/` (must exit 1 = FAILED). Real output:
```
== exploit vs vulnerable ==
[+] 127.1 shorthand ... -> 200 {
[+] decimal IP / hex IP / open redirect / hostname resolving internally -> 200 {
EXPLOIT SUCCEEDED: IAM credentials leaked via 127.1 shorthand, decimal IP, hex IP, open redirect on attacker host, hostname resolving internally
== exploit vs patched ==
[-] ... -> 403 blocked: host '127.1' not on allowlist
[-] hostname resolving internally -> 403 blocked: port 19102 not allowed
[-] allowlisted host, internal DNS -> 403 blocked: partner.lab resolves to non-public address(es) ['127.0.0.1']
EXPLOIT FAILED
PASS
```
**Common mistakes:** leaving your hand-started IMDS/redirector (especially in `--imdsv2` mode) holding 19102/19103 when `test.sh` runs; forgetting to URL-encode the inner URL (`curl -G ... --data-urlencode`).

### Lab 10.2: Path traversal / LFI → realpath containment

[LAB.md](../modules/10-server-side/labs/path-traversal/LAB.md) · [SOLUTION.md](../modules/10-server-side/labs/path-traversal/SOLUTION.md) · ★☆☆☆☆ · 30–45 min · port 19104 · folder `modules/10-server-side/labs/path-traversal`

**Goal:** `GET /download?file=<name>` serves files from `data/public/`. It "sanitizes" by removing `../` once, then `os.path.join(BASE, name)`. Read `data/secret/flag.txt` and `/etc/passwd`, then patch.

**Layout:** `data/public/report.txt` is the only file that should be served; `data/secret/flag.txt` is one `..` away.

**The bug** (`vulnerable/server.py` lines 22–24):
```python
def resolve(name):
    name = name.replace("../", "")          # BUG: non-recursive "sanitizer"
    return os.path.join(BASE, name)         # BUG: no containment; absolute paths win
```
Two mistakes: (1) `replace` runs **once** and doesn't rescan what it produced, so `....//` → `../` *after* removal; (2) `os.path.join(BASE, "/etc/passwd")` returns `/etc/passwd` — an absolute second argument **throws away the base**.

**The attack, step by step:**
1. `../secret/flag.txt` → `404`. The filter strips it to `secret/flag.txt`, which doesn't exist under `public/`.
2. `....//secret/flag.txt` → **flag**. Characters `. . . . / /`: the filter finds `../` in the middle (chars 3–5) and deletes it; the leftover outer `..` and `/` close up into a fresh `../`. Server opens `data/public/../secret/flag.txt`, the OS resolves the `..`.
3. `..././secret/flag.txt` → **flag**. Same trick (`. . . / . /` → delete the first `../`, leftovers form `../`).
4. The flag's absolute path, and `/etc/passwd` → **read**. `join` discards BASE.
5. `"....//" * 15 + "etc/passwd"` → **read**. Over-shooting with extra `..` is harmless because `/..` is still `/`.

The flag is `FLAG{dot_dot_slash_escapes_the_sandbox}`. Success = response contains `FLAG{` or `root:`.

**The fix** (`patched/server.py` lines 22–28): the `realpath` + `commonpath` function from §3.3, with the filter **gone entirely** (there's nothing to bypass when you check the canonical result). It also rejects empty names, NUL bytes, absolute paths and leading `\`/`/`, and serves only regular files. Every failure returns the same `404`, so there's no oracle telling an attacker which files exist. BASE itself is computed with `realpath` so both sides of `commonpath` are canonical.

**What the fix doesn't cover:** TOCTOU (symlink races inside BASE → use `openat2(RESOLVE_BENEATH)` on Linux, or don't let users write there); Windows shapes (`C:`, `\\host\share`, `file.txt::$DATA`, `CON`/`NUL`); sensitive files you accidentally put *inside* BASE. Best design: opaque IDs mapped to files in a DB.

**What test.sh checks:** exploit vs vulnerable (exit 0), exploit vs patched (exit 1), and a functional `--legit` check that `report.txt` still downloads (exit 0). Real output (on this Mac, `/etc/passwd` starts with macOS's `##` comment lines, which still counts as a successful read):
```
== exploit vs vulnerable ==
[-] ../secret/flag.txt                      -> 404 not found
[+] ....//secret/flag.txt                   -> 200 FLAG{dot_dot_slash_escapes_the_sandbox}
[+] ..././secret/flag.txt                   -> 200 FLAG{dot_dot_slash_escapes_the_sandbox}
[+] /Users/.../module                       -> 200 FLAG{dot_dot_slash_escapes_the_sandbox}
[+] /etc/passwd                             -> 200 ##
[+] ....//....//...//etc/passwd             -> 200 ##
EXPLOIT SUCCEEDED (5 payloads escaped the base directory)
== exploit vs patched ==  (all -> 404)   EXPLOIT FAILED
== functional check vs patched ==  report.txt -> 200 Quarterly report: revenue up 4%.
PASS: exploit succeeds on vulnerable, fails on patched
```
**Common mistakes:** a patch with `full.startswith(BASE)` passes this test (it has no `public-backup` sibling case) but is still wrong; not canonicalizing BASE breaks `report.txt` on macOS (`/private/var` vs `/var`).

### Lab 10.3: Race condition — double spend with threads

[LAB.md](../modules/10-server-side/labs/race-double-spend/LAB.md) · [SOLUTION.md](../modules/10-server-side/labs/race-double-spend/SOLUTION.md) · ★★☆☆☆ · 45–60 min · port 19105 · folder `modules/10-server-side/labs/race-double-spend`

**Goal:** Alice's wallet holds 100. `POST /withdraw amount=100` reads the balance, runs a ~50 ms fraud check, then writes `balance_read - amount`. Fire 25 withdrawals at once and withdraw far more than 100. Then fix with an atomic conditional update plus idempotency keys. (The server keeps its SQLite DB in a fresh `/tmp/race-lab-*` dir and deletes it on exit — **restart the server to reset to 100**.)

**The bug** (`vulnerable/server.py` lines 50–55): a textbook check-then-act.
```python
(balance,) = c.execute("SELECT balance FROM wallets WHERE id='alice'").fetchone()   # check
fraud_check()                                                                        # ~50 ms
if balance < amount: return 409, ...
c.execute("UPDATE wallets SET balance = ? WHERE id='alice'", (balance - amount,))    # act (stale!)
c.execute("INSERT INTO payouts (wallet, amount) VALUES ('alice', ?)", (amount,))
```
Every request that reads during the 50 ms window sees `100`, passes, and pays out.

**The attack** (`exploit/exploit.py`): 25 threads each build their request, then block on `threading.Barrier(25)`; the 25th arrival releases all at once, so all land inside each other's window. Real attackers use HTTP/1.1 last-byte sync or the HTTP/2 single-packet attack instead.

**The sneaky point (LAB step 2):** after the attack the **balance is 0**, which looks fine — every request wrote the same stale `100 - 100 = 0`. The **`payouts` ledger** is the evidence: `withdrawn: 2500, count: 25`. Many race bugs are invisible in "current state" and only show in append-only records. A subtler run (two withdrawals of 60 from 100) leaves balance 40 — a **lost update**: 120 left but the books say 60.

**The fix** (`patched/server.py` lines 47–70), explained:
1. `UPDATE ... SET balance = balance - ? WHERE id='alice' AND balance >= ?` — the DB reads the current balance, checks the condition and writes, all in one statement under its write lock. `rowcount` is 1 (done) or 0 (insufficient funds → 409). No stale Python variable.
2. `BEGIN IMMEDIATE` — SQLite takes the write lock at the start, so concurrent withdrawals **queue** instead of interleaving. The UPDATE and the payout INSERT are in the **same transaction**, so balance and ledger can never diverge.
3. `fraud_check()` moved **before** the transaction — slow work stays out of the critical section (throughput), and it's safe because the DB re-checks atomically afterward.
4. Idempotency key looked up **inside** the same transaction + `UNIQUE` on `idem_key` — retries return the original result (`replayed: true`) instead of paying twice.
5. Rollback on any `sqlite3.Error` → 503 (fail closed, no partial payout).
6. The schema already has `CHECK (balance >= 0)` as a backstop — note it did **not** save the vulnerable version, because the stale write `100 - 100 = 0` never went negative.

A `threading.Lock` would also pass this lab but only serializes **one process** — run two server processes on the same DB and the race is back.

**What the fix doesn't cover:** invariants across several rows/tables (need one transaction, `SELECT ... FOR UPDATE`, or SERIALIZABLE + retry); cross-service money movement (sagas/outbox with idempotent consumers); "at most once" rules (need unique constraints); the idempotency key isn't scoped to a user or the request body here.

**What test.sh checks:** exploit vs vulnerable (exit 0), vs patched (exit 1), functional `--legit` (exit 0). The SOLUTION runs it 3× first because race tests must be reliable, not lucky. Real output:
```
== exploit vs vulnerable ==
[*] 25 concurrent withdrawals of 100: 25 succeeded, statuses=[200]
[*] after:  {'balance': 0, 'withdrawn': 2500, 'count': 25}  (this run: paid 2500, ledger +2500)
EXPLOIT SUCCEEDED: withdrew 2500 from a balance of 100
== exploit vs patched ==
[*] 25 concurrent withdrawals of 100: 1 succeeded, statuses=[200, 409]
[*] after:  {'balance': 0, 'withdrawn': 100, 'count': 1}
EXPLOIT FAILED: this run withdrew 100, no more than the starting balance of 100
== functional check vs patched ==
legit: statuses=[200, 200] state={'balance': 70, 'withdrawn': 30, 'count': 1}
PASS: exploit succeeds on vulnerable, fails on patched
```
The exploit measures only **this run's** own 200s, not cumulative `withdrawn` — otherwise a second run against an already-drained patched server (balance 0) would falsely "succeed" on old ledger rows.

**Common mistakes:** a bare `wait` after `curl ... &` also waits for the never-exiting background server (use a `( ... ; wait )` subshell); a `threading.Lock` patch "passing" (not a real fix); `kill -9` skips the temp-dir cleanup.

### Lab 10.4: Zip slip — extraction outside the destination

[LAB.md](../modules/10-server-side/labs/zip-slip/LAB.md) · [SOLUTION.md](../modules/10-server-side/labs/zip-slip/SOLUTION.md) · ★☆☆☆☆ · 30 min · no server (the test imports `extract()` directly) · folder `modules/10-server-side/labs/zip-slip`

**Goal:** `vulnerable/extract.py` extracts ZIPs with a hand-rolled loop and restores symlink entries as real symlinks. Build archives whose entries write **outside** `dest` three ways, then write a safe extractor.

**The bug** (`vulnerable/extract.py` lines 24, 29–30, 34):
```python
target = os.path.join(dest, info.filename)          # BUG: no containment check
...
if stat.S_ISLNK(info.external_attr >> 16):          # BUG: symlink target unchecked
    os.symlink(zf.read(info).decode(), target)
...
    out.write(src.read())                           # BUG: unbounded size too
```
ZIP entry names are just bytes in the archive (the central directory) — `../`, `/abs`, `C:\` are all legal. Python's own `zipfile.extractall` sanitizes names; the bug is re-implementing extraction.

**The attack** (`exploit/exploit.py`), two archives:
1. `upload.zip`: `readme.txt` (innocent), `../../pwned_relative.txt` (walks up out of `dest`), and an absolute `/tmp/.../pwned_absolute.txt` (join discards `dest`).
2. `symlink.zip`, the **two-step** (each name harmless alone): entry 1 is `link` with mode bits `0o120777 << 16` (`S_IFLNK`), whose content is the target directory, so the vulnerable loop creates `dest/link -> /…/outside`; entry 2 is `link/pwned_symlink.txt`, which as text is "inside" `dest`, but `open()` follows the link and writes to `outside/`. A `..` check on names passes both.

Success = a file exists outside `dest` (checked on the filesystem, regardless of what `extract()` returned).

**The fix** (`patched/extract.py`), explained:
1. **Name pre-checks** (`_safe_target`): reject empty, NUL, backslash, leading `/`, drive letter (`C:`).
2. **`realpath` + `commonpath`** containment, exactly as lab 10.2; `dest` canonicalized first.
3. **Two passes — plan, then write:** all entries validated before any byte hits disk, so a hostile archive is rejected **atomically** (not even the innocent `readme.txt` is written).
4. **Symlink entries refused** outright (`S_ISLNK(info.external_attr >> 16)`) — never calls `os.symlink`, closing the two-step.
5. **Limits** on entry count (1000), per-file (10 MiB), total (50 MiB), counted on **decompressed** bytes in 64 KiB chunks — the header's declared size can lie (zip bomb).
6. **`open(target, "xb")`** fails if the file exists (no overwrite).
7. **Roll back on failure:** a size limit can only trip mid-write, so on any exception every file this call created (including the truncated one) is deleted; `dest` is left empty.

**What the fix doesn't cover:** what the *content* does (a contained `.py`/`.htaccess`/`.php` in an importable/served dir is still dangerous); concurrency (another process planting a symlink between validation and write); leftover empty directories; other formats (`tar` adds hard links, device files, setuid bits — use `tarfile` with `filter="data"`). Simplest real fix: `zipfile.extractall()` plus your own size limits.

**What test.sh checks:** exploit vs vulnerable (escapes, exit 0), vs patched (refused, exit 1), functional `--legit` (a normal `docs/readme.txt` + `img/logo.svg` archive extracts, exit 0). Real output (this Mac uses `/var/folders/.../zipslip-*` for temp):
```
== exploit vs vulnerable ==
[*] extract() returned normally  (x2)
[+] file written outside destination: .../app/pwned_relative.txt
[+] file written outside destination: .../pwned_absolute.txt
[+] file written outside destination: .../outside/pwned_symlink.txt
EXPLOIT SUCCEEDED
== exploit vs patched ==
[*] extract() refused the archive: UnsafeArchive: entry '../../pwned_relative.txt' escapes destination
[*] extract() refused the archive: UnsafeArchive: symlink entry 'link' refused
EXPLOIT FAILED
== functional check vs patched ==  legit archive extracted: True
PASS
```
**Common mistakes:** running `exploit.py` with no `vulnerable`/`patched` argument (IndexError); a `startswith(dest)` patch passing (no sibling-dir case in the test); validating inside the write loop (writes `readme.txt` before rejecting); writing a symlink entry as a plain file "passes" but isn't a fix.

### Project 10 (portfolio): `safefetch` + `egressd`

[project.md](../modules/10-server-side/project.md). Build two things: (1) a drop-in Python library `safefetch.get(url, *, allow_hosts=..., max_bytes=..., timeout=..., max_redirects=0)` that makes safe fetching the default (parse once, http/https only, no userinfo, resolve once and deny any non-public address from the full IANA special-purpose registry including IPv4-mapped/NAT64 `64:ff9b::/96`/CGNAT/ULA/link-local/multicast/reserved, pin the connection for HTTP and HTTPS, redirects off by default, streaming size/time/decompression limits, structured audit log); and (2) a small egress proxy `egressd` (HTTP CONNECT + plain forward proxy) enforcing the same policy with per-client host allowlists, Prometheus metrics, deny-by-default config with hot reload. Plus a **bypass test suite** (encoded IPs, rebinding resolver, redirect chains, IPv6/IPv4-mapped targets, parser-differential URLs, huge/slow responses) run against naive urllib (fails open), `safefetch`, and `egressd`. Great versions add a CI-generated bypass matrix and an injectable resolver for tests.

Interview pitch: *"I built an outbound request layer that resolves once, vets every address, pins the connection and refuses redirects, plus an egress proxy that enforces the same policy for everything else, with a CI bypass matrix covering encodings, rebinding and parser differentials."*

---

## 5. Commands to remember

| Command | What it does | Where to run it |
|---|---|---|
| `make test-labs M=10` | Run all four Module 10 lab tests | Repo root (Mac, `lab` VM or container) |
| `bash test.sh` | Run one lab's test from its folder | any lab folder |
| `curl -s -G localhost:PORT/fetch --data-urlencode "url=..."` | Safely pass a URL (with `&`/`#`) as a query param | any terminal |
| `curl -s -G localhost:19104/download --data-urlencode "file=..."` | Test the path-traversal server with awkward filenames | path-traversal lab |
| `( for i in $(seq 10); do curl ... & done; wait )` | Fire parallel requests without hanging on the background server | race lab |
| `python3 exploit/exploit.py ...` / `... --legit` | Run a lab's exploit / its functional check | any lab folder |
| `python3 -c 'import socket; print(socket.getaddrinfo("127.1",80)[0][4][0])'` | See what the resolver turns a spelling into | any terminal |
| `python3 -c 'import os; print(os.path.join("/b","/etc/passwd"))'` | Prove `join` discards the base on absolute input | any terminal |
| `TOK=$(curl -s -X PUT host:port/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 21600')` | Get an IMDSv2 token (what a legit in-instance process does) | metadata-aware host |
| `ps aux \| grep server.py` ; `kill $PID` | Find and stop a stray lab server (`Address already in use`) | any terminal |

---

## 6. Defense in depth

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| Parse-once + hostname allowlist for outbound fetches | App | Most SSRF; parser-differential tricks | Allowlisted hosts that are compromised or resolve internally |
| Resolve-then-check all IPs + connect to pinned IP | App | IP-encoding tricks, internal DNS, DNS rebinding | Fetchers inside other libraries (renderers, XML) |
| Disable redirects (or re-vet each hop) | App | Redirect-based SSRF bypass | — |
| Egress proxy with address policy | Platform | SSRF from any component that honours the proxy, plus central logging | Components that bypass the proxy (raw sockets) unless the network enforces it |
| IMDSv2 (`HttpTokens=required`, hop limit 1) | Cloud | Credential theft via GET-only SSRF; container hops | Full-request-control SSRF on the host itself |
| Least-privilege instance/workload roles | Cloud IAM | Blast radius of stolen credentials | The theft itself |
| `realpath` + `commonpath` / `openat2(RESOLVE_BENEATH)` | App / OS | Path traversal, symlink escapes | Logic that intentionally serves sensitive files |
| Opaque file IDs instead of paths | Design | Traversal entirely | — |
| Validated, bounded archive extraction | App | Zip slip, symlink escapes, zip bombs | Malicious content in legitimate files |
| Upload pipeline: magic bytes, re-encode, sandbox, separate origin, nosniff | App + infra | Webshells, polyglots, stored XSS, most parser exploits | 0-days in the decoder (sandbox limits impact) |
| Atomic conditional updates, unique constraints, idempotency keys | Database | Races, double spend, limit overruns, retries | Cross-service invariants (need sagas/outbox) |
| Invariant tests + reconciliation monitoring | SDLC / ops | Business-logic regressions; detects what slips through | Unknown invariants |
| Linear-time regex engines, unambiguous patterns, input length caps | App | ReDoS | Other complexity DoS (hash flooding, XML bombs) |
| Read-only filesystem, non-root, seccomp for workers | OS / container | Post-exploitation of upload/parser bugs | Data the worker legitimately accesses |

---

## 7. Common mistakes

1. **Blocklisting `127.0.0.1` and `169.254.169.254` as strings** and calling SSRF fixed.
2. **Validating the hostname, then letting the HTTP library resolve it again** (DNS rebinding) or follow redirects.
3. **Using `startswith` for path containment**, or `normpath` instead of `realpath` (symlinks).
4. **Forgetting that `os.path.join` / `Path /` drop the base on absolute input.**
5. **Re-implementing archive extraction** (or using `tarfile.extractall()` without `filter="data"` on older Pythons).
6. **Trusting `Content-Type` or the extension** of uploads; serving uploads from the main origin.
7. **Running ImageMagick/Ghostscript/ffmpeg on untrusted input in the web process**, with network access.
8. **Fixing races with in-process locks** in multi-worker deployments.
9. **Read-check-write in application code** for balances, quotas and coupons instead of one conditional statement.
10. **Trusting client-computed prices, totals or step order.**
11. **Writing regexes with nested quantifiers** for untrusted input, without length limits.
12. **IMDSv1 still enabled "because some old agent needs it".**
13. **Over-privileged instance roles**, which turn a read-only SSRF into a data breach.

---

## 8. Interview questions, with short answers

**1. What is SSRF and why is it so damaging in the cloud?**
The attacker makes your server send requests to destinations they choose, borrowing its network position and identity. In the cloud every instance can reach the link-local metadata service, which hands out temporary credentials for the instance's IAM role. A single GET-able SSRF on IMDSv1 yields cloud credentials usable from anywhere (Capital One 2019). SSRF also reaches internal services that trust network location (admin panels, Kubernetes, Redis, Consul) and can pivot further.

**2. Why does a blocklist of `127.0.0.1` / `169.254.169.254` fail? Four bypasses.**
It checks a string while the resolver decides the destination. Bypasses: encodings `inet_aton` accepts (`127.1`, `2130706433`, `0x7f000001`, `0177.0.0.1`); IPv6 forms (`[::1]`, `[::ffff:127.0.0.1]`, `[::ffff:a9fe:a9fe]`); `0.0.0.0`; names resolving internally (`localtest.me`, `*.nip.io`, the attacker's own A record); redirects; DNS rebinding; parser differentials (`http://evil\@good/`). Fix: resolve, check every resolved address, connect to that exact address.

**3. Explain DNS rebinding and how to defend an SSRF filter.**
The attacker controls a domain with TTL 0: the validation lookup returns a public IP (passes), the HTTP library's second lookup returns `127.0.0.1`/`169.254.169.254`. It's a TOCTOU between two resolutions. Defense: resolve once, validate all addresses, and connect to the validated IP (set `Host` and TLS SNI to the hostname) so there's no second lookup — or route through an egress proxy that does this.

**4. What does IMDSv2 change, and its limits?**
It requires a session token from `PUT /latest/api/token` with a TTL header, sent as `X-aws-ec2-metadata-token` on each GET. Most SSRF can only send header-less GETs, so they fail. The PUT response TTL equals `HttpPutResponseHopLimit` (set to 1) so the token can't cross extra network hops (container bridges, reverse proxies); requests with `X-Forwarded-For` are rejected. Limit: an attacker with full request control (RCE, fully controllable HTTP client) can still do the dance — so also use least-privilege roles, network policy, and workload identity.

**5. Design a service that must fetch arbitrary user URLs (link previews).**
A separate worker service with no valuable credentials and a minimal IAM role, in an isolated subnet. All outbound traffic through an egress proxy that resolves, denies private/link-local/loopback/CGNAT/ULA, enforces ports 80/443, logs. In the worker: parse once; http(s) only; no userinfo; resolve, check, pin; no redirects (or re-vet each hop, capped); size/time caps; no `file://`/`gopher://`. Disable IMDS or require v2 with hop limit 1. Rate-limit per user, cache, treat responses as untrusted.

**6. How do you safely serve user-requested files from a directory?**
Best: don't accept paths — use opaque IDs mapped server-side to storage keys. If you must: reject empty/absolute/NUL/backslash names; join to base; canonicalize with `realpath` (resolving `..` and symlinks); require `commonpath([base, full]) == base`; require a regular file; open read-only. On Linux `openat2` with `RESOLVE_BENEATH` removes the TOCTOU window. Never use `startswith`; remember `os.path.join` discards the base on absolute input.

**7. What is zip slip and how should extraction be written?**
Archive entries carry arbitrary names; code that writes each to `join(dest, name)` lets `../../.ssh/authorized_keys` or `/etc/cron.d/x` escape, and tar symlink entries enable two-step escapes. Correct extraction validates every entry before writing anything: canonicalize, check containment, refuse symlinks/hard links/special files, enforce entry and byte limits while streaming, extract into a fresh private directory, don't overwrite. In Python use `zipfile.extractall` and `tarfile.extractall(filter="data")`.

**8. Design a secure file upload for profile pictures.**
Edge size limit; store the raw upload in quarantine under a random key; detect type by magic bytes against an allowlist (PNG/JPEG/WebP); decode and re-encode in a sandboxed worker (no network, seccomp, memory and pixel limits, libvips with a restrictive policy), stripping EXIF; store under a random key and serve from a separate cookieless origin with a server-set `Content-Type`, `X-Content-Type-Options: nosniff`, and cache headers. Never use the client's filename in paths. Disallow SVG or sanitize and serve with `Content-Security-Policy: sandbox`. Authorize who can replace whose avatar.

**9. Exploit and fix a double-spend race.**
Exploit: the endpoint reads the balance, does slow work, then writes `old - amount`; fire many identical requests simultaneously (barrier threads, or HTTP/2 single-packet) so all read the same balance before any write lands. Fix: make check-and-act one atomic DB operation, `UPDATE accounts SET balance = balance - :a WHERE id = :id AND balance >= :a`, check the row count, record the payout in the same transaction; add `CHECK (balance >= 0)` and idempotency keys; keep slow calls out of the transaction; don't rely on in-process locks.

**10. What is a business-logic vulnerability? Three examples and how to catch them.**
A flaw in the rules, not the mechanics: everything runs "correctly" but enforces the wrong policy. Examples: trusting a client-sent price; negative quantities/transfers reversing money flow; skipping workflow steps (confirm without pay); reusing single-use coupons; offers staying applied after partial returns. Catch by writing invariants, threat-modeling each flow (abuse cases), encoding invariants as tests and DB constraints, server-side state machines, reconciliation/anomaly monitoring, and domain-aware reviewers. Scanners rarely find them.

**11. What causes ReDoS and how do you prevent it?**
Backtracking engines try alternative matches on failure; nested/overlapping quantifiers like `(a+)+$` or `(\w|\d)+$` cause exponential backtracking on a crafted non-match, burning CPU per request. Prevention: unambiguous patterns (each char matches one way), cap input length before matching, use linear-time engines (RE2, Rust `regex`, Go `regexp`) for untrusted input, atomic groups/possessive quantifiers (Python 3.11+), engine timeouts (.NET), and ReDoS scanners in CI.

**12. An app converts uploaded DOCX to PDF with LibreOffice. What could go wrong?**
DOCX is ZIP + XML: XXE in the XML parts (file read, SSRF), zip slip/bombs in naive pre-processing, external resource references (linked images/OLE pointing at internal URLs → SSRF from the converter). LibreOffice has had macro and path CVEs. Run the converter in a sandbox with no network, no secrets, a read-only filesystem, resource limits and timeouts, macros disabled, non-root; treat output as untrusted; keep it patched.

**13. Why is "check the URL's hostname against an allowlist" alone insufficient?**
An allowlisted hostname can resolve to an internal address (misconfig, dangling record, takeover, or a partner pointing at a private IP), can redirect, can be rebound between check and use, and may be parsed differently by validator and HTTP client. Combine the allowlist with resolve-and-check-every-IP, pinning, no redirects, and an egress proxy. Lab 10.1's `partner.lab` (allowlisted but resolving to loopback) shows exactly this.

**14. How would you find race conditions in a code review?**
Look for read-then-write on shared state: `SELECT` then `UPDATE` using the selected value; "check exists, then insert"; balances, counters, quotas, coupons, one-time tokens; `os.path.exists` then `open`; caches used for authorization. Check transaction boundaries and isolation levels, whether uniqueness is enforced by constraints, and whether external calls sit inside critical sections. Then test with concurrency: parallel requests with a barrier, or Burp's single-packet "send group in parallel".

---

## 9. If you remember nothing else

1. **The server is a confused deputy.** It has network reach, credentials, files, threads and CPU; an attacker who shapes its instructions borrows all of it.
2. **SSRF: check the resolved address, not the string.** Parse once, allowlist, resolve-and-check every IP, **pin** the connection, no redirects. Add an egress proxy, IMDSv2 (hop limit 1) and least-privilege roles.
3. **Blocklists of IPs and hostnames always leak** — endless encodings, internal DNS, redirects, rebinding, parser differentials. Use a closed allowlist and decide on the resolved address.
4. **Path traversal and zip slip: canonicalize, then contain.** `realpath` (not `normpath`) + `commonpath` (not `startswith`). Reject absolute names. Best of all: opaque IDs, no user paths.
5. **Validate archives fully before writing any file**, refuse symlinks, and enforce size limits on *decompressed* bytes — declared sizes lie.
6. **Uploads: trust magic bytes, re-encode, sandbox, and serve from a separate origin** with `nosniff`. Never trust the extension or `Content-Type`.
7. **Races: put the invariant where the shared state lives.** One atomic conditional `UPDATE ... WHERE balance >= ?` beats read-check-write; add idempotency keys and unique constraints. In-process locks don't survive multiple workers.
8. **The current state can look fine while the ledger is wrong.** Reconcile append-only records to detect races.
9. **Business-logic flaws need written invariants and domain-aware review**, not scanners.
10. **ReDoS: unambiguous patterns, input length caps, and linear-time engines (RE2) for untrusted input.**
11. **Only exploit systems you own or are authorized to test.** Pull a harmless banner, not real credentials; move the smallest amount on test accounts; use a benign marker, not a webshell. Unauthorized access is a crime (CFAA, Computer Misuse Act).

---

**Further reading** (from the README): OWASP SSRF Prevention, File Upload, and Path Traversal cheat sheets; Orange Tsai, "A New Era of SSRF" (Black Hat USA 2017); AWS IMDSv2 launch post (2019) and the EC2 IMDS user guide; Capital One 2019 breach analyses; [Stripe Smokescreen](https://github.com/stripe/smokescreen); Snyk "Zip Slip" (2018), PEP 706 (tarfile filters), CVE-2007-4559; James Kettle, "Smashing the state machine" (Black Hat USA 2023); Martin Kleppmann, "How to do distributed locking" (fencing tokens, 2016); Davis et al., "ReDoS in Practice" (ESEC/FSE 2018), Russ Cox, "Regular Expression Matching Can Be Simple And Fast" (2007); Cloudflare 2 July 2019 outage and Stack Exchange 20 July 2016 outage postmortems; the `openat2(2)` man page.
