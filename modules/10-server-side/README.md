# Module 10 — Server-Side Attacks

> Your server is a privileged network citizen. It sits inside the VPC, it can reach the cloud metadata service, it holds IAM credentials, it reads files from disk, and it handles many requests at once. Server-side attacks turn those privileges against you. With SSRF, the attacker borrows your server's network position. With path traversal and zip slip, its filesystem access. With race conditions, its concurrency. With business-logic flaws, its own rules. With ReDoS, its CPU. None of these are exotic. Capital One's 2019 breach was SSRF to the metadata service, and double-spend races show up in bug bounty programs every week. This module explains the mechanisms precisely and shows defenses that hold up: resolve-then-pin, egress proxies, IMDSv2, canonical-path containment, and atomic database operations.

## Learning objectives
- **Explain** SSRF and its targets (cloud metadata, internal admin services, localhost-only daemons, other protocols), and why blocklists fail.
- **Exploit** SSRF with IP-encoding tricks, redirects and DNS, and **explain** DNS rebinding.
- **Design** a robust outbound-request layer: parse once, allowlist, resolve-then-check every address, connect to the pinned IP, no redirects, plus an egress proxy and IMDSv2.
- **Exploit** and **patch** path traversal/LFI and zip slip with canonicalization and containment.
- **Identify** file upload attack vectors (content-type confusion, polyglots, parser exploits, stored XSS, path tricks) and design a safe upload pipeline.
- **Exploit** a race condition (double spend) with concurrent requests, and **patch** it with atomic database operations and idempotency.
- **Recognize** business-logic flaws and **design** tests for them.
- **Explain** ReDoS (catastrophic backtracking) and fix vulnerable regexes.

## Prerequisites
- Module 02 (IP addressing, DNS), Module 03 (Linux filesystem, permissions), Module 06 (URL parsing differentials), Module 07 (injection mental model).
- Python 3.10+. All labs use the standard library.

---

## 1. Mental model: the confused deputy with root on the network

```
                     Internet                          │                 Your VPC / host
                                                       │
 attacker ── "please fetch http://X for me" ──► ┌──────┴───────┐
                                                │  web app     │── GET http://169.254.169.254/... ──► IMDS (IAM creds!)
                                                │  (deputy)    │── GET http://10.0.3.7:8500/v1/kv ──► Consul / admin APIs
                                                │              │── GET http://localhost:6379 ────────► Redis (gopher://!)
                                                │  filesystem: │── open("/srv/files/" + name) ───────► ../../etc/passwd
                                                │  threads:    │── 20 concurrent "withdraw 100"  ───► balance checks race
                                                │  regex CPU:  │── re.match(r"(a+)+$", "aaaa…!") ───► 100% CPU
                                                └──────────────┘
```
The server is a **confused deputy**: it has authority (network position, credentials, file access) and acts on instructions from a less-privileged party without checking that the *requester* should be able to cause that action. Every defense in this module either (a) narrows what the deputy can be asked to do (allowlists, containment), (b) removes the deputy's excess authority (egress controls, IMDSv2, least-privilege roles, read-only filesystems), or (c) makes the deputy's actions atomic and idempotent.

---

## 2. Server-Side Request Forgery (SSRF)

### 2.1 How it works
Any feature where the server fetches a URL influenced by the user: link previews and unfurling, "import from URL", webhooks (Module 11), PDF/HTML renderers, image proxies and resizers, XML parsers with external entities (Module 07), SVG/office converters, OAuth/OIDC discovery (`jwks_uri`, `request_uri`), headless browsers for screenshots, and LLM agents with "browse" tools (Module 21).

**Basic** SSRF returns the response to the attacker. **Blind** SSRF doesn't, but the attacker can still trigger side effects (internal state-changing GETs), port-scan via timing or error differences, or exfiltrate via DNS.

### 2.2 Targets
**Cloud metadata services** (link-local, reachable from every instance):
```
AWS    http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>   (IMDSv1: plain GET)
       IPv6: http://[fd00:ec2::254]/...
GCP    http://metadata.google.internal/computeMetadata/v1/...   requires header Metadata-Flavor: Google
Azure  http://169.254.169.254/metadata/identity/oauth2/token?...  requires header Metadata: true
```
The GCP and Azure header requirements already defeat SSRF primitives that can't set headers. AWS IMDSv1 needed nothing, hence the Capital One breach: a WAF with an SSRF bug fetched role credentials, which were then used to list and download S3 buckets with data on over 100 million people.

**Internal services:** admin panels on `localhost:8080`, Kubernetes API/kubelet (`10250`), Consul, etcd, Elasticsearch, Docker socket over TCP (`2375`), Redis/Memcached (via `gopher://` or CRLF injection in HTTP clients), internal APIs that trust the network ("if it comes from 10.0.0.0/8 it's authenticated").

**Other schemes:** `file:///etc/passwd` (curl/libcurl, some PDF renderers), `gopher://` (arbitrary bytes to TCP ports, which turns SSRF into a Redis command channel), `dict://`, `ftp://`, `jar:`, `netdoc:` (old Java).

### 2.3 How naive defenses break

**(a) IP representation tricks:** `getaddrinfo`/`inet_aton` accept many spellings of an IPv4 address:
```
127.0.0.1    127.1    127.0.1    2130706433    0x7f000001    0x7f.1    0177.0.0.1    017700000001
[::1]   [::ffff:127.0.0.1]   [::ffff:7f00:1]   [0:0:0:0:0:ffff:127.0.0.1]   0.0.0.0 (often = localhost on Linux)
169.254.169.254 = 2852039166 = 0xa9fea9fe = [::ffff:a9fe:a9fe]
```
**(b) DNS:** any hostname can resolve to an internal address: `localtest.me` → 127.0.0.1, `169.254.169.254.nip.io`, or the attacker's own domain with an A record of `10.0.0.5`.

**(c) Redirects:** the first URL passes validation, and the HTTP client follows a `302 Location: http://169.254.169.254/...` without re-validating.

**(d) DNS rebinding (TOCTOU):**
```
 app: resolve("evil.example")  → 93.184.216.34   ✔ public   (TTL 0)
 app: urlopen("http://evil.example/...")  → library resolves AGAIN → 127.0.0.1  ✘ fetched internal
```
The attacker's DNS server alternates answers, or returns both A records and relies on the client's ordering.

**(e) URL parser differentials** (Orange Tsai, Black Hat 2017): the validator and the fetcher parse the same string differently:
```
http://evil.com\@good.com/          validator: host=good.com     fetcher(WHATWG-ish): host=evil.com
http://good.com#@evil.com/          some parsers: host=evil.com
http://good.com:80\@evil.com:80/    differences around '\' and ':'
http://good.com%2F@evil.com/        percent-decoded userinfo
http://①②⑦.⓪.⓪.①/                  IDNA normalization to 127.0.0.1 in some stacks
```
**(f) Protocol smuggling:** CRLF injection in a URL path (`http://127.0.0.1:6379/%0D%0ASET%20x%201%0D%0A`) in clients that don't encode control characters.

### 2.4 Vulnerable code (Lab 10.1)
```python
BLOCKLIST = {"localhost", "127.0.0.1", "0.0.0.0", "169.254.169.254", "metadata.google.internal", "::1"}
host = (urlsplit(url).hostname or "").lower()
if host in BLOCKLIST:
    return 403
body = urllib.request.urlopen(url, timeout=5).read()       # follows redirects, resolves on its own
```

### 2.5 Exploit
```
/fetch?url=http://127.1:19102/latest/meta-data/iam/security-credentials/app-role
/fetch?url=http://2130706433:19102/latest/...
/fetch?url=http://attacker.lab:19103/r          → 302 → http://127.0.0.1:19102/latest/...
/fetch?url=http://partner.lab:19102/latest/...  (DNS points inside)
```

### 2.6 Patched code: resolve, check, pin, don't follow
```python
def vet(url):
    u = urlsplit(url)                                              # 1. parse ONCE
    if u.scheme not in {"http", "https"} or u.username is not None: raise Blocked
    host = (u.hostname or "").rstrip(".").lower()
    if host not in ALLOWED_HOSTS: raise Blocked                    # 2. allowlist (when feasible)
    port = u.port or DEFAULT[u.scheme]
    addrs = {ip_address(i[4][0]) for i in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
    if any(not is_public(a) for a in addrs): raise Blocked         # 3. check EVERY resolved address
    return u, host, port, pick(addrs)

class PinnedHTTPConnection(http.client.HTTPConnection):           # 4. connect to the vetted IP
    def connect(self):
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)

r = conn.getresponse()
if 300 <= r.status < 400: raise Blocked                            # 5. no redirects
body = r.read(MAX_BYTES)                                           # 6. size/time limits
```
`is_public` must reject loopback, RFC 1918, link-local (169.254/16, fe80::/10), CGNAT (100.64/10), unique-local (fc00::/7), multicast, reserved, unspecified, and IPv4-mapped IPv6 forms of all of these.

For HTTPS, pinning means connecting to the IP while still sending SNI and verifying the certificate for the *hostname* (`wrap_socket(sock, server_hostname=host)`). Lab 10.1's patched code does both.

**Why it works:** the decision is made on the *resolved addresses*, after the resolver has normalized every spelling, and the connection goes to exactly the address that was checked. Redirects can't introduce a new, unchecked destination.
**What it doesn't cover:** SSRF in components that do their own fetching (renderers, XML parsers, ffmpeg, ImageMagick), allowlisted hosts that are open proxies or have open redirects (with redirects disabled that's moot), and attacks on the allowlisted host itself.

### 2.7 Defense in depth for SSRF at the infrastructure level
```
          app (vet + pin)                 egress proxy (Smokescreen-style)           network
 ┌──────────────────────────┐   CONNECT  ┌───────────────────────────────┐   ┌──────────────────────┐
 │ outbound HTTP for user-   │ ─────────► │ resolves, denies private IPs,  │──►│ security groups/NACLs │──► internet
 │ driven fetches goes ONLY  │            │ per-service host allowlists,   │   │ deny 169.254.169.254, │
 │ through the proxy         │            │ logs every decision            │   │ 10/8 from fetchers    │
 └──────────────────────────┘            └───────────────────────────────┘   └──────────────────────┘
 IMDSv2: PUT /latest/api/token (+ hop limit 1) required before any metadata GET
 IAM: the instance role has only what the fetcher needs (no s3:ListAllMyBuckets)
```
- **Egress proxy:** all user-influenced outbound traffic goes through a proxy that enforces the address policy centrally and logs it. Stripe open-sourced theirs (Smokescreen). The app's own checks become defense in depth.
- **IMDSv2:** a session token must be obtained with `PUT /latest/api/token` and an `X-aws-ec2-metadata-token-ttl-seconds` header, then presented as `X-aws-ec2-metadata-token`. Most SSRF primitives can only send GETs without custom headers. Setting `HttpPutResponseHopLimit=1` stops the token response from crossing a network hop (e.g. out of a container through a proxy), and `X-Forwarded-For` on the PUT is rejected. Enforce `HttpTokens=required` org-wide (SCP / account defaults).
- **Network:** block metadata access from pods that don't need it (Kubernetes NetworkPolicy, or EKS Pod Identity / IRSA instead of node roles), and separate fetcher workers into their own subnet.
- **Least privilege:** scope the role so stolen credentials are boring.

### 2.8 How to detect it in production
- Egress proxy denials and fetches to private ranges from user-driven fetchers.
- AWS: CloudTrail use of instance-role credentials from IPs outside your VPC (GuardDuty `InstanceCredentialExfiltration`), IMDSv1 calls (`MetadataNoToken` CloudWatch metric).
- App logs: fetch URLs with numeric/hex hosts, `@` in the authority, non-http schemes, or redirects to private ranges.

> **Interview tip:** When asked how to prevent SSRF, the strongest answer is layered. In the app: parse once, allowlist, resolve-and-check all IPs, connect to the pinned IP, no redirects. In the platform: egress proxy, network policy, IMDSv2 with hop limit 1, least-privilege roles. Mention DNS rebinding and why "check the hostname string" fails. That covers what interviewers want to hear.

### 2.9 SSRF beyond "read a URL": three escalation patterns

**(1) gopher:// to Redis: SSRF becomes RCE.** If the fetcher supports `gopher://` (old libcurl builds, some PHP setups), the path is sent as raw bytes to any TCP port:
```
gopher://127.0.0.1:6379/_%2A1%0D%0A%248%0D%0Aflushall%0D%0A%2A3%0D%0A%243%0D%0Aset%0D%0A%241%0D%0A1%0D%0A%2434%0D%0A%0A%0A%3C%3Fphp%20system%28%24_GET%5B%27c%27%5D%29%3B%20%3F%3E%0A%0A%0D%0A...
decoded (RESP protocol):  FLUSHALL / SET 1 "<?php system($_GET['c']); ?>" / CONFIG SET dir /var/www/html /
                          CONFIG SET dbfilename shell.php / SAVE      → webshell written by Redis
```
The same trick works against Memcached, SMTP, and FastCGI (php-fpm on 9000). Defense: allow only `http`/`https` schemes; build fetchers on libraries that don't speak other protocols; set Redis `protected-mode`, require auth, bind to a socket, rename `CONFIG`.

**(2) Blind SSRF as a network scanner.** No response body is returned, but timing and errors differ:
```
http://10.0.0.5:22/    → "connection reset / invalid response" in 3 ms   → port open (SSH banner isn't HTTP)
http://10.0.0.5:23/    → "connection refused" in 1 ms                    → closed
http://10.0.0.99:80/   → timeout after 5 s                               → host down / filtered
```
That gives an internal network map, plus a list of services to hit with "blind" state-changing GETs (e.g. old Jenkins `/script` endpoints, Solr admin actions, Docker API on 2375). Defense: the same resolve-check-pin; uniform error messages and timings for blocked or failed fetches.

**(3) SSRF in headless browsers and renderers.** HTML-to-PDF services (wkhtmltopdf, headless Chrome) render attacker HTML on your server. `<iframe src="http://169.254.169.254/...">`, `<img src=file:///etc/passwd>` (wkhtmltopdf with local file access), and `<script>` that `fetch()`es internal URLs and writes the results into the PDF. Defense: run renderers in a network-isolated sandbox with an egress proxy, disable local file access (`--disable-local-file-access`), set JavaScript off where possible, and give them no cloud credentials.

### 2.10 Worked example: SSRF in a webhook feature
Webhook senders (Module 11) are SSRF by design: users give you a URL and you POST to it. A safe sender:
1. validates the URL at registration **and** at every delivery (DNS changes);
2. sends through the egress proxy with private-address denial;
3. doesn't follow redirects;
4. caps response size and doesn't show response bodies to the user (blind is better than read-back);
5. rate-limits per destination, and disables endpoints that keep failing.


---

## 3. Path traversal and local file inclusion

### 3.1 How it works / breaks
```python
open(os.path.join(BASE, request.args["file"]))           # Python
path.join(BASE, req.query.file)                          // Node: path.join normalizes but doesn't contain
new File(BASE, request.getParameter("file"))             // Java
include($_GET['page'] . '.php');                         // PHP LFI → code execution
```
Payloads: `../../etc/passwd`, `..%2f..%2f` (encoded), `%252e%252e%252f` (double-encoded, for apps that decode twice), `..\..\` on Windows, `....//` against non-recursive filters, absolute paths (`/etc/passwd`, where `os.path.join` and `pathlib` **discard the base**), NUL-byte truncation (`../../etc/passwd%00.png`, historically in PHP/C), and symlinks inside the served directory.

**LFI → RCE** (mostly PHP/legacy): include a file whose content the attacker controls: log poisoning (put `<?php system($_GET[c]); ?>` in the User-Agent, then include the access log), `/proc/self/environ`, uploaded files, session files, `php://filter`/`data://` wrappers.

**High-value read targets:** `/proc/self/environ` (secrets in env vars), `/proc/self/cmdline`, app config (`.env`, `settings.py`), `~/.aws/credentials`, Kubernetes service-account tokens (`/var/run/secrets/kubernetes.io/serviceaccount/token`), SSH keys, source code (find more bugs).

### 3.2 Patched code (Lab 10.2)
```python
def resolve(name):
    if not name or "\x00" in name or os.path.isabs(name):
        return None
    full = os.path.realpath(os.path.join(BASE, name))            # canonicalize: .., ., symlinks
    if os.path.commonpath([BASE, full]) != BASE or not os.path.isfile(full):
        return None                                              # containment by path components
    return full
```
**Why `commonpath` and not `startswith`:** `"/srv/public-backup/x".startswith("/srv/public")` is True. `commonpath` compares components.
**TOCTOU caveat:** an attacker who can create symlinks inside BASE can race check-then-open. On Linux, `openat2(dirfd, name, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` makes the kernel enforce containment atomically. Otherwise, don't let users write into served directories.
**Best design:** no user-supplied paths at all. Map opaque IDs to files in a database, or store objects in a bucket keyed by random IDs.

**Detection:** decoded parameters containing traversal sequences; file-access auditing (eBPF/auditd) for the web process opening files outside its directories.

---

## 4. Zip slip and archive extraction

Archive entry names are attacker-controlled strings. Extraction that does `join(dest, entry.name)` writes wherever the name points (Lab 10.4):
```
entry "../../../../home/app/.ssh/authorized_keys"      relative traversal
entry "/etc/cron.d/backdoor"                            absolute path
entry "link" → symlink to /etc ; entry "link/passwd"   two-step symlink escape (tar especially)
entry with mode 04755 / device files (tar)              setuid binaries, device nodes when run as root
```
**Ecosystem notes:** Python's `zipfile.extractall` sanitizes names. `tarfile.extractall` did not until extraction filters were added (3.12, backported) and made default (`filter="data"`) in Python 3.14. Java's `ZipInputStream`, Node's `adm-zip`/`unzipper` (historically), Go's `archive/zip` and .NET's `ZipArchive` leave it to the caller.

**Patched pattern:** validate all entries first; canonicalize each target and require containment; refuse symlinks, hard links and device entries; enforce entry-count, per-file and total-size limits while streaming (zip bombs lie about sizes); extract into a fresh private temp directory; never overwrite (`open(..., "xb")`).

---

## 5. File upload attacks

### 5.1 How uploads go wrong
| Vector | Mechanism | Example |
|---|---|---|
| Executable upload | File saved under the web root with an extension the server executes | `shell.php`, `shell.php5`, `shell.phtml`, `.jsp`, `.aspx`; `.htaccess` that maps `.jpg` to PHP |
| Extension tricks | Validation and handling disagree about the extension | `shell.php.jpg` (Apache `AddHandler` multi-extension), `shell.php%00.jpg`, `shell.php.` / `shell.php::$DATA` (Windows), case `SHELL.PhP` |
| Content-type trust | Server trusts the client's `Content-Type` header | `Content-Type: image/png` on a PHP file |
| Stored XSS | HTML/SVG served from your origin | `avatar.svg` containing `<script>`; `.html` uploads; sniffed content without `nosniff` |
| Polyglots | A file valid as two formats | GIFAR (GIF+JAR), JPEG with embedded JS/PHP in EXIF, PDF+HTML |
| Parser exploits | The processing library is the target | ImageTragick (CVE-2016-3714), Ghostscript RCEs, libwebp heap overflow (CVE-2023-4863), ffmpeg HLS SSRF/LFI, XXE in DOCX/XLSX/SVG |
| Path manipulation | Filename used as a path | `../../app/config.py` (Module 10 §3) |
| Resource exhaustion | Huge files, zip bombs, decompression bombs | 10 GB upload; a PNG declaring a 100k×100k pixel image |
| Metadata leaks | EXIF GPS in user photos | Privacy |

### 5.2 A safe upload pipeline
```
client ──► size limit at the edge (e.g. 10 MB)
       ──► store raw bytes in a quarantine bucket under a RANDOM key (no user filename in the path)
       ──► async worker in a sandbox (no network, seccomp, separate container):
             detect type from magic bytes (not extension, not Content-Type) against an allowlist
             decode + RE-ENCODE (e.g. decode image → re-encode PNG/JPEG), stripping metadata
             (re-encoding destroys polyglots and most payloads)
             malware scan if relevant
       ──► store the sanitized object in a serving bucket on a SEPARATE origin
             (usercontent.example-cdn.com), Content-Type set by you, X-Content-Type-Options: nosniff,
             Content-Disposition: attachment for anything not displayed inline, CSP sandbox for HTML/SVG
       ──► the DB keeps {id, owner, original_name (display only), sanitized_key, type}
```
**Why a separate origin:** even if an HTML/SVG upload slips through, script runs on `usercontent...`, not on your app's origin, so it can't read your cookies or call your APIs as the user. (This is why Google uses `googleusercontent.com`.)

**Detection:** magic-byte versus extension mismatches, uploads containing `<?php`, `<script`, `<!ENTITY`; worker sandbox violations; web servers executing files from upload directories.

---

## 6. Race conditions

### 6.1 How it works
Any **check-then-act** sequence over shared state, where concurrent requests interleave between the check and the act:
```
thread A: read balance (100) ─┐                      ┌─ write 0, pay 100
thread B: read balance (100) ─┼── both pass check ──┼─ write 0, pay 100
thread C: read balance (100) ─┘                      └─ write 0, pay 100     → paid 300 from 100
```
Classic instances: double spend and withdrawals; coupon or gift-card reuse ("limit overrun"); one-time token reuse (password reset, email verification, MFA codes); "one vote/like/trial per user"; inventory overselling; balance transfers between your own accounts in both directions at once; file-system TOCTOU (`access()` then `open()`, symlink races in `/tmp`).

### 6.2 Exploitation technique
Maximize overlap: send N requests that arrive together. Python threads with a `threading.Barrier` are enough when the window is milliseconds (Lab 10.3 widens it with a 50 ms fraud check). For tight windows, attackers use HTTP/1.1 **last-byte synchronization** (send everything except the final byte of each request, then flush all final bytes at once) or the **HTTP/2 single-packet attack** (James Kettle, "Smashing the state machine", Black Hat 2023), which puts 20–30 complete requests in one TCP packet and removes network jitter.

### 6.3 Vulnerable / patched (Lab 10.3)
```python
# Vulnerable: check and act are separate statements with latency in between
(balance,) = c.execute("SELECT balance FROM wallets WHERE id='alice'").fetchone()
fraud_check()                                       # ~50 ms
if balance >= amount:
    c.execute("UPDATE wallets SET balance = ? WHERE id='alice'", (balance - amount,))
    c.execute("INSERT INTO payouts ...")

# Patched: the database evaluates the condition and writes atomically
fraud_check()                                       # slow work outside the critical section
c.execute("BEGIN IMMEDIATE")
cur = c.execute("UPDATE wallets SET balance = balance - ? WHERE id='alice' AND balance >= ?", (amount, amount))
if cur.rowcount != 1: c.execute("ROLLBACK"); return 409
c.execute("INSERT INTO payouts (wallet, amount, idem_key) VALUES (?, ?, ?)", ...)
c.execute("COMMIT")
```
Toolbox for correct concurrency:
| Technique | When |
|---|---|
| Conditional atomic update (`UPDATE ... WHERE balance >= ?`, check rowcount) | Single-row invariants: the simplest and best |
| `SELECT ... FOR UPDATE` in a transaction | Multi-statement logic on rows you lock (PostgreSQL/MySQL) |
| `SERIALIZABLE` isolation + retry on serialization failure | Complex invariants across rows/tables |
| Unique constraints | "At most once" rules (one redemption per coupon, one trial per user) |
| Optimistic concurrency (`version` column) | Low-contention updates; retry on conflict |
| Idempotency keys (unique) | Client retries and duplicate submissions |
| Distributed lock with **fencing tokens** | Cross-service critical sections (locks alone break under GC pauses; see Kleppmann's Redlock critique) |
| CHECK constraints (`balance >= 0`) | Last-line backstop |

> **Pitfall:** `threading.Lock` or `asyncio.Lock` "fixes" a race in development and fails in production with multiple workers, processes or hosts. Put the invariant where the shared state lives.

**Detection:** ledger reconciliation (payouts versus balance deltas), bursts of identical state-changing requests from one session within milliseconds, unique-constraint violations on financial tables.

---

## 7. Business logic flaws

These are bugs where every line of code "works", but the rules are wrong or incomplete. Scanners can't find them, because they need an understanding of intent.

| Pattern | Example | Fix pattern |
|---|---|---|
| Trusting client-side values | Price, discount or total sent from the browser; `{"price": 0.01}` | Server computes prices from SKU IDs |
| Negative / extreme numbers | Transfer `-1000` (reverse direction), quantity `-1` lowers cart total, `2^63` overflow | Validate ranges; use decimal types; check invariants |
| Workflow skipping | Call `/checkout/confirm` without `/checkout/pay`; skip email verification step | Server-side state machine; each step checks the previous state |
| Replay / reuse | Reuse a single-use coupon, refund twice, apply a discount per item and per cart | Unique constraints, idempotency, explicit consumed flags |
| Rounding | Transfer 0.005 a thousand times, each rounding in your favour | Fixed-point/decimal, consistent rounding, minimums |
| Feature interaction | "Free shipping over $50" + "return some items" keeps free shipping | Re-evaluate offers on every state change |
| Trust boundaries in multi-tenancy | Invite user to org A with a role that only exists in org B | Scope every identifier by tenant |
| Account recovery logic | Reset token works for any user ID passed in the request | Bind tokens to the user server-side |
| Limits per identity | "3 free trials" per email, bypassed with `alice+1@`, `a.lice@gmail.com` | Normalize identities; bind to payment instrument or device |

**Methodology:** write the *invariants* down ("sum of ledger entries = 0", "a coupon is redeemed at most once", "an order can't be shipped unless paid") and turn each into a test, a database constraint where possible, and a monitoring query.

---

## 8. ReDoS: regular expression denial of service

### 8.1 How it works
Most regex engines (Python `re`, JavaScript, Java, PCRE, .NET) are **backtracking** engines. For some patterns, a non-matching input forces them to try exponentially many ways to split the input between nested or overlapping quantifiers:
```
pattern  ^(a+)+$         input "aaaaaaaaaaaaaaaaaaaaaaaaaaaa!"
(a+)+ can split n a's into groups in 2^(n-1) ways; the trailing "!" makes every split fail → 2^n steps
n=30 → ~10^9 steps → seconds to minutes of CPU, per request
```
Dangerous shapes: nested quantifiers `(a+)+`, `(a*)*`, `(\w+\s?)+`; alternation with overlap `(a|a)+`, `(\w|\d)+`; adjacent overlapping quantifiers `\d+\d+$`; `.*` followed by similar `.*` with a failing suffix.

Real incidents: Stack Overflow's 2016 outage (a regex trimming whitespace, `\s+$`-style backtracking on a post with 20,000 spaces); Cloudflare's global outage on 2 July 2019 (`.*(?:.*=.*)` in a WAF rule); many npm CVEs (`ms`, `moment`, `ua-parser-js`).

### 8.2 Vulnerable / patched
```python
# Vulnerable: email "validation"
EMAIL = re.compile(r"^([a-zA-Z0-9]+\.?)+@example\.com$")
EMAIL.match("a" * 40 + "!")                      # catastrophic backtracking
# Patched options
EMAIL = re.compile(r"^[a-zA-Z0-9]+(?:\.[a-zA-Z0-9]+)*@example\.com$")   # unambiguous: each char has one parse
# + input length limit before matching (len(s) <= 254)
# + a linear-time engine for untrusted patterns/inputs: RE2 (google-re2), Rust regex, Go regexp
# + Python 3.11+: atomic groups (?>...) and possessive quantifiers (a++) to forbid backtracking
```
**Why it works:** in the rewritten pattern, every character can be consumed in only one way, so failure is detected in linear time. RE2-class engines guarantee linear time by construction (automata, no backreferences).
**Detection:** CPU spikes on specific endpoints with long inputs; request timeouts; static analyzers (`regexploit`, `safe-regex`, CodeQL's ReDoS queries) in CI.

---

## 9. Putting it together: an "import from URL" feature, reviewed

A product spec: "Users paste a URL to a ZIP of images; we download it, extract it, generate thumbnails, and add them to their album."

```
 URL ──► [fetch] ──► zip ──► [extract] ──► files ──► [thumbnail via ImageMagick] ──► album (DB + storage)
         SSRF          zip slip, bombs      parser RCE, polyglots,          race: album quota check,
         (metadata,    symlinks             SVG XSS, EXIF leaks             IDOR on album_id
         internal)
```
| Stage | Threat | Control |
|---|---|---|
| fetch | SSRF to IMDS/internal, huge downloads, slowloris | Egress proxy + vet/pin/no-redirects, size and time caps, IMDSv2 |
| extract | Zip slip, symlinks, bombs | Validate all entries, containment, streaming limits, private temp dir |
| thumbnail | ImageMagick/Ghostscript RCE, SVG with external refs, decompression bombs | Sandbox worker (no network, seccomp, read-only FS), `policy.xml` allowing only PNG/JPEG/WebP, pixel limits, libvips instead |
| store | Stored XSS (SVG/HTML), path tricks | Re-encode, random keys, serve from user-content origin with nosniff |
| album | Quota race, IDOR | Atomic quota update, authorization on `album_id` (Module 09) |

---

## Defense-in-depth summary

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| Parse-once + hostname allowlist for outbound fetches | App | Most SSRF; parser-differential tricks | Allowlisted hosts that are compromised or resolve internally |
| Resolve-then-check all IPs + connect to pinned IP | App | IP-encoding tricks, internal DNS, DNS rebinding | Fetchers inside other libraries (renderers, XML) |
| Disable redirects (or re-vet each hop) | App | Redirect-based SSRF bypass | — |
| Egress proxy with address policy | Platform | SSRF from any component that honours the proxy, plus central logging | Components that bypass the proxy (raw sockets) unless the network enforces it |
| IMDSv2 (`HttpTokens=required`, hop limit 1) | Cloud | Credential theft via GET-only SSRF; container hops | Full-request-control SSRF on the host itself |
| Least-privilege instance/workload roles | Cloud IAM | Blast radius of stolen credentials | The theft itself |
| realpath + commonpath containment / `openat2(RESOLVE_BENEATH)` | App / OS | Path traversal, symlink escapes | Logic that intentionally serves sensitive files |
| Opaque file IDs instead of paths | Design | Traversal entirely | — |
| Validated, bounded archive extraction | App | Zip slip, symlink escapes, zip bombs | Malicious content in legitimate files |
| Upload pipeline: magic bytes, re-encode, sandbox, separate origin, nosniff | App + infra | Webshells, polyglots, stored XSS, most parser exploits | 0-days in the decoder (sandbox limits impact) |
| Atomic conditional updates, unique constraints, idempotency keys | Database | Races, double spend, limit overruns, retries | Cross-service invariants (need sagas/outbox) |
| Invariant tests + reconciliation monitoring | SDLC / ops | Business-logic regressions; detects what slips through | Unknown invariants |
| Linear-time regex engines, unambiguous patterns, input length caps | App | ReDoS | Other algorithmic complexity DoS (hash flooding, XML bombs) |
| Read-only filesystem, non-root, seccomp for workers | OS / container | Post-exploitation of upload/parser bugs | Data the worker legitimately accesses |

## Common mistakes engineers make
1. **Blocklisting `127.0.0.1` and `169.254.169.254` as strings** and calling SSRF fixed.
2. **Validating the hostname, then letting the HTTP library resolve it again** (DNS rebinding) or follow redirects.
3. **Using `startswith` for path containment** or `normpath` instead of `realpath` (symlinks).
4. **Forgetting that `os.path.join`/`Path /` drop the base on absolute input.**
5. **Re-implementing archive extraction** (or using `tarfile.extractall()` without `filter="data"` on older Pythons).
6. **Trusting `Content-Type` or the extension** of uploads; serving uploads from the main origin.
7. **Running ImageMagick/Ghostscript/ffmpeg on untrusted input in the web process**, with network access.
8. **Fixing races with in-process locks** in multi-worker deployments.
9. **Read-check-write in application code** for balances, quotas and coupons instead of one conditional statement.
10. **Trusting client-computed prices, totals or step order.**
11. **Writing regexes with nested quantifiers** for validation of untrusted input, without length limits.
12. **IMDSv1 still enabled "because some old agent needs it".**
13. **Over-privileged instance roles**, which turn a read-only SSRF into a data breach.

## Labs

| Lab | What you do | Difficulty | Time |
|---|---|---|---|
| [10.1 SSRF to metadata](labs/ssrf-metadata/LAB.md) | Bypass a string blocklist with 127.1, decimal/hex IPs, a redirect and internal DNS to steal fake IAM creds; patch with allowlist + resolve-check-pin + no redirects | ★★★☆☆ | 60–90 min |
| [10.2 Path traversal](labs/path-traversal/LAB.md) | Defeat a non-recursive `../` filter and abuse absolute paths; patch with realpath + commonpath | ★☆☆☆☆ | 30–45 min |
| [10.3 Race double spend](labs/race-double-spend/LAB.md) | 25 concurrent withdrawals from a balance of 100; patch with an atomic conditional update + idempotency | ★★☆☆☆ | 45–60 min |
| [10.4 Zip slip](labs/zip-slip/LAB.md) | Archive entries that write outside the destination; patch with validate-all-then-extract + containment + limits | ★☆☆☆☆ | 30 min |

Run all of them: `make test-labs M=10`.

## Interview questions

<details><summary>1. What is SSRF and why is it so damaging in cloud environments?</summary>

SSRF is when an attacker makes the server send requests to destinations of the attacker's choosing, borrowing the server's network position and identity. In the cloud, every instance can reach the link-local metadata service, which hands out temporary credentials for the instance's IAM role. A single GET-able SSRF on IMDSv1 therefore yields cloud credentials, which can be used from anywhere to access S3, databases and more, as in the 2019 Capital One breach. SSRF also reaches internal services that trust network location (admin panels, Kubernetes components, Redis, Consul) and can pivot further.
</details>

<details><summary>2. Why does a blocklist of "127.0.0.1" and "169.254.169.254" fail? Give at least four bypasses.</summary>

It checks a string while the resolver decides the destination. Bypasses: alternative encodings accepted by `inet_aton` (`127.1`, `2130706433`, `0x7f000001`, `0177.0.0.1`); IPv6 forms (`[::1]`, `[::ffff:127.0.0.1]`, `[::ffff:a9fe:a9fe]`); `0.0.0.0`; DNS names that resolve internally (`localtest.me`, `*.nip.io`, the attacker's own A record); redirects from an allowed host to an internal one; DNS rebinding between check and use; and parser differentials (`http://evil\@good/`). The fix is to resolve, check every resolved address, and connect to that exact address.
</details>

<details><summary>3. Explain DNS rebinding and how to defend against it in an SSRF filter.</summary>

The attacker controls a domain's DNS with a TTL of 0. When the app resolves the name for validation it gets a public IP and passes the check. When the HTTP library resolves it again to connect, the DNS server answers with 127.0.0.1 or 169.254.169.254. It's a TOCTOU between two resolutions. Defense: resolve once, validate all addresses, and connect to the validated IP (set the `Host` header and TLS SNI to the hostname), so no second resolution happens. Or route through an egress proxy that does this. Browsers face a variant (rebinding against localhost services), which is why local services should require auth and check `Host` headers.
</details>

<details><summary>4. What does IMDSv2 change, and what are its limits?</summary>

IMDSv2 requires a session token obtained via `PUT /latest/api/token` with a TTL header, then presented in `X-aws-ec2-metadata-token` on every GET. Most SSRF primitives can only issue GETs without custom headers, so they fail. The PUT response is sent with an IP TTL equal to `HttpPutResponseHopLimit` (set it to 1 explicitly; some newer AMIs default to 2 to support containers), which keeps the token from crossing extra network hops such as container bridges or a reverse proxy. Requests containing `X-Forwarded-For` are rejected, which defeats open-proxy reflection. Limits: an attacker with full request control (method and headers), e.g. RCE or a fully controllable HTTP client, can still do the dance. So also use least-privilege roles, network policies, and workload identity for containers instead of node roles.
</details>

<details><summary>5. Your service must fetch arbitrary user-supplied URLs (link previews). Design it.</summary>

Put fetching in a separate worker service with no credentials of value and its own minimal IAM role, in an isolated subnet. All outbound traffic goes through an egress proxy that resolves names, denies private/link-local/loopback/CGNAT/ULA addresses, enforces ports 80/443, and logs. In the worker: parse once; http(s) only; no userinfo; resolve, check, pin; no automatic redirects (or re-vet each hop up to a small limit); response size and time caps; strict content-type handling; no `file://`/`gopher://`. Disable IMDS access from that subnet or require IMDSv2 with hop limit 1. Rate-limit per user, cache results, and treat responses as untrusted (sanitize before rendering).
</details>

<details><summary>6. How do you safely serve user-requested files from a directory?</summary>

Best: don't accept paths. Use opaque IDs mapped server-side to storage keys. If you must accept names: reject empty, absolute, NUL-containing and backslash-containing names; join to the base; canonicalize with `realpath` (resolving `..` and symlinks); require `commonpath([base, full]) == base`; require a regular file; open read-only. On Linux, `openat2` with `RESOLVE_BENEATH` makes the kernel enforce containment without a TOCTOU window. Never use `startswith` for containment (prefix-sibling directories), and remember that `os.path.join` discards the base for absolute input.
</details>

<details><summary>7. What is Zip Slip and how should extraction code be written?</summary>

Archive entries carry arbitrary path names. Code that writes each entry to `join(dest, name)` lets names like `../../.ssh/authorized_keys` or `/etc/cron.d/x` escape the destination, and tar symlink entries enable two-step escapes. Correct extraction validates every entry before writing anything: canonicalize, check containment, refuse symlinks, hard links and special files, enforce entry and byte limits while streaming (to stop zip bombs), extract into a fresh private directory, and don't overwrite. In Python use `zipfile.extractall` (which sanitizes) and `tarfile.extractall(filter="data")`.
</details>

<details><summary>8. Design a secure file upload feature for profile pictures.</summary>

Edge size limit. Store the raw upload in quarantine under a random key. Detect the type by magic bytes against an allowlist (PNG/JPEG/WebP). Decode and re-encode in a sandboxed worker (no network, seccomp, memory and pixel limits, a minimal decoder like libvips with a restrictive policy), stripping EXIF. Store the result under a random key and serve it from a separate cookieless origin with a server-set `Content-Type`, `X-Content-Type-Options: nosniff`, and appropriate cache headers. Never use the client's filename in paths. Disallow SVG (or sanitize and serve with `Content-Security-Policy: sandbox`). Authorize who can set or replace whose avatar.
</details>

<details><summary>9. Explain how you would exploit and fix a double-spend race in a withdrawal endpoint.</summary>

Exploit: the endpoint reads the balance, does slow work, then writes `old_balance - amount`. Fire many identical requests simultaneously (threads with a barrier, or the HTTP/2 single-packet attack), so they all read the same balance before any write lands, and each one pays out. Fix: make check and act one atomic operation in the database, `UPDATE accounts SET balance = balance - :a WHERE id = :id AND balance >= :a`, and check the affected row count. Record the payout in the same transaction. Add a `CHECK (balance >= 0)` constraint and idempotency keys for retries. Keep slow external calls out of the transaction. Don't rely on in-process locks.
</details>

<details><summary>10. What is a business logic vulnerability? Give three examples and how you'd catch them.</summary>

A flaw in the rules rather than in code mechanics: everything executes "correctly" but enforces the wrong policy. Examples: trusting a client-sent price; negative quantities or transfer amounts reversing money flow; skipping workflow steps (confirming an order without payment); reusing single-use coupons; offers that stay applied after partial returns. Catch them by writing down invariants and threat-modeling each flow (abuse cases next to use cases), encoding invariants as tests and database constraints, server-side state machines, reconciliation and anomaly monitoring, and having reviewers who understand the domain. Scanners rarely find them.
</details>

<details><summary>11. What causes ReDoS and how do you prevent it?</summary>

Backtracking regex engines try alternative ways to match when a match fails. With nested or overlapping quantifiers like `(a+)+$` or `(\w|\d)+$`, a crafted non-matching input causes exponential (or high-polynomial) backtracking, burning CPU per request. Prevention: avoid ambiguous patterns (each input character should match in only one way), cap input lengths before matching, use linear-time engines (RE2, Rust `regex`, Go `regexp`) for untrusted input or patterns, use atomic groups or possessive quantifiers where supported (Python 3.11+), set timeouts where the engine supports them (.NET), and scan regexes in CI with ReDoS detectors.
</details>

<details><summary>12. An app converts uploaded DOCX to PDF with LibreOffice. What could go wrong?</summary>

DOCX is ZIP + XML: XXE in the document's XML parts (local file read, SSRF), zip slip or zip bombs in naive pre-processing, and external resource references (linked images or OLE objects pointing at internal URLs, giving SSRF from the converter). LibreOffice has had macro and path-handling CVEs. Mitigate by running the converter in a sandbox with no network, no secrets and a read-only filesystem, with resource limits and timeouts, macros disabled, as a non-root user; treat the output as untrusted; and keep the converter patched.
</details>

<details><summary>13. Why is "check the URL's hostname against an allowlist" alone insufficient for SSRF?</summary>

An allowlisted hostname can resolve to an internal address (DNS misconfiguration, dangling record, takeover, or a partner pointing at their own private IP), can redirect elsewhere, can be rebound between check and use, and may be parsed differently by your validator and your HTTP client. Combine the allowlist with resolve-and-check-every-IP, connection pinning, no redirects, and an egress proxy. Lab 10.1 includes an allowlisted host (`partner.lab`) that resolves to loopback to show exactly this.
</details>

<details><summary>14. How would you find race conditions in a codebase during review?</summary>

Look for read-then-write patterns on shared state: `SELECT` followed by `UPDATE` using the selected value; "check if exists, then insert"; balances, counters, quotas, coupons, one-time tokens; file operations like `os.path.exists` then `open`; caches used for authorization. Check transaction boundaries and isolation levels, whether uniqueness is enforced by constraints, and whether external calls sit inside critical sections. Then test with concurrency: parallel requests with a barrier, or Burp's single-packet "send group in parallel".
</details>

## Further reading
- OWASP Server-Side Request Forgery Prevention Cheat Sheet; OWASP File Upload Cheat Sheet; OWASP Path Traversal.
- Orange Tsai, "A New Era of SSRF: Exploiting URL Parser in Trending Programming Languages!", Black Hat USA 2017.
- AWS: "Add defense in depth against open firewalls, reverse proxies, and SSRF vulnerabilities with enhancements to the EC2 Instance Metadata Service" (IMDSv2 launch post, 2019); EC2 user guide on IMDS.
- Capital One 2019 breach analyses (e.g. US DOJ indictment; Krebs on Security coverage).
- Stripe Smokescreen (egress proxy): https://github.com/stripe/smokescreen
- Snyk, "Zip Slip Vulnerability" (2018); PEP 706 (tarfile extraction filters); CVE-2007-4559.
- James Kettle, "Smashing the state machine: the true potential of web race conditions", Black Hat USA 2023.
- Martin Kleppmann, "How to do distributed locking" (fencing tokens), 2016.
- Davis et al., "The Impact of Regular Expression Denial of Service (ReDoS) in Practice", ESEC/FSE 2018; Russ Cox, "Regular Expression Matching Can Be Simple And Fast" (2007).
- Cloudflare, "Details of the Cloudflare outage on July 2, 2019"; Stack Exchange outage postmortem (July 20, 2016).
- `openat2(2)` man page (`RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`).

## Ethics & legal note
Server-side bugs reach *infrastructure*: an SSRF proof that pulls real cloud credentials, or a race exploit that actually moves money, can cause real loss and is often illegal even in a bug bounty unless explicitly permitted. On authorized tests, prove SSRF with an out-of-band callback to your own server or by reading a harmless internal banner, **not** by retrieving and using credentials. Prove races with the smallest amount possible on test accounts, and report immediately. Don't upload webshells to production; use a benign marker file and remove it. Everything here is for labs, systems you own, or explicitly authorized scope. Unauthorized access is a crime under the CFAA, the Computer Misuse Act and similar laws.
