# Lab 10.1 — SSRF to cloud metadata, past a naive blocklist

**Difficulty:** ★★★☆☆ · **Time:** 60–90 min · **Ports:** 19101 (app), 19102 (fake metadata), 19103 (attacker redirector) · **Deps:** stdlib

## Goal
`GET /fetch?url=` fetches a URL server-side (think link previews or "import from URL"). It blocks the hostnames `localhost`, `127.0.0.1`, `169.254.169.254`, and a few others **as strings**. A fake IMDS on 127.0.0.1:19102 plays `http://169.254.169.254` and hands out IAM credentials. Steal them with:
1. `127.1` (inet_aton shorthand)
2. `2130706433` (decimal) and `0x7f000001` (hex)
3. an attacker host that **redirects** to the blocked address
4. a hostname that **resolves** to an internal address

Then patch with parse-once validation, a hostname allowlist, resolve-then-check of every resolved address, connecting to the vetted IP (pinning), and no redirects.

### About the lab network
Everything must live on loopback, so `support/labdns.py` (imported by both apps, like a shared resolver) makes `attacker.lab` and `partner.lab` resolve to `127.0.0.1`. Read `attacker.lab` as "a public host the attacker controls" and `partner.lab` as "an allowlisted partner domain whose DNS now points inside your network" (a dangling record or DNS takeover).

```
   attacker ──GET /fetch?url=http://attacker.lab:19103/r──► app :19101
                                                            │ blocklist: "attacker.lab" not blocked
                                                            ▼
                                          attacker.lab:19103 ── 302 Location: http://127.0.0.1:19102/latest/...
                                                            │ urllib follows redirect (never re-checked)
                                                            ▼
                                          "169.254.169.254" (fake IMDS :19102) ── {AccessKeyId, SecretAccessKey, Token}
   attacker ◄──────────────── response body with credentials ┘
```

## Setup
```bash
cd modules/10-server-side/labs/ssrf-metadata
python3 support/fake_metadata.py 19102 &
python3 exploit/attacker_server.py 19103 19102 &
python3 vulnerable/server.py 19101 &
curl -s "localhost:19101/fetch?url=http://127.0.0.1:19102/latest/meta-data/iam/security-credentials/"   # blocked
curl -s "localhost:19101/fetch?url=http://127.1:19102/latest/meta-data/iam/security-credentials/"       # ?
```

## Steps
1. Find three alternative spellings of 127.0.0.1 that `urllib`/`getaddrinfo` accept. (`inet_aton` accepts 1-, 2-, 3- and 4-part forms, and octal/hex parts.)
2. Use the redirector. Why does the blocklist never see `127.0.0.1`?
3. Use `partner.lab`. Why can no *string* check on the URL stop a hostname that resolves internally?
4. Patch. Order matters: validate the parsed URL, check the allowlist, resolve, check **every** address, connect to the vetted address, don't follow redirects. Run `bash test.sh`.
5. Start the metadata service with `--imdsv2` and rerun the exploit against `vulnerable/`. What changes, and why? (IMDSv2 needs a `PUT` with a custom header, which a GET-only SSRF can't send.)

<details><summary>Hint 1</summary>
The resolver, not your code, decides what <code>127.1</code> means. Any check on the hostname string is a guess about what the resolver will do later: a classic time-of-check/time-of-use and parser-differential bug.
</details>

<details><summary>Hint 2</summary>
"Resolve, check, then let the HTTP library resolve again" is still vulnerable to <strong>DNS rebinding</strong>: a TTL-0 record answers with a public IP for your check and 127.0.0.1 for the library's lookup. You must connect to the exact IP you checked.
</details>

## Solution
**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show the solution</summary>

Payloads: `http://127.1:19102/...`, `http://2130706433:19102/...`, `http://0x7f000001:19102/...`, `http://attacker.lab:19103/r`, `http://partner.lab:19102/...`.

Patched core (`patched/server.py`):
```python
u = urlsplit(url)                                   # parse once
assert u.scheme in {"http","https"} and u.username is None
assert host in ALLOWED_HOSTS and port == default_port
addrs = {ip_address(i[4][0]) for i in socket.getaddrinfo(host, port)}
if any(not is_public(a) for a in addrs): raise Blocked
conn = PinnedHTTPConnection(vetted_ip, host, port)  # connect to the vetted IP, Host: header = host
if 300 <= r.status < 400: raise Blocked             # no redirects
```
</details>

## Why the patch works
- The allowlist turns an open-ended "anything except..." problem into a closed set. None of the attacker's hosts are on it.
- Even for allowlisted names (`partner.lab`), the decision is based on what the name **actually resolves to**, and every address must be public. `ipaddress` normalises all the spellings (it never sees `127.1`, because the resolver has already turned it into `127.0.0.1`).
- Pinning removes the second DNS lookup, so rebinding has nothing to race.
- No redirects means the vetted destination is the only destination.

**Not covered:** SSRF through *other* protocols or libraries (PDF renderers, image processors, XML parsers, headless browsers: each has its own fetcher), blind SSRF used for port scanning via timing, and allowlisted hosts that are themselves open proxies. Production SSRF defense belongs in the **network** too: an egress proxy that does this vetting for all outbound traffic (e.g. Stripe's Smokescreen), IMDSv2 with `HttpPutResponseHopLimit=1`, and workload IAM roles with least privilege.

## Detection idea
- App logs: fetch targets whose resolved IP is private/loopback/link-local (should be zero after the fix; alert on attempts).
- Cloud: GuardDuty's `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration` (instance credentials used from outside AWS); IMDSv1 usage metrics (`MetadataNoToken`) to find workloads still on v1.
- Egress proxy denials grouped by source service.

## Stretch goals
1. Implement **DNS rebinding** in `labdns.py` (alternate answers per lookup) and show that "resolve, check, then `urlopen(url)`" is bypassable while the pinned version is not.
2. Add `[::ffff:127.0.0.1]` and `[::1]` payloads (you'll need an IPv6 listener) and confirm that `is_public()` handles IPv4-mapped addresses.
3. Port the defense to an egress proxy: run a tiny CONNECT proxy that applies `vet()`, and make the app use it via `HTTPS_PROXY`.
