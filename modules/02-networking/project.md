# Project 02 — External Attack-Surface Monitor with TLS & DNS Hygiene Checks

## Problem statement

Organizations get breached through things they forgot they had: a debug port on a forgotten VM, a subdomain pointing at a deleted cloud resource, an expiring or mis-issued certificate, an open Redis. Build a tool that continuously discovers what an organization exposes to the internet (within an authorized scope), checks it against expectations, and alerts on drift.

## Requirements

### Must have
1. **Scope file** (YAML): authorized domains, CIDRs, and an allowlist of expected services (`host:port → expected service`). The tool refuses to scan anything outside scope.
2. **Asset discovery:**
   - Subdomains from Certificate Transparency (crt.sh API or your own CT log tailing), plus DNS brute-forcing with a wordlist.
   - Resolution of A/AAAA/CNAME; detection of **dangling CNAMEs** (targets returning NXDOMAIN, or known takeover fingerprints for cloud services).
3. **Port scanning:** your own asynchronous connect scanner (asyncio) over the top N ports, with banner grabbing and simple service fingerprints. Optionally a SYN mode with raw sockets.
4. **TLS checks** per HTTPS endpoint: protocol versions offered, chain validity against the system store, hostname match, days to expiry, key type/size, signature algorithm, OCSP stapling, HSTS header, and whether the issuer is in an expected-CA list (CAA-style).
5. **DNS checks:** DNSSEC signed/valid, CAA present, SPF/DMARC records, open resolvers in scope (they shouldn't exist).
6. **Diff + alerting:** store results (SQLite), and alert (stdout/Slack webhook) on new open ports, new subdomains, unexpected issuers, certs expiring in <21 days, dangling CNAMEs.

### Should have
7. Rate limiting and politeness (max packets per second, randomized order), and a clear `User-Agent`/banner identifying the scanner and a contact for your organization.
8. A small web dashboard with history per asset.
9. Export findings as SARIF or JSON for a SIEM.

### Nice to have
10. JA3/JA4 fingerprinting of the TLS servers found, and flagging fingerprints known for default installs of risky products.
11. Integration with a vulnerability feed (CISA KEV) by product/version banner.
12. Screenshot service for HTTP endpoints (headless browser in a sandbox).

## Architecture sketch

```
   scope.yaml ──▶ scheduler ──▶ discovery ──┬─▶ CT logs / wordlist ──▶ resolver ──▶ assets
                                             │
                    assets ──▶ scanners: ports (async) │ tls │ dns │ http headers
                                             │
                                       results (SQLite)
                                             │
                                   diff vs last run + allowlist
                                             │
                               alerts (Slack/stdout) + dashboard + JSON/SARIF
```

## Milestones

| # | Milestone | Done when |
|---|---|---|
| 1 | Scope enforcement + async connect scanner + banners | Scans the lab services; refuses out-of-scope IPs (unit-tested) |
| 2 | TLS checker | Correctly flags the lab's self-signed and wrong-host certs, expiry, TLS 1.0 enabled |
| 3 | CT subdomain discovery + DNS resolution + dangling CNAME check | Finds a deliberately dangling record in a test zone |
| 4 | SQLite history + diff + alerts | A newly opened port triggers exactly one alert |
| 5 | DNS hygiene (DNSSEC, CAA, SPF/DMARC) | Report for your own domain |
| 6 | Dashboard | History per asset |

## What a great version looks like

- Fast and polite: thousands of hosts with bounded rate and no false "filtered" results from your own rate limits.
- Low noise: alerts only on *changes* and *violations of the allowlist*, never "port 443 is open" every day.
- Clear evidence per finding: banner, cert fields, DNS answers, timestamps.
- A test suite with local fixtures (like the labs: servers on 127.0.0.1 with known-bad configs).
- A written threat model of the tool itself: it handles hostile banners and certs (parser robustness), and it stores sensitive inventory.

## How to talk about it in an interview

- "Most breaches start with something exposed that nobody knew about. I built continuous attack-surface monitoring with an allowlist, so the signal is *drift*, not inventory."
- Explain one technical decision in depth: asyncio connect scanning vs raw SYN (privileges, accuracy, logging side effects), or why you validate hostname and chain separately in the TLS checker.
- Show a real finding from scanning your own infrastructure (or a lab), and the detection you'd write for it.
- Discuss ethics and scope enforcement: the tool refuses to scan anything outside an authorized scope file.
