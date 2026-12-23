# Lab 02.1: Port scanning and the forgotten debug port

**Difficulty:** Easy · **Time:** 1-2 hours · **Language:** Python 3 (stdlib)

## Goal

Write a TCP **connect() scanner** with banner grabbing. Use it to find a service the operators forgot was running (an unauthenticated debug console), then pull production secrets from it. Then fix the host so the scanner finds nothing to exploit. A SYN (half-open) scanner using a raw socket is included so you can compare the two at the packet level.

```
labs/port-scan/
├── vulnerable/services.py   web (base+0), ssh banner (base+2), DEBUG CONSOLE (base+7)
├── patched/services.py      web, ssh; debug console off by default, Unix socket 0600 if on
├── exploit/scan.py          connect() scanner + banner fingerprinting + --loot
├── exploit/syn_scan.py      raw-socket SYN scanner (root only)
└── test.sh
```

## Setup

```bash
cd modules/02-networking/labs/port-scan
python3 vulnerable/services.py --base 18200 &
```

## Steps

1. **Scan.** `python3 exploit/scan.py 127.0.0.1 18200-18260`. Note open vs closed. Why is there no "filtered" here? (Nothing drops packets on loopback, so closed ports answer with RST immediately.)
2. **Watch the wire.** In another terminal (as root): `tcpdump -i lo -nn 'tcp portrange 18200-18210'`. Run the connect scan again and identify SYN → SYN/ACK → ACK → FIN for open ports and SYN → RST/ACK for closed ones.
3. **SYN scan.** `sudo python3 exploit/syn_scan.py 127.0.0.1 18200-18210`. In tcpdump, confirm that *your kernel* sends the RST after the SYN/ACK. The application never sees an `accept()`.
4. **Fingerprint.** Read the banners. SSH and many mail/FTP servers speak first. HTTP waits for a request, so the scanner sends a `HEAD /`. Which product versions leak?
5. **Exploit.** `python3 exploit/scan.py 127.0.0.1 18200-18260 --loot`.
6. **Patch** and re-run: `kill %1; python3 patched/services.py --base 18200 &`.
7. `bash test.sh`.

## Hints

<details><summary>Hint 1: why connect_ex instead of connect?</summary>

`connect_ex` returns the errno (0, `ECONNREFUSED`, `ETIMEDOUT`…) instead of raising, which makes classification cheap. Use a short timeout. A *filtered* port (a firewall silently dropping SYNs) shows up as a timeout, not a refusal.
</details>

<details><summary>Hint 2: making it fast</summary>

A scan is I/O bound. A thread pool of 64-256 workers is plenty for localhost. Real scanners (masscan, zmap) use a raw socket to send asynchronously and a separate receiver, and they keep no per-connection state.
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show</summary>

```
scanned 10 ports on 127.0.0.1: 3 open, 7 closed
  18200/tcp open   http: Server: nginx/1.24.0
  18202/tcp open   ssh: SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13
  18207/tcp open   debug-console: DEBUG CONSOLE v0.3 (dev build, no auth) - commands: env, quit
  [loot] DB_PASSWORD=hunter2-prod-7f3a
  [loot] STRIPE_KEY=sk_live_51Hx_lab_fake
EXPLOIT SUCCEEDED
```

The patch is a *configuration and design* change, not a code fix in the console:

```python
if os.environ.get("DEBUG_CONSOLE") == "1":                  # off by default
    d = tempfile.mkdtemp(prefix="debug-")                    # 0700 directory
    srv = socketserver.ThreadingUnixStreamServer(os.path.join(d, "console.sock"), Debug)
    os.chmod(path, 0o600)                                    # only the service user
```
plus redaction of secret-looking values.
</details>

## Why the patch works

The attack needed **reachability** (a TCP port), **no authentication**, and **secrets in reach**. The patch removes all three: there is no TCP listener at all (a Unix socket can't be reached over the network, and the filesystem ACL limits local access to the service's user), it's disabled unless explicitly enabled, and the output redacts secrets. Each one alone would have stopped this scanner. Together they are defense in depth.

**Not covered:** a local attacker who already runs as the service user can still use the console when it's enabled. Secrets in environment variables are also readable via `/proc/<pid>/environ` by the same user (Module 03). Move them to a secrets manager with short-lived credentials (Module 15).

## Detection idea

- **Inventory drift:** run a scheduled external and internal scan (`nmap -sS -p- --open`) and diff against an allowlist of expected listeners per host. Alert on new ports.
- **Host side:** `ss -lntup` in your fleet agent; alert on listeners bound to `0.0.0.0` that aren't in the service manifest.
- **Scan detection:** many SYNs from one source to many ports in a short window (firewall/NetFlow/Zeek `conn.log` with `S0`/`REJ` states). A connect scan also leaves completed connections in app logs that have no request.

## Stretch goals

1. Add UDP scanning. Why is it slow and ambiguous? (No handshake: silence means open *or* filtered; closed ports answer ICMP port unreachable, which is rate-limited by the kernel.)
2. Add service/version detection with probes, like `nmap -sV`.
3. Use `iptables -A INPUT -p tcp --dport 18205 -j DROP` and show that your scanner now reports *filtered* (timeout) for that port. Then use `REJECT --reject-with tcp-reset` and see it go back to *closed*.
4. Implement a FIN or Xmas scan with `syn_scan.py`'s packet builder and explain RFC 793's rule for closed vs open ports.
