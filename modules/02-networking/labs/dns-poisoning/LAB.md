# Lab 02.2: DNS cache poisoning (and why source-port randomization exists)

**Difficulty:** Medium · **Time:** 2-3 hours · **Language:** Python 3 (stdlib)

## Goal

Poison a caching resolver from **off-path**: you never see its traffic to the real authoritative server. You only exploit the fact that it is *predictable*. Then patch the resolver with the RFC 5452 defenses and watch the same attack fail.

```
labs/dns-poisoning/
├── common/dnsmsg.py         DNS wire format (header, question, A records, compression)
├── common/upstream.py       legitimate authoritative server for bank.test (300 ms RTT)
├── vulnerable/resolver.py   fixed source port, sequential TXIDs, no response validation
├── patched/resolver.py      random port per query, CSPRNG TXID, 0x20, strict validation, bailiwick
├── exploit/poison.py        attacker NS + forged-response spray
└── test.sh
```

```
   client ──▶ resolver (--port) ──query──▶ upstream (bank.test)        [legit]
                  │      └───────query──▶ attacker NS (attacker.test)  [attacker-owned zone]
                  ▲
   attacker ══════╝  forged responses sprayed at the resolver's upstream source port
```

## Setup

```bash
cd modules/02-networking/labs/dns-poisoning
python3 common/upstream.py --port 18302 --delay 0.3 &
python3 vulnerable/resolver.py --port 18301 --upstream 18302 --src-port 18303 \
        --delegate attacker.test=18304 &
```

Query it with the helper (or `dig @127.0.0.1 -p 18301 bank.test` if you have dig):

```bash
python3 -c "import sys,socket;sys.path.insert(0,'common');import dnsmsg as d;s=socket.socket(2,2);s.sendto(d.query(7,'bank.test'),('127.0.0.1',18301));print(d.parse(s.recv(512)))"
```

## Steps

1. **Read `dnsmsg.py`** and hand-decode one packet. Capture one with `tcpdump -i lo -X udp port 18301`. Find the TXID, the flags (`0x0100` query with RD, `0x8180` response), the QNAME labels and the A record.
2. **Find the entropy.** In `vulnerable/resolver.py`, what does an off-path attacker have to guess for a forged response to be accepted? (TXID only: 16 bits, and it's sequential. The port is fixed. Source IP isn't checked.)
3. **Learn the state.** Owning a domain (`attacker.test`) lets you make the resolver talk to *your* server, which reveals its current TXID and source port. Run `poison.py` and read the first lines of its output.
4. **Race.** The real answer takes 300 ms. The spray takes microseconds. Run the full exploit:
   ```bash
   python3 exploit/poison.py --resolver 18301 --attacker-ns 18304
   ```
5. **Patch.** Restart with `patched/resolver.py` (same flags) and re-run. Read the resolver's log.
6. `bash test.sh`.

## Hints

<details><summary>Hint 1: what if TXIDs were random but the port was fixed?</summary>

Then you need ~2^16 forged packets per attempt, which is very feasible on a LAN. You'd lose most races, but Kaminsky's trick (below) gives you unlimited retries without waiting for the TTL to expire.
</details>

<details><summary>Hint 2: Kaminsky (2008)</summary>

Instead of poisoning `bank.test` itself (cached after one attempt, so one try per TTL), query random names `r123.bank.test`, `r124.bank.test`… Each one forces a new upstream query, giving a new race. The forged response contains an *authority/additional* section saying "the NS for bank.test is ns.evil with glue 6.6.6.6". A resolver that accepts in-bailiwick glue overwrites the delegation for the whole zone. The patched resolver's "only cache records for the exact name asked" is a deliberately strict version of the bailiwick rule.
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show</summary>

```
[*] resolver queried us: sport=18303 txid=4232
[*] resolver queried us: sport=18303 txid=4233
[*] source port fixed: True; txid step: 1
[*] sprayed 50 forged answers to port 18303 (txids 4234..4283)
[*] victim lookup bank.test -> 6.6.6.6
EXPLOIT SUCCEEDED: resolver cache poisoned
```

The patch (`patched/resolver.py`):

```python
txid  = secrets.randbits(16)                  # unpredictable
qname = randomize_case(name)                  # 0x20: bAnK.tEsT, must be echoed exactly
with socket.socket(AF_INET, SOCK_DGRAM) as out:
    out.bind(("127.0.0.1", 0))                # fresh random source port per query
    ...
    if (src != server or not r["qr"] or r["id"] != txid
            or r["qname"] != qname or r["qtype"] != A):
        continue                              # drop and keep waiting for the real one
    good = [rr for rr in r["answers"] if rr.name.lower() == name]   # bailiwick
```
</details>

## Why the patch works

An off-path forger must match **every** field the resolver checks without seeing the query: source IP/port of the server (known), destination port (now random, about 2^15 on Linux's default range), TXID (random, 2^16), and the exact case pattern of the name (0x20, 1 bit per letter: about 2^8 for `bank.test`). That is around 2^39 combinations to cover within one RTT, compared with about 2^0 before. Dropping invalid packets (instead of failing) means the attacker can't cheaply force retries, and the bailiwick rule stops a forged answer from planting records for other names.

**What it does NOT cover:**
- An **on-path** attacker (same Wi-Fi, compromised router, ISP) sees the query and copies the TXID/port/case. Only **DNSSEC** (the zone signs its records, and the validating resolver checks signatures up to the root's trust anchor) or an **authenticated encrypted channel** to a trusted resolver (**DoT/DoH**) helps there, and DoH/DoT only protect the stub → resolver leg.
- Fragmentation-based and side-channel attacks on port randomization (e.g. **SAD DNS**, 2020, which infers the open ephemeral port via ICMP rate-limit side channels). Mitigations: randomize ICMP rate limits (Linux did), DNS cookies (RFC 7873), DNSSEC.
- NAT devices that de-randomize source ports on the way out.

## Detection idea

- On the resolver: count responses dropped for TXID/port/question mismatch per upstream server. A sudden spike means someone is spraying (Unbound's `unwanted-reply-threshold` does exactly this and flushes the cache when it trips).
- Network: high volume of inbound UDP/53 responses to random high ports with no matching outbound query (Zeek `dns.log` with `rejected` / weird.log `dns_unmatched_reply`).
- Data: alert when a high-value name (your login domain) resolves to an IP outside your known ranges, from any resolver you control.

## Stretch goals

1. Make the patched resolver validate *fewer* things one at a time and compute the forger's expected number of packets for each configuration.
2. Implement Kaminsky-style random-subdomain queries and NS/glue records in the forged packets, plus a resolver that (wrongly) caches in-bailiwick glue. Then add the bailiwick fix.
3. As root, use a raw socket to forge the UDP source port as well (true spoofing) and show the patched resolver still holds thanks to port and TXID entropy.
4. Add DNS cookies (RFC 7873) to both sides.
