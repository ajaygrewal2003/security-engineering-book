#!/usr/bin/env python3
"""
PATCHED caching DNS resolver. Same command-line interface as the vulnerable one
(--src-port is accepted for compatibility and ignored).

Fixes (RFC 5452 "Measures for Making DNS More Resilient against Forged Answers"):
  1. Source-port randomization: every upstream query uses a NEW socket bound to port 0,
     so the kernel picks a random ephemeral port (~28k possibilities on Linux).
  2. TXID from a CSPRNG (secrets), 16 bits. Combined with (1): ~2^30 guesses needed.
  3. Response validation: must come from the exact server address+port we queried,
     have QR=1, the same TXID, and echo the same question (name, type).
  4. 0x20 encoding: the query name's letters get random case (bAnK.TeSt). Servers echo
     the question verbatim, so a forger must also guess the case pattern (+1 bit/letter).
  5. Bailiwick: only cache records whose name is exactly the name we asked for.
  6. Wrong-looking packets are dropped and we keep waiting for the genuine reply,
     instead of failing (which would let an attacker force retries).

What this does NOT fix: an ON-path attacker (who sees our query) can still forge
answers. Only DNSSEC (signed records) or an encrypted, authenticated transport to a
trusted resolver (DoT/DoH) addresses that.
"""
import argparse
import os
import secrets
import socket
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
import dnsmsg  # noqa: E402


def randomize_case(name: str) -> str:
    return "".join(c.upper() if c.isalpha() and secrets.randbits(1) else c.lower() for c in name)


class Resolver:
    def __init__(self, upstream_port, delegations):
        self.upstream = ("127.0.0.1", upstream_port)
        self.delegations = delegations
        self.cache = {}
        self.rejected = 0

    def server_for(self, name):
        for zone, addr in self.delegations.items():
            if name == zone or name.endswith("." + zone):
                return addr
        return self.upstream

    def resolve(self, name):
        hit = self.cache.get(name)
        if hit and hit[1] > time.time():
            return hit[0], "cache"
        txid = secrets.randbits(16)                             # FIX 2
        qname = randomize_case(name)                            # FIX 4
        server = self.server_for(name)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as out:
            out.bind(("127.0.0.1", 0))                          # FIX 1: random port
            out.sendto(dnsmsg.query(txid, qname), server)
            deadline = time.time() + 2.0
            while (left := deadline - time.time()) > 0:
                out.settimeout(left)
                try:
                    data, src = out.recvfrom(512)
                except socket.timeout:
                    break
                try:
                    r = dnsmsg.parse(data)
                except Exception:
                    self.rejected += 1
                    continue
                if (src != server or not r["qr"] or r["id"] != txid       # FIX 3
                        or r["qname"] != qname or r["qtype"] != dnsmsg.A):
                    self.rejected += 1
                    print(f"  dropped forged/stray reply from {src} id={r['id']}", flush=True)
                    continue                                    # FIX 6: keep waiting
                good = [(n, ip, ttl) for n, ip, ttl in r["answers"]
                        if n.lower() == name]                   # FIX 5: bailiwick
                for n, ip, ttl in good:
                    self.cache[name] = (ip, time.time() + min(ttl, 86400))
                if good:
                    return good[0][1], "upstream"
                return None, "nxdomain"
        return None, "timeout"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--upstream", type=int, required=True)
    ap.add_argument("--src-port", type=int, default=0, help="ignored (randomized)")
    ap.add_argument("--delegate", action="append", default=[], help="zone=port")
    a = ap.parse_args()
    deleg = {z: ("127.0.0.1", int(p)) for z, p in (d.split("=") for d in a.delegate)}
    res = Resolver(a.upstream, deleg)
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", a.port))
    print(f"patched resolver on 127.0.0.1:{a.port}", flush=True)
    while True:
        data, client = srv.recvfrom(512)
        try:
            q = dnsmsg.parse(data)
        except Exception:
            continue
        ip, how = res.resolve(q["qname"].lower())
        print(f"  {client[1]} asked {q['qname']} -> {ip} ({how})", flush=True)
        if ip:
            srv.sendto(dnsmsg.response(q["id"], q["qname"], ip), client)


if __name__ == "__main__":
    main()
