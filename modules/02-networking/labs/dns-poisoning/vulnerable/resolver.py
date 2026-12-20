#!/usr/bin/env python3
"""
VULNERABLE caching DNS resolver (pre-2008 style).

Bugs, each of which removes entropy an off-path attacker would otherwise have to guess:
  1. Upstream queries always leave from ONE FIXED source port (--src-port).
  2. Transaction IDs are SEQUENTIAL (txid = previous + 1).
  3. The first packet on that port whose TXID matches is accepted. It does not check
     that the packet came from the server we asked, or that the question matches.
  4. Records are cached without a bailiwick check.

Together, an attacker who sees one TXID (by making us query a domain they control)
knows the next one, knows the port, and only needs to land a forged reply before the
real one arrives.

Usage: python3 resolver.py --port 18301 --upstream 18302 --src-port 18303 \
                           --delegate attacker.test=18304
"""
import argparse
import os
import random
import socket
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
import dnsmsg  # noqa: E402


class Resolver:
    def __init__(self, upstream_port, src_port, delegations):
        self.upstream = ("127.0.0.1", upstream_port)
        self.delegations = delegations                  # {"attacker.test": ("127.0.0.1", p)}
        self.cache = {}                                 # name -> (ip, expires)
        self.txid = random.randint(0, 0xFFFF)           # starts random... then increments
        self.out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.out.bind(("127.0.0.1", src_port))          # BUG 1: fixed source port

    def server_for(self, name):
        for zone, addr in self.delegations.items():
            if name == zone or name.endswith("." + zone):
                return addr
        return self.upstream

    def resolve(self, name):
        hit = self.cache.get(name)
        if hit and hit[1] > time.time():
            return hit[0], "cache"
        self.txid = (self.txid + 1) & 0xFFFF            # BUG 2: predictable TXID
        server = self.server_for(name)
        self.out.sendto(dnsmsg.query(self.txid, name), server)
        self.out.settimeout(2.0)
        deadline = time.time() + 2.0
        while time.time() < deadline:
            try:
                data, _src = self.out.recvfrom(512)     # BUG 3: _src never checked
            except socket.timeout:
                break
            try:
                r = dnsmsg.parse(data)
            except Exception:
                continue
            if r["id"] != self.txid:                    # the ONLY check
                continue
            for rname, ip, ttl in r["answers"]:         # BUG 4: cache whatever came back
                self.cache[rname] = (ip, time.time() + ttl)
            if r["answers"]:
                return r["answers"][0][1], "upstream"
            return None, "nxdomain"
        return None, "timeout"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--upstream", type=int, required=True)
    ap.add_argument("--src-port", type=int, required=True)
    ap.add_argument("--delegate", action="append", default=[], help="zone=port")
    a = ap.parse_args()
    deleg = {z: ("127.0.0.1", int(p)) for z, p in (d.split("=") for d in a.delegate)}
    res = Resolver(a.upstream, a.src_port, deleg)
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", a.port))
    print(f"vulnerable resolver on 127.0.0.1:{a.port} (upstream src port {a.src_port})", flush=True)
    while True:                                         # one query at a time, like a toy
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
