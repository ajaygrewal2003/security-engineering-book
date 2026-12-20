#!/usr/bin/env python3
"""
upstream.py - the legitimate authoritative name server for *.test (except attacker.test).

It answers after --delay seconds to model the network round trip to a real authoritative
server. That RTT is the attacker's race window: spoofed answers only have to arrive first.

Usage: python3 upstream.py --port 18302 [--delay 0.3]
"""
import argparse
import os
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dnsmsg  # noqa: E402

ZONE = {"bank.test": "93.184.216.34", "www.bank.test": "93.184.216.34",
        "mail.bank.test": "93.184.216.35"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--delay", type=float, default=0.3)
    a = ap.parse_args()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", a.port))
    print(f"upstream authoritative on 127.0.0.1:{a.port}", flush=True)

    def answer(data, addr):
        time.sleep(a.delay)
        q = dnsmsg.parse(data)
        ip = ZONE.get(q["qname"].lower())
        if ip:
            s.sendto(dnsmsg.response(q["id"], q["qname"], ip, ttl=300), addr)

    while True:
        data, addr = s.recvfrom(512)
        threading.Thread(target=answer, args=(data, addr), daemon=True).start()


if __name__ == "__main__":
    main()
