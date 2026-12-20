"""Lab DNS: makes a few fake hostnames resolvable without a real DNS server.

This simulates the *network environment*, not application logic. Both the
vulnerable and the patched app import it, just as both would use the same
resolver in production.

    attacker.lab -> 127.0.0.1   stands in for "an attacker-controlled public host"
                                (in the lab everything has to live on loopback)
    partner.lab  -> 127.0.0.1   an ALLOWLISTED partner hostname whose DNS now
                                points at an internal address (dangling record,
                                DNS takeover, or a partner pointing at 127.0.0.1)
"""
import socket

LAB_DNS = {"attacker.lab": "127.0.0.1", "partner.lab": "127.0.0.1"}
_real_getaddrinfo = socket.getaddrinfo


def _lab_getaddrinfo(host, *args, **kwargs):
    if isinstance(host, str) and host.lower().rstrip(".") in LAB_DNS:
        host = LAB_DNS[host.lower().rstrip(".")]
    return _real_getaddrinfo(host, *args, **kwargs)


socket.getaddrinfo = _lab_getaddrinfo
