"""
dnsmsg.py - just enough of the DNS wire format (RFC 1035) for the lab.

Message layout:
  +---------------------+
  | Header   (12 bytes) |  ID(16) | QR Opcode AA TC RD RA Z RCODE (16) | QD AN NS AR counts (4x16)
  +---------------------+
  | Question            |  QNAME (labels) QTYPE(16) QCLASS(16)
  +---------------------+
  | Answer RRs          |  NAME TYPE CLASS TTL(32) RDLENGTH RDATA
  +---------------------+
  | Authority / Additional (unused here)
  +---------------------+

QNAME "bank.test" is encoded as length-prefixed labels: 04 'bank' 04 'test' 00.
Names in answers may use compression pointers: two bytes 11xxxxxx xxxxxxxx = offset.
"""
import socket
import struct

A, IN = 1, 1


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def decode_name(buf: bytes, off: int):
    labels, jumped, end = [], False, off
    for _ in range(128):                       # loop guard against pointer cycles
        n = buf[off]
        if n & 0xC0 == 0xC0:                   # compression pointer
            ptr = struct.unpack("!H", buf[off:off + 2])[0] & 0x3FFF
            if not jumped:
                end = off + 2
            off, jumped = ptr, True
            continue
        if n == 0:
            if not jumped:
                end = off + 1
            return ".".join(labels), end
        labels.append(buf[off + 1:off + 1 + n].decode())
        off += 1 + n
    raise ValueError("name too long / pointer loop")


def query(txid: int, name: str, qtype=A) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)        # RD=1
    return hdr + encode_name(name) + struct.pack("!HH", qtype, IN)


def response(txid: int, name: str, ip: str, ttl=300, qtype=A) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)        # QR=1 RD=1 RA=1
    q = encode_name(name) + struct.pack("!HH", qtype, IN)
    ans = struct.pack("!HHHIH", 0xC00C, A, IN, ttl, 4) + socket.inet_aton(ip)
    return hdr + q + ans


def parse(buf: bytes) -> dict:
    txid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", buf[:12])
    off = 12
    qname, off = decode_name(buf, off)
    qtype, qclass = struct.unpack("!HH", buf[off:off + 4])
    off += 4
    answers = []
    for _ in range(an):
        name, off = decode_name(buf, off)
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", buf[off:off + 10])
        off += 10
        rdata = buf[off:off + rdlen]
        off += rdlen
        if rtype == A and rdlen == 4:
            answers.append((name, socket.inet_ntoa(rdata), ttl))
    return {"id": txid, "qr": bool(flags & 0x8000), "rcode": flags & 0xF,
            "qname": qname, "qtype": qtype, "answers": answers}
