# Module 02 cheat sheet: Networking for security engineers

> Plain-English notes for [Module 02](../modules/02-networking/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every important fact, number and lab answer is here, explained simply.
>
> **Spoiler note:** the lab answers (part 4) are written out in full.

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [Layers, envelopes and trust (README §1)](#31-layers-envelopes-and-trust-readme-1)
   - [Local network: Ethernet and ARP (§2)](#32-local-network-ethernet-and-arp-readme-2)
   - [IP and ICMP (§3)](#33-ip-and-icmp-readme-3)
   - [TCP and UDP (§4)](#34-tcp-and-udp-readme-4)
   - [Port scanning (§5)](#35-port-scanning-readme-5)
   - [DNS (§6)](#36-dns-readme-6)
   - [TLS 1.3 (§7)](#37-tls-13-readme-7)
   - [Firewalls and NAT (§8)](#38-firewalls-and-nat-readme-8)
   - [VPNs and WireGuard (§9)](#39-vpns-and-wireguard-readme-9)
   - [Reading traffic (§10)](#310-reading-traffic-readme-10)
4. [Labs, with full answers](#4-labs-with-full-answers)
5. [Commands to remember](#5-commands-to-remember)
6. [Defense in depth](#6-defense-in-depth)
7. [Common mistakes](#7-common-mistakes)
8. [Interview questions, with short answers](#8-interview-questions-with-short-answers)
9. [If you remember nothing else](#9-if-you-remember-nothing-else)

---

## 1. What this module is about

Every remote attack is, in the end, **bytes arriving on a network connection**. As a software engineer you usually see the network only through things like `fetch()`. Attackers work in the layers underneath: they lie about addresses, race fake answers into DNS, scan for forgotten open ports, and trick programs that don't check certificates.

This module goes down to the actual bytes of each protocol (Ethernet, ARP, IP, TCP, UDP, DNS, TLS 1.3). For each one it shows **what it trusts, how attackers abuse that trust, and what really fixes it** (and what only looks like a fix).

> **The one big idea:** the internet's basic protocols believe whatever they're told, and attackers lie. Never make a security decision based on network facts like an IP address, MAC address or port. Use cryptography (TLS, SSH, WireGuard, signatures) to prove who you're talking to, so you're safe even when the network is hostile.

**Before this module:** Module 01 (trust boundaries). Helpful tools: `tcpdump`, Wireshark, `nmap`, `dig`, `openssl`, `ss`, `ip`. Some exercises (raw sockets, tcpdump) need root, so use the `lab` VM or the container.

**After this module you should be able to:**
- Place any protocol, attack or defense on the right layer.
- Decode Ethernet, ARP, IPv4, TCP, UDP and DNS headers by hand from hex.
- Explain the TCP handshake and how SYN floods, RST injection and port scans use it.
- Find and exploit a forgotten service with a port scanner.
- Poison a weak DNS resolver, then fix it.
- Walk through the TLS 1.3 handshake and say exactly what a client must check about a certificate.
- Intercept a TLS client that skips checks, then fix it.
- Explain ARP spoofing, NAT, firewalls and VPNs, and design defenses that don't assume "the internal network is safe".

---

## 2. Key terms

| Term | Plain meaning |
|---|---|
| **Packet / frame** | One chunk of data sent over the network. "Frame" is the name at the Ethernet (local) layer. |
| **Header** | The label at the front of a packet: addresses, sizes, flags. Like the writing on an envelope. |
| **Payload** | The contents inside the packet, after the header. |
| **Encapsulation** | Each layer wraps the layer above in its own header, like envelopes inside envelopes. |
| **MAC address** | A device's hardware address on the local network, e.g. `aa:bb:cc:00:00:01`. 6 bytes. |
| **IP address** | A computer's address on the internet, e.g. `93.184.216.34`. IPv4 = 4 bytes, IPv6 = 16 bytes. |
| **Port** | A number (0 to 65535) that says which program on a computer the data is for. 443 = HTTPS, 22 = SSH, 53 = DNS. |
| **Socket** | A program's connection endpoint: IP + port + protocol. |
| **4-tuple** | The four values that identify one TCP connection: source IP, source port, destination IP, destination port. |
| **Gateway / router** | The device that forwards your traffic off the local network to the internet. |
| **Switch** | The box devices plug into on a local network. It forwards frames to the right port. |
| **LAN / segment** | One local network (your home Wi-Fi, one office floor). |
| **On-path** | The attacker sits in the middle of your traffic and can **see** it (and change it). Also called man-in-the-middle (**MITM**). |
| **Off-path** | The attacker **can't see** your traffic, so they must guess values to fake packets. |
| **Spoofing** | Faking a value, like the "from" address of a packet. |
| **Plaintext / ciphertext** | Readable data / encrypted (scrambled) data. |
| **Handshake** | The opening messages two sides exchange to set up a connection. |
| **DoS / DDoS** | Denial of service: making something unavailable. "Distributed" = from many machines at once. |
| **Resolver** | The DNS server that looks names up for you (like 8.8.8.8). |
| **TTL** | Time to live. In IP: a hop counter. In DNS: how many seconds an answer may be cached. Same name, two different meanings. |
| **CA** | Certificate Authority: a trusted organization that signs certificates. |
| **Certificate** | A digital ID card that ties a public key to a name (like `bank.test`), signed by a CA. |
| **SNI** | Server Name Indication: the website name the client sends at the start of TLS, in plaintext. |
| **SSRF** | Server-Side Request Forgery: tricking a server into making requests for you (Module 10). |
| **Egress / ingress** | Outgoing / incoming traffic. |
| **RFC** | "Request for Comments": the official documents that define internet protocols (e.g. RFC 793 = TCP). |
| **Entropy** | How much an attacker would have to guess. 16 bits of entropy = 2^16 = 65,536 possibilities. |

---

## 3. Topic by topic

### 3.1 Layers, envelopes and trust (README §1)

#### OSI vs TCP/IP (§1.1)

Networking is split into **layers**. Each layer has one job and doesn't care how the others do theirs. Think of mailing a letter: you write it, put it in an addressed envelope, the post office routes it, and a truck drives it down the street.

There are two ways of counting the layers. **OSI has 7 layers** and is a *teaching* model. **TCP/IP has 4 layers** and is what's actually built. They describe the same thing.

| OSI # | OSI name | TCP/IP layer | Job | Examples | Mail analogy |
|---|---|---|---|---|---|
| 7, 6, 5 | Application, Presentation, Session | **Application** | What's being said | HTTP, DNS, SSH, TLS | The letter |
| 4 | Transport | **Transport** | Which program, reliable delivery | TCP, UDP, QUIC (runs on UDP) | The apartment number |
| 3 | Network | **Internet** | Which computer, anywhere in the world | IPv4, IPv6, ICMP | Street address and route |
| 2, 1 | Data link, Physical | **Link** | Next device on the local network; the actual wire or radio | Ethernet, Wi-Fi, ARP | The local delivery truck |

**TLS** sits between transport and application, and people argue about its layer. It doesn't matter: just know it wraps the application data in encryption.

**Layer numbers as shorthand** (security people say these all the time):
- **"L4 load balancer"** looks only at IP addresses and ports. It's fast but can't read requests. Like a mail sorter that only reads the envelope.
- **"L7 WAF"** (Web Application Firewall) opens and reads the HTTP request, so it can spot attacks like SQL injection.
- **"L2 attack"** (like ARP spoofing) only works on the *same local network*, because layer 2 only reaches the local network.

#### Encapsulation (§1.2)

When your code sends `GET / ...`, each layer wraps it in its own header. On the wire, from outside to inside:

| Part | Size | What's in it |
|---|---|---|
| **Ethernet header** | 14 bytes | Destination MAC, source MAC, EtherType (what's inside) |
| **IPv4 header** | 20+ bytes | Source and destination IP, TTL, protocol, checksum |
| **TCP header** | 20+ bytes | Source and destination port, sequence/ack numbers, flags, window |
| **TLS record** | varies | Your HTTP request, **encrypted** |
| **FCS** | 4 bytes | A checksum at the very end so the network card can spot corruption |

**The security lesson: TLS only protects the innermost part.** Everything outside it is readable by anyone on the path, because the network needs it to deliver the packet. Like a sealed letter: nobody can read the letter, but anyone handling it can read the envelope.

Even with HTTPS, an observer can still see:
- MAC addresses (on the local network) and **IP addresses** (which server you talk to)
- **Ports** (443 means web)
- TCP flags (when connections open and close)
- **Packet sizes and timing** (sometimes enough to work out which page you loaded, or even keystrokes)
- **SNI, the website name**, e.g. `bank.com`
- In TLS 1.2 and older, the server's **certificate** too

And unless something else protects them, all those outer fields can be **forged** (faked).

> **Note:** the SNI (the website name) is visible in **every** TLS version, TLS 1.3 included. TLS 1.3 encrypts the *certificate*, not the SNI. Hiding the SNI needs **ECH** (Encrypted Client Hello), which only some browsers and servers support.

#### The old protocols trust everyone (§1.3)

The core internet protocols were designed in the 1970s and 80s for a small, cooperative network of researchers. Most of them **believe whatever you say about yourself**.

| Protocol | Checks who the sender is? | What attackers do with that |
|---|---|---|
| **Ethernet** | No. You declare your own MAC. | MAC spoofing; CAM table flooding |
| **ARP** | No | ARP spoofing, which puts the attacker on-path on a LAN |
| **IP** | No. You write your own "from" address. | IP spoofing for one-way attacks (DoS reflection, blind injection) |
| **TCP** | Only weakly: "you can see my sequence numbers" | Off-path injection if starting numbers are predictable; on-path attackers can inject freely |
| **UDP** | No | Spoofing is trivial; reflection/amplification DDoS |
| **DNS (classic)** | Only a 16-bit ID number plus the port | Cache poisoning |
| **BGP** (how ISPs share internet routes) | No, unless RPKI is used | Route hijacks (whole IP ranges stolen) |

**Everything modern is a retrofit** that bolts cryptographic proof on top: **TLS** (websites), **SSH** (remote login), **WireGuard** (VPN), **DNSSEC** (signed DNS), **RPKI** (signed route ownership).

**The design rule:** never make a security decision based on network-layer identity (IP, MAC, port) alone. Authenticate with cryptography at the application or transport layer.

> **Interview tip: "Is IP-allowlisting a security control?"**
> It *helps*: fewer sources can even reach the service (less attack surface, defense in depth). But it **isn't authentication**, because:
> 1. Source IPs can be spoofed for one-way traffic.
> 2. IPs are shared: offices and homes share one public IP (NAT), proxies and cloud services share outgoing IPs with thousands of others.
> 3. Anything compromised *inside* the allowed range gets in.
>
> One-liner: *an IP allowlist is a fence, not a lock.*

---

### 3.2 Local network: Ethernet and ARP (README §2)

#### The Ethernet frame (§2.1)

| Byte position | Field | Meaning |
|---|---|---|
| 0–5 | **dst MAC** | Which device it's going to |
| 6–11 | **src MAC** | Which device it's from |
| 12–13 | **type** (EtherType) | What's inside |
| 14 to 14+N | **payload** | 46 to 1500 bytes. 1500 is the **MTU** (maximum transmission unit) |
| last 4 | **FCS** (CRC32) | Corruption check |

EtherType values to recognize:
- `0x0800` = IPv4
- `0x86DD` = IPv6
- `0x0806` = ARP
- `0x8100` = a VLAN tag (802.1Q) follows

**How a switch works.** It watches the *source* MAC of every frame and notes which port it arrived on. That list is the **CAM table**. When a frame is addressed to a MAC, it sends it only to that MAC's port. Like a mail room that learns which apartment each person lives in.

**Three attacks on switches:**

| Attack | How it works | Fix |
|---|---|---|
| **MAC flooding** | Send frames from thousands of random fake MACs. The CAM table fills up, and many switches "fail open" into **hub mode**, sending every frame to every port. Now the attacker sees everyone's traffic. | **Port security**: a maximum number of MACs per port |
| **MAC spoofing** | Copy someone else's MAC to get past MAC-based "authentication" (hotel/café captive portals, MAC allowlists) | **802.1X** (using EAP): devices must prove themselves with a password or certificate before the port works |
| **VLAN hopping** | VLANs split one switch into separate virtual networks. Two tricks to jump into one you shouldn't reach: **double-tagging** (outer tag = the *native VLAN*, which the first switch strips; inner tag = target VLAN, which the next switch obeys; one-way only) or **switch spoofing via DTP** (pretend to be a switch and ask to become a *trunk*, a link that carries all VLANs) | Don't use the native VLAN for user ports; disable DTP |

#### ARP: how a computer finds a MAC (§2.2)

On a local network, frames are delivered by MAC, not IP. So to send to `192.168.1.1` (the router), your computer first needs its MAC. ARP solves this:

1. Your computer **broadcasts** to everyone (`ff:ff:ff:ff:ff:ff`): *"Who has 192.168.1.1? Tell 192.168.1.20."*
2. The router replies to you only (**unicast**): *"192.168.1.1 is at aa:bb:cc:00:00:01."*
3. Your computer **caches** it: `192.168.1.1 → aa:bb:cc:00:00:01`. See your cache with `ip neigh show`.

The ARP packet is **28 bytes** (for IPv4 over Ethernet), inside an Ethernet frame with type `0x0806`:

| Field | Value | Meaning |
|---|---|---|
| HTYPE | 1 | Hardware is Ethernet |
| PTYPE | 0x0800 | Protocol is IPv4 |
| HLEN | 6 | MACs are 6 bytes |
| PLEN | 4 | IPv4 addresses are 4 bytes |
| OPER | 1 or 2 | 1 = request ("who has?"), 2 = reply ("is at") |
| Sender MAC (6) + Sender IP (4) | | Who's sending |
| Target MAC (6) + Target IP (4) | | Who it's about |

#### ARP spoofing / ARP cache poisoning (§2.3)

**Why it works:** ARP has **no authentication**, and most systems accept replies they never asked for (**gratuitous ARP**) and update their cache.

**The attack** (attacker on the same LAN):
1. Tell the **victim**: "the gateway's IP is at **my** MAC."
2. Tell the **gateway**: "the victim's IP is at **my** MAC."
3. Turn on **`ip_forward`** so traffic still flows through. The victim notices nothing.

Before: `victim → gateway`. After: `victim → attacker → gateway`, and `gateway → attacker → victim`. The attacker is now **on-path** in both directions.

The exploit with scapy (only on a lab network you own):

```python
from scapy.all import ARP, Ether, sendp
pkt = Ether(dst=victim_mac) / ARP(op=2, psrc=gateway_ip, hwsrc=my_mac, pdst=victim_ip, hwdst=victim_mac)
sendp(pkt, iface="eth0", inter=2, loop=1)
```
- `/` means "put this inside that".
- `op=2` = an ARP *reply*. `psrc=gateway_ip, hwsrc=my_mac` is **the lie**: "the gateway's IP is at my MAC".
- `inter=2, loop=1` resends it every 2 seconds forever, to beat the victim's cache refreshing with the real answer.

**What being on-path gets the attacker:** everything not cryptographically protected:
- plaintext HTTP (pages, forms, passwords)
- DNS (and the ability to give fake answers)
- SMB (Windows file sharing) without signing
- LLMNR / NBT-NS (Windows name-lookup broadcasts the attacker can answer, tricking PCs into sending login hashes)
- plus the chance to *try* a TLS MITM, which works only against clients that don't verify certificates (lab 02.3)

**Defenses (use several):**

| Defense | How it works | Limit |
|---|---|---|
| **Dynamic ARP Inspection (DAI)** | The switch drops ARP replies that don't match its DHCP snooping table (IP ↔ MAC ↔ port) | Needs managed switches with DHCP snooping |
| **Static ARP entries** | Hard-code the gateway's MAC on critical hosts | Doesn't scale; breaks when hardware changes |
| **802.1X + port security** | Only authenticated devices can join | An insider or a hacked authenticated device |
| **Private VLANs / client isolation** (Wi-Fi) | Clients can't talk to each other at layer 2 | The gateway is still a target |
| **End-to-end encryption with authentication** (TLS, SSH, WireGuard) | Being on-path only gets ciphertext | Metadata still leaks; clients that skip verification are still exposed |

The last row is the strongest, because it still works when the network is compromised.

**Detecting it:** `arpwatch`, or an IDS like **Zeek** or **Suricata**, alerting on:
- the gateway's IP → MAC mapping changing
- lots of gratuitous ARP replies from one MAC
- two IPs mapping to the same MAC

**IPv6 has the same problem.** It uses **Neighbor Discovery (NDP)** instead of ARP, which is also unauthenticated: NDP spoofing and **rogue Router Advertisements** ("I'm the router!"). Defenses: **RA Guard** and **SEND**. The tool **mitm6** abuses Windows having IPv6 *enabled but unmanaged*: it answers DHCPv6 requests and makes itself the victim's DNS server.

---

### 3.3 IP and ICMP (README §3)

#### The IPv4 header (§3.1)

Normally **20 bytes** (5 rows of 4 bytes). The diagram numbers are bit positions, 32 per row.

| Field | Meaning |
|---|---|
| **Version** | `4` for IPv4 |
| **IHL** | Header length in 4-byte units. `5` → 5 × 4 = **20 bytes** |
| **DSCP/ECN** | Priority and congestion hints (not security-relevant) |
| **Total Length** | Size of the whole packet |
| **Identification** | ID used to reassemble fragments |
| **Flags** | Includes **DF** = "Don't Fragment" |
| **Fragment Offset** | Where this fragment goes in the original packet |
| **Time to Live (TTL)** | Hop counter (see below) |
| **Protocol** | What's inside: **1 = ICMP, 6 = TCP, 17 = UDP, 50 = ESP** (IPsec VPN), **47 = GRE** (tunnels) |
| **Header Checksum** | Catches accidental damage. It does **not** stop deliberate tampering. |
| **Source Address** | From |
| **Destination Address** | To |

**Decoding the README's example:** `45 00 00 3c 1c 46 40 00 40 06 b1 e6 c0 a8 01 14 5d b8 d8 22`

| Bytes | Field | Decoded |
|---|---|---|
| `45` | Version + IHL | IPv4, 20-byte header |
| `00` | DSCP/ECN | normal |
| `00 3c` | Total length | 0x3c = 60 bytes |
| `1c 46` | ID | just an ID |
| `40 00` | Flags + offset | **DF set**, offset 0 |
| `40` | TTL | 0x40 = 64 (typical Linux) |
| `06` | Protocol | TCP |
| `b1 e6` | Checksum | |
| `c0 a8 01 14` | Source | 192.168.1.20 |
| `5d b8 d8 22` | Destination | 93.184.216.34 |

**The three security-relevant fields:**

**1. Source address: anyone can fake it.** Routers don't check it. The catch: replies go to the fake address, so spoofing works only for **one-way** traffic (you never see the reply). That's enough for **reflection/amplification DDoS**:
1. Write the **victim's** IP as the source.
2. Send a *small* request to a UDP service that sends a *big* reply.
3. The service ("reflector") sends the big reply to the victim. Do it with thousands of reflectors.

Amplifiers named in the README: **DNS ANY**, **NTP monlist**, and **memcached, at up to 50,000×** amplification.

Fix at ISPs: **BCP 38 ingress filtering**. Each network drops packets leaving it whose source address isn't one of its own customers' addresses. If every ISP did this, spoofing would mostly stop. Many don't.

**2. TTL: the hop counter.** Each router subtracts 1. At 0, the packet is dropped and the router sends back ICMP "Time Exceeded".
- **traceroute** maps a path by sending packets with TTL 1, 2, 3… and listening for each router's "Time Exceeded".
- **OS fingerprinting** from starting TTLs: **64 = Linux** (and macOS), **128 = Windows**, **255 = network gear**. A reply arriving with TTL 117 probably started at 128 and crossed 11 hops, so it's probably Windows.

**3. Fragmentation (ID, flags, offset).** Big packets can be split and reassembled. Historically a source of trouble:
- **IDS evasion:** overlapping fragments get reassembled differently by the IDS and by the target host, so the IDS sees something harmless while the host sees the attack.
- **Teardrop-style crashes:** malformed overlapping fragments crashed old systems.
- **DNS cache poisoning via fragments:** forge the *second* fragment of a large DNS response. Only the first fragment carries the TXID, so the forged second half has nothing to check.

Modern guidance: **avoid fragmentation and set DF**.

#### Private and special addresses (§3.2)

| Range | Use | Security note |
|---|---|---|
| `10.0.0.0/8`, `172.16.0.0/12` (172.16–172.31), `192.168.0.0/16` | **RFC 1918 private** (home, office, cloud VPC) | Not routable on the internet, but **not trusted** either. Anything inside can reach them. |
| `127.0.0.0/8`, `::1` | **Loopback** ("this machine") | An SSRF target (Module 10). E.g. `http://127.0.0.1:2375` is the **Docker API** = full control of the host. |
| `169.254.0.0/16` | **Link-local** | `169.254.169.254` is the **cloud metadata service**, which hands out cloud credentials. The **#1 SSRF target** (Module 13). |
| `100.64.0.0/10` | **CGNAT** (carrier-grade NAT) | Used by ISPs and by Tailscale. Nothing special security-wise. |
| `0.0.0.0` | "**All interfaces**" when a server binds | `bind("0.0.0.0")` exposes the service on every network. The lab services bind `127.0.0.1` instead. |

(`/8` etc. is **CIDR notation**: how many leading bits are fixed. `/8` = the first number is fixed, so `10.x.x.x`.)

#### ICMP: network status messages (§3.3)

| Type | Meaning | Security relevance |
|---|---|---|
| **Echo** (types 8/0) | "Are you there?" / "Yes" | `ping` |
| **Destination Unreachable** (type 3) | "Can't deliver" | **Code 3 = port unreachable** is how UDP scanners detect *closed* UDP ports |
| **Time Exceeded** (type 11) | "TTL ran out" | `traceroute` |
| **Redirect** (type 5) | "Use that other router instead" | An attacker can fake it to **reroute your traffic**. Disable: `net.ipv4.conf.all.accept_redirects=0` |

**Don't block all ICMP.** "Fragmentation Needed" messages are how **Path MTU Discovery** works (finding the largest packet size a path can carry). Block them and large transfers **hang mysteriously** while small ones work. Filter selectively.

---

### 3.4 TCP and UDP (README §4)

#### The TCP header (§4.1)

Normally 20 bytes.

| Field | Meaning |
|---|---|
| **Source Port / Destination Port** | Which program, on each end |
| **Sequence Number** | "This data starts at byte number X." Keeps data in order. |
| **Acknowledgment Number** | "I've received everything up to byte Y; send Y next." |
| **Offset** | Header length |
| **Rsv** | Reserved |
| **Flags** | 8 on/off switches (below) |
| **Window** | How much more data the receiver can accept right now (flow control) |
| **Checksum** | Damage check |
| **Urgent Pointer** | Rarely used |
| **Options** | **MSS** (largest chunk I accept), **SACK** (selective ack: which pieces I already have), window scale, timestamps |

**The flags byte**, from high bit to low: `CWR ECE URG ACK PSH RST SYN FIN`

| Flag | Bit value | Meaning |
|---|---|---|
| CWR | 0x80 | Congestion window reduced |
| ECE | 0x40 | Congestion notification echo |
| URG | 0x20 | Urgent pointer is valid |
| **ACK** | 0x10 | "I'm acknowledging" |
| **PSH** | 0x08 | Hand this to the app now |
| **RST** | 0x04 | **Reset: kill this connection now** (hang up) |
| **SYN** | 0x02 | "Let's start a connection" |
| **FIN** | 0x01 | "I'm finished sending" (polite goodbye) |

Combinations you'll see in Wireshark and scanner output: **SYN = 0x02, ACK = 0x10, SYN|ACK = 0x12, RST = 0x04, RST|ACK = 0x14, FIN|ACK = 0x11**.

#### Handshake and teardown (§4.2)

**Opening: the three-way handshake** (like starting a phone call):
1. Client → Server: **SYN, seq=x**. "Want to talk? I'll number from x." The server is now **SYN_RCVD**: a *half-open* connection held in the **SYN queue**.
2. Server → Client: **SYN/ACK, seq=y, ack=x+1**. "Sure. Got your x. I'll number from y."
3. Client → Server: **ACK, seq=x+1, ack=y+1**. "Got your y." Now **ESTABLISHED**; the connection moves to the **accept queue** until the program calls `accept()`.

Each side proves it received the other's message by echoing the number +1. That's TCP's only (weak) proof of who you're talking to.

**Closing** (each side says goodbye separately):
1. Client: **FIN** → server goes to **CLOSE_WAIT**
2. Server: **ACK**
3. Server: **FIN** → server goes to **LAST_ACK**
4. Client: **ACK** → server is **CLOSED**

The side that closed first waits in **TIME_WAIT** for **2 × MSL** (MSL = maximum segment lifetime, how long a stray packet can survive in the network) before forgetting the connection, so a late packet from the old connection can't confuse a new one.

#### The state machine (§4.3)

A connection is always in exactly one **state**. The paths that matter:
- **Server:** `CLOSED → LISTEN` (passive open) `→ SYN_RCVD` (got SYN, sent SYN/ACK) `→ ESTABLISHED` (got the ACK)
- **Client:** `CLOSED → SYN_SENT` (active open, sent SYN) `→ ESTABLISHED` (got SYN/ACK, sent ACK)
- **Closing first:** `ESTABLISHED → FIN_WAIT_1 → FIN_WAIT_2 → TIME_WAIT → CLOSED`
- **Closing second:** `ESTABLISHED → CLOSE_WAIT → LAST_ACK → CLOSED`

**The key security rule:** a **RST** with an *acceptable sequence number*, in any synchronized state, sends the connection **straight to CLOSED**. So anyone who can forge a believable RST can kill your connection.

See real states with `ss -tan`.

#### How TCP breaks (§4.4)

| Attack | How it works | Defense |
|---|---|---|
| **SYN flood** | Send huge numbers of SYNs (often with spoofed sources) and never send the final ACK. The SYN queue fills with half-open entries, so real users' SYNs get dropped. Like prank reservations filling every table. | **SYN cookies**: the server stores *nothing*. It encodes the connection state in its own starting sequence number y (a keyed hash ("MAC") of the 4-tuple, plus a time counter and the MSS). Only when an ACK comes back with y+1 does it check the hash and create the connection. Linux: `net.ipv4.tcp_syncookies=1`. For huge floods: upstream scrubbing and anycast. |
| **Off-path injection / hijack** | The attacker can't see your traffic, so they **guess** the sequence number to inject data or a RST. **Kevin Mitnick (1994)** did this because starting numbers (ISNs) were predictable. | **Random ISNs** (RFC 6528). **RFC 5961 "challenge ACK"**: a blind RST or SYN must match the sequence number *exactly*; near-misses get a challenge instead. Ultimately **TLS**: injected bytes fail TLS's integrity check (its MAC). |
| **On-path RST injection** | An attacker who sees the traffic sends RST to both ends. Used by **national firewalls for censorship**. | **TLS can't stop it**, because TCP headers aren't authenticated. **QUIC** encrypts and authenticates most transport headers, so it can. |
| **Side channels** | **CVE-2016-5696:** Linux had one *global* rate limit on challenge ACKs. By watching it, an off-path attacker could tell whether a guessed connection existed, and then hijack it. | Randomized limits (fixed in **Linux 4.7**) |
| **Slowloris** | An application-layer attack shaped like TCP: open many connections and send headers *very slowly*, never finishing. The server runs out of connection slots. | Timeouts, per-IP connection limits, event-driven servers (e.g. nginx), reverse-proxy buffering |

#### UDP (§4.5)

The UDP header is only **8 bytes**: source port, destination port, length, checksum. **No handshake, no sequence numbers, no state.** TCP is a phone call; UDP is shouting across a room. Used where speed matters: DNS, video calls, games.

**Why it matters for security:** with no handshake, a spoofed source IP **costs nothing**, and a single forged packet gets a full reply sent to whoever was impersonated. So UDP is the basis of:
- **reflection/amplification DDoS**
- **off-path DNS spoofing** (§6)

**QUIC** (HTTP/3) runs over UDP but defends itself:
- **Address validation with Retry tokens:** the server sends a token; only a client really at that address can send it back.
- **3× anti-amplification limit:** until the client's address is validated, the server sends at most 3 times what it received.

---

### 3.5 Port scanning (README §5)

A **port scan** answers "what is listening, and what is it?" It's the first step of nearly every external attack, and of every attack-surface inventory you run on yourself. Think: knocking on every door of a building.

Three results per port:
- **Open:** a program answered.
- **Closed:** the computer said "nobody's here" (a RST).
- **Filtered:** no answer at all, usually because a firewall silently dropped the knock.

#### Scan types (§5.1)

| Scan | What it sends | Open | Closed | Filtered | Needs root? | Notes |
|---|---|---|---|---|---|---|
| **TCP connect** (`nmap -sT`) | Full handshake via `connect()` | connect succeeds | `ECONNREFUSED` (got RST) | timeout | **No** | The application sees and can **log** the connection; slower |
| **SYN / half-open** (`nmap -sS`) | SYN only; read reply; never ACK | SYN/ACK | RST/ACK | no reply or ICMP unreachable | **Yes** (raw socket) | nmap's default as root. The app's `accept()` never returns, so it often isn't logged |
| **UDP** (`nmap -sU`) | Empty or protocol-specific payload | a reply (or silence) | ICMP port unreachable | silence | Yes | **Slow** (ICMP replies are rate-limited) and **ambiguous** (silence = open *or* filtered) |
| **FIN / NULL / Xmas** | Odd flag combos (FIN only / no flags / FIN+PSH+URG) | no reply | RST (per RFC 793) | no reply | Yes | Gets past some simple stateless filters. **Windows replies RST to everything**, so it's useless against Windows |
| **ACK** (`nmap -sA`) | ACK only | RST (unfiltered) | RST (unfiltered) | no reply | Yes | Maps **firewall rules**, not open ports |
| **Idle / zombie** (`nmap -sI`) | Spoofed SYNs, then watch a third host's IP-ID counter | — | — | — | Yes | Scans **without sending from your own IP**. The innocent third host's ID counter reveals whether it had to reply |

#### How it works in code (§5.2)

**Connect scanner** (from the lab):
```python
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)   # IPv4, TCP
s.settimeout(0.5)                                        # wait at most 0.5 s
rc = s.connect_ex((host, port))     # the OS does SYN → SYN/ACK → ACK; returns an error code instead of crashing
if rc == 0:                    state = "open"; banner = s.recv(256)   # read what the service says first
elif rc == errno.ECONNREFUSED: state = "closed"      # got RST
else:                          state = "filtered"    # timeout / unreachable
```
A **banner** is the first thing a service says, which often names the product and version (e.g. `SSH-2.0-OpenSSH_9.6p1`). SSH, SMTP and FTP speak first; HTTP waits, so the scanner nudges it with `HEAD / HTTP/1.0`.

**SYN scanner** (`exploit/syn_scan.py`) builds the TCP header by hand:
```python
hdr = struct.pack("!HHIIHHHH", sport, dport, seq, 0, (5 << 12) | SYN, 64240, 0, 0)
pseudo = struct.pack("!4s4sBBH", inet_aton(src), inet_aton(dst), 0, 6, len(hdr))
hdr = hdr[:16] + struct.pack("!H", checksum(pseudo + hdr)) + hdr[18:]
raw.sendto(hdr, (dst, 0))
```
- `struct.pack` turns numbers into raw bytes. `!` = network byte order; `H` = 2 bytes, `I` = 4 bytes.
- The values in order: source port, destination port, sequence number, ack (0), `(5 << 12) | SYN` (header length 5 words = 20 bytes, plus the SYN flag), window 64240, checksum 0 for now, urgent 0.
- TCP's checksum also covers a **pseudo-header** (source IP, destination IP, zero, protocol 6, length), built on the second line.
- The checksum is then slotted into bytes 16–17.
- Replies: **SYN/ACK = open, RST = closed**. Your own kernel sends a RST back after the SYN/ACK, because it has no socket for this hand-made connection. That's why it's "half-open".

#### The bug it finds: forgotten listeners (§5.3)

```python
# vulnerable/services.py: a dev-only console that shipped to production
serve(a.base + 7, Debug)          # TCP, no auth, `env` prints DB_PASSWORD
```
Scan, find it, loot it:
```
$ python3 exploit/scan.py 127.0.0.1 18200-18260 --loot
  18207/tcp open   debug-console: DEBUG CONSOLE v0.3 (dev build, no auth)
  [loot] DB_PASSWORD=hunter2-prod-7f3a
EXPLOIT SUCCEEDED
```
**The fix:** off by default; when enabled, listen on a **Unix-domain socket** (a special file, not a network port) inside a **0700** directory (only the owner can enter); and redact secrets in the output.
```python
if os.environ.get("DEBUG_CONSOLE") == "1":
    srv = socketserver.ThreadingUnixStreamServer(os.path.join(mkdtemp(), "console.sock"), Debug)
```
**Why it works:** no network reachability means no network attacker.

**Real-world versions of this mistake** (all have caused real breaches):
- Java **JMX/RMI** (remote management)
- Node **`--inspect=0.0.0.0`** (debugger open to the network = run any code)
- Spring Boot **Actuator** `/env` and `/heapdump` (leak config and memory)
- **Redis, Elasticsearch, MongoDB** with no auth on `0.0.0.0`
- **Docker API on port 2375**
- **Kubelet on port 10250** (Kubernetes node control)
- **Jupyter** without a token

**Detecting it in production:**
- Continuous **external attack-surface scanning**: your own `nmap`/`masscan`, or monitoring **Shodan/Censys** (internet-wide scan search engines) for your IP ranges. Diff the results against an **allowlist** of expected services.
- `ss -lntp` from a host agent.
- Analysis of cloud security groups.

**In production:** bind to `127.0.0.1` or a Unix socket by default, and make "listen on all interfaces" an explicit, reviewed choice. Reach debug ports only through authenticated tunnels: `kubectl port-forward` or SSH tunnels.

---

### 3.6 DNS (README §6)

DNS is the internet's **phone book**: it turns `www.bank.test` into `93.184.216.34`.

#### How a lookup works (§6.1)

Three players:
1. **Stub** (your laptop): the code calls `getaddrinfo()`; the resolver's address comes from `/etc/resolv.conf`.
2. **Recursive resolver**: does the searching and **caches** answers. E.g. your ISP's, Google `8.8.8.8`, Cloudflare `1.1.1.1`, a corporate one, or your cloud VPC's.
3. **Authoritative servers**: the official source for each domain.

On a cache miss, the resolver walks down the tree:
1. Asks the **root (`.`)** about `www.bank.test` → "ask the `.test` name server: `a.nic.test`"
2. Asks the **`.test` TLD** server → "ask `bank.test`'s name server: `ns1.bank.test`" (plus its IP, called **glue**)
3. Asks **`ns1.bank.test`** → "`www.bank.test A 93.184.216.34`, **TTL 300**"
4. Caches it for 300 seconds and answers the laptop.

Two security facts:
- The stub **trusts whatever its resolver says**. It usually doesn't validate DNSSEC itself.
- **Caching is what makes poisoning so valuable:** one forged answer serves **every user of that resolver** until the TTL expires.

#### The message format (§6.2, RFC 1035)

**Header, 12 bytes:**

| Field | Meaning |
|---|---|
| **ID (TXID)** | 16-bit number matching a reply to its question. A main defense against forgery. |
| **QR** | 0 = query, 1 = response |
| **Opcode** | Kind of query (normally standard) |
| **AA** | Authoritative answer |
| **TC** | Truncated: too big for UDP, retry over TCP |
| **RD** | Recursion desired ("please look it up for me") |
| **RA** | Recursion available |
| **Z** | Reserved |
| **RCODE** | Result code (0 = OK, 3 = NXDOMAIN "no such name") |
| **QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT** | How many questions, answers, authority records, additional records follow |

Common flag values: **`0x0100`** = a query with RD set; **`0x8180`** = a normal response (QR, RD, RA set).

**Question:** QNAME, QTYPE, QCLASS. Names are written as length-prefixed labels: `bank.test` = `04 'bank' 04 'test' 00`. **QTYPE `00 01` = A** (IPv4 address). **QCLASS `00 01` = IN** (internet).

**Answer record:** NAME, TYPE, CLASS, TTL (4 bytes), RDLENGTH (2 bytes), RDATA (the IP). NAME is often **`c0 0c`**, a *compression pointer* meaning "same name as at byte offset 12" (where the question's name starts).

**Example query, 27 bytes:**
```
1a 2b 01 00 00 01 00 00 00 00 00 00 04 62 61 6e 6b 04 74 65 73 74 00 00 01 00 01
```
| Bytes | Meaning |
|---|---|
| `1a 2b` | TXID 0x1a2b |
| `01 00` | Flags: query, RD set |
| `00 01` | 1 question |
| `00 00` × 3 | 0 answers, 0 authority, 0 additional |
| `04 62 61 6e 6b` | length 4, "bank" |
| `04 74 65 73 74` | length 4, "test" |
| `00` | end of name |
| `00 01` | type A |
| `00 01` | class IN |

#### Cache poisoning (§6.3)

Over UDP, a resolver accepts a reply that matches:
- the reply's source IP and port (the server it asked)
- the destination port (the resolver's own source port for that query)
- the **TXID**
- the **question**

An **off-path** attacker can't see the query, so they must **guess** the unknown values and land a forged reply **before** the real one arrives.

**The vulnerable lab resolver has four bugs:**
```python
self.out.bind(("127.0.0.1", src_port))          # BUG 1: one fixed source port
self.txid = (self.txid + 1) & 0xFFFF            # BUG 2: sequential TXIDs
data, _src = self.out.recvfrom(512)             # BUG 3: never checks who sent it
if r["id"] != self.txid: continue               #        or that the question matches
for rname, ip, ttl in r["answers"]:             # BUG 4: caches whatever came back
    self.cache[rname] = (ip, time.time() + ttl)
```
**The exploit:**
1. **Spy.** Make the resolver look up names in a domain *you* own (`probe1.attacker.test`, `probe2.attacker.test`). Your name server receives the queries and sees the source port (fixed) and TXIDs (+1 each time).
2. **Trigger** a lookup of the victim name, `bank.test`.
3. **Race.** Spray forged replies with the next 50 TXIDs, saying `bank.test → 6.6.6.6` with **TTL 86400 (one day)**. The real answer takes ~300 ms; the spray takes microseconds.
4. **Done.** The resolver caches `6.6.6.6`. **Every user is now redirected** for a day.

**History: the Kaminsky attack (2008).** Before 2008 many resolvers used a fixed source port, so only the 16-bit TXID protected them. The old limit: lose the race once and the real answer gets cached, so you wait for the TTL before trying again. **Dan Kaminsky's trick:** query random *nonexistent* subdomains (`a1.bank.com`, `a2.bank.com`, …). None are cached, so every one is a new race: unlimited attempts with no waiting. His forged replies carried an **authority section** delegating the **whole `bank.com` zone** to the attacker's name server. Poisoning took **seconds**. The industry-wide emergency patch was **source-port randomization**.

**The patched resolver:**
```python
txid  = secrets.randbits(16)                     # cryptographically random TXID
qname = randomize_case(name)                     # DNS 0x20: bAnK.tEsT
out.bind(("127.0.0.1", 0))                       # port 0 = a new random port per query
if (src != server or not r["qr"] or r["id"] != txid
        or r["qname"] != qname or r["qtype"] != A):
    continue                                     # drop forged/stray replies, keep waiting
good = [rr for rr in answers if rr.name == name] # bailiwick: only cache what we asked for
```
- **DNS 0x20** (random capitals): DNS ignores case, but servers copy the question exactly in the reply, so the case pattern is extra secret bits (about 1 per letter).
- **Bailiwick** check: only cache records for the name actually asked, so a forged reply can't plant records for other names (Kaminsky's trick).
- **Drop and keep waiting:** a bad packet doesn't end the query, so the attacker gets no cheap retries.

**Why it works:** the forger must now guess the **port (about 2^15) × the TXID (2^16) × the case bits** in one round trip. That's on the order of **2^31 and up** packets per attempt (about 2^39 for `bank.test` with its ~8 case bits), instead of **1**.

**What it doesn't cover:**
- **On-path** attackers: they see the query and copy every value.
- **Fragmentation attacks** (forge the second fragment).
- **Port-inference side channels:** **SAD DNS (2020)** works out the random port via ICMP rate-limit behaviour.
- **NATs** that de-randomize source ports.

The real fixes for those: DNSSEC, and DoT/DoH for the first hop.

**Detection:**
- Resolver counters for unexpected replies (Unbound's `unwanted-reply-threshold`, which flushes the cache when it trips).
- Zeek's `dns_unmatched_reply`.
- Alert when critical domains resolve outside their expected IP ranges.

#### DNSSEC (§6.4)

DNSSEC adds **signatures, not encryption**. Like a signed, sealed letter that anyone can read but nobody can forge.

**The chain of trust:**
1. The **root (`.`)** has keys (**KSK** = key-signing key, **ZSK** = zone-signing key). The root key is the **trust anchor**, configured in every validating resolver.
2. The root publishes a **DS record** for `test` (a hash of `test`'s KSK), signed by the root's ZSK (the signature record is an **RRSIG**).
3. `test.` publishes its **DNSKEY**, verified via that DS in the parent. It publishes a DS for `bank.test`, signed by `test`'s ZSK.
4. `bank.test.` publishes its DNSKEY, and signs its records: `www.bank.test A 93.184.216.34` + **RRSIG(A)**, signed by `bank.test`'s ZSK.

A validating resolver checks the chain from the root down. **A forged A record fails signature verification, even from an on-path attacker.**

**Proving a name doesn't exist:**
- **NSEC** ("nothing exists between these two names") lets anyone **walk the zone** and list every name.
- **NSEC3** uses hashed names, but they can still be cracked offline.
- Big providers use **"compact denial" / NSEC "black lies"**.

**Limits:**
- It only protects zones that are **signed**, and only for resolvers that **validate**.
- The last mile (**stub → resolver**) is usually not validated.
- **Operational risk:** expired signatures or a botched key rollover take a domain **offline**.
- **No confidentiality.**

#### Encrypted DNS: DoT, DoH, DoQ (§6.5)

These encrypt the hop between **your device and the resolver**.

| | Port | Transport | Protects | Doesn't protect |
|---|---|---|---|---|
| **DoT** (DNS over TLS, RFC 7858) | **853/tcp** | TLS | Privacy + integrity, stub ↔ resolver | Resolver ↔ authoritative; whether you can trust the resolver itself |
| **DoH** (DNS over HTTPS, RFC 8484) | **443/tcp** | HTTPS | Same, and it **blends in with web traffic** | Same; also **bypasses corporate DNS filtering**, which makes it a favourite for malware **C2** (command-and-control) |
| **DoQ** (DNS over QUIC, RFC 9250) | **853/udp** | QUIC | Same, lower latency | Same |

**DoH/DoT and DNSSEC are complementary:** one secures the **channel** to your resolver; the other secures the **data** from the zone owner.

**In production** (corporate networks):
- Run your own **validating** resolvers.
- Force endpoints to use them: block outbound 53 and 853 and known DoH endpoints, or use browser enterprise policies.
- **Log queries.** DNS logs are one of the highest-value detection sources: **C2 beacons**, **DGA domains** (malware generating random-looking names), **DNS tunneling**.
- Sign your own zones if your registrar and DNS host make it safe to operate.

#### Other DNS attacks (§6.6)

| Attack | How it works | Defense |
|---|---|---|
| **Subdomain takeover** | `shop.example.com` is a **CNAME** (alias) to `example-shop.herokuapp.com`. The Heroku app gets deleted but the CNAME stays. An attacker registers that Heroku name and now serves content on *your* subdomain, including access to cookies scoped to `.example.com`. | Continuously detect **dangling CNAMEs** |
| **DNS rebinding** | The attacker's domain first resolves to their server (**TTL 0**), then to `127.0.0.1` or internal IPs. The browser's same-origin policy treats both as the same origin, so the attacker's JavaScript can talk to **internal services**. | Validate the **Host header**; require auth on local services; resolvers that block private IPs in public answers |
| **DNS tunneling / exfiltration** | Data hidden in query names: `base32chunk.evil.com` | Detect by query **length/entropy** and **volume per domain** |
| **NXDOMAIN / random-subdomain floods** ("water torture") | Flood an authoritative server with lookups for random nonexistent names; nothing is cached, so every one hits it | Rate limiting, provider DDoS protection |
| **Registrar / account hijack** | The *easiest* DNS attack: steal the registrar login and change the NS records | **Registrar lock** and **MFA** |

---

### 3.7 TLS 1.3 (README §7)

TLS gives three things:
1. **Confidentiality:** only the two endpoints can read it.
2. **Integrity:** tampering is detected.
3. **Authentication:** at least of the server, via certificates.

**The third is what makes the first two meaningful.** Encryption with an unverified stranger is just a private conversation with the attacker (lab 02.3 proves this).

#### The handshake at a glance (§7.1): one round trip

1. **Client → ClientHello**, carrying:
   - **key_share**: the client's temporary X25519 public key
   - **supported_versions**: `0x0304` = TLS 1.3
   - **signature_algorithms**, **server_name (SNI)**, **ALPN** (which app protocol, e.g. `http/1.1`, `h2`)
2. **Server → ServerHello**, carrying its own **key_share** and `supported_versions 0x0304`.
3. **Both sides now compute the shared ECDHE secret** and derive **handshake keys**. Everything after this is encrypted.
4. **Server → (encrypted)**:
   - **EncryptedExtensions** (ALPN, …)
   - **Certificate** (its certificate chain)
   - **CertificateVerify** (a signature over the transcript, proving it has the private key)
   - **Finished** (an HMAC over the transcript)
5. **Client → (encrypted) Finished.**
6. **Application data** flows, encrypted with **application traffic keys**.

**What changed from TLS 1.2:**
- One round trip instead of two.
- The server certificate is **encrypted**.
- Only **AEAD** ciphers (encryption + integrity in one step) and only **(EC)DHE** key exchange, so **forward secrecy is mandatory**. Static RSA key exchange is gone.
- Removed: renegotiation, compression, custom DH groups, CBC / MAC-then-encrypt, RC4.
- The handshake transcript is **signed**, which kills the 1.2-era downgrade attacks (FREAK, Logjam).

**Forward secrecy** means stealing the server's long-term key later **doesn't decrypt past recorded sessions**, because each session used temporary keys that were deleted.

#### ClientHello, byte by byte (§7.2)

| Bytes | Meaning |
|---|---|
| `16` | Record type: **handshake (22)** |
| `03 01` | Legacy record version "TLS 1.0": ignored, kept for old middleboxes |
| `00 f8` | Record length: 248 |
| `01` | Handshake type: **ClientHello** |
| `00 00 f4` | Handshake length: 244 |
| `03 03` | legacy_version = "TLS 1.2" (the real version is negotiated in an extension) |
| 32 bytes | **random**, from the client's secure random generator (CSPRNG) |
| `20` + 32 bytes | legacy_session_id length 32, plus a **fake session ID** (middlebox compatibility mode) |
| `00 06` | cipher_suites length: 6 bytes = 3 suites |
| `13 01` | TLS_AES_128_GCM_SHA256 |
| `13 02` | TLS_AES_256_GCM_SHA384 |
| `13 03` | TLS_CHACHA20_POLY1305_SHA256 |
| `01 00` | Compression: 1 method, "null" (none) |
| `00 a5` | Extensions length |

The extensions:

| Extension (type) | Contents |
|---|---|
| **server_name / SNI** (`00 00`) | host_name `"bank.test"`, **in plaintext** |
| **supported_groups** (`00 0a`) | `00 1d` = x25519, `00 17` = secp256r1 |
| **signature_algorithms** (`00 0d`) | `04 03` = ecdsa_secp256r1_sha256, `08 04` = rsa_pss_rsae_sha256, `04 01` = rsa_pkcs1_sha256 |
| **ALPN** (`00 10`) | `"http/1.1"` |
| **supported_versions** (`00 2b`) | list: `03 04` = TLS 1.3 |
| **psk_key_exchange_modes** (`00 2d`) | `01` = psk_dhe_ke |
| **key_share** (`00 33`) | group `00 1d` (x25519) + 32-byte public key |

Things to notice:
- **SNI is plaintext** in a normal ClientHello, so network observers and censors see which site you visit. **ECH** fixes this by encrypting an *inner* ClientHello to a public key published in DNS (the **HTTPS** record type).
- The client **guesses** the key-exchange group and sends its key share up front. If the server doesn't support that group, it replies with a **HelloRetryRequest** (a ServerHello with a special fixed `random` value), costing one extra round trip.
- Version negotiation moved into `supported_versions` because **middleboxes broke** when the version field changed. That's also why the legacy fields and fake session ID exist. This is called **protocol ossification**.

#### ServerHello (§7.3)

| Bytes | Meaning |
|---|---|
| `16 03 03 00 7a` | Handshake record |
| `02 00 00 76` | **ServerHello** |
| `03 03` | legacy_version |
| 32 bytes | **server random**. If a TLS 1.3-capable server ends up negotiating TLS 1.2 or lower, the last 8 bytes are **`DOWNGRD\x01`** or **`DOWNGRD\x00`**: a **downgrade sentinel** that 1.3-capable clients check. The random is signed, so an attacker can't remove it. |
| `20` + 32 bytes | Echo of the session ID |
| `13 01` | Chosen suite: TLS_AES_128_GCM_SHA256 |
| `00` | Compression: null |
| `00 2e` | Extensions: **supported_versions** = `03 04` (TLS 1.3 selected); **key_share** = the server's x25519 public key |
| `14 03 03 00 01 01` | **ChangeCipherSpec**: meaningless in 1.3, only for middlebox compatibility |
| `17 03 03 ...` | **application_data** records that actually contain the encrypted handshake |

From here on, everything is record type **`0x17` (application_data)**. The real content type is hidden *inside* the encryption, so an observer can't even tell handshake messages from data.

#### The key schedule (§7.4)

Both sides compute the shared secret `(EC)DHE = X25519(my_private, their_public)`, then run **HKDF** (RFC 5869: a standard way to turn one secret into many keys) together with the **transcript hash** (a hash of every handshake message so far).

The chain of secrets, in order:
1. **Early Secret** = HKDF-Extract(0, 0), when there's no PSK (pre-shared key).
2. **Handshake Secret** = HKDF-Extract(the (EC)DHE secret, Derive-Secret(Early, "derived")). From it:
   - `"c hs traffic"` over ClientHello..ServerHello → **client_handshake_traffic_secret**
   - `"s hs traffic"` over ClientHello..ServerHello → **server_handshake_traffic_secret**
3. **Master Secret** = HKDF-Extract(0, Derive-Secret(Handshake, "derived")). From it:
   - `"c ap traffic"` over ClientHello..server Finished → **client_application_traffic_secret_0**
   - `"s ap traffic"` over ClientHello..server Finished → **server_application_traffic_secret_0**
   - `"exp master"` (for exporters) and `"res master"` (the resumption PSK)

Definitions:
- `Derive-Secret(S, label, msgs) = HKDF-Expand-Label(S, label, Hash(msgs), Hash.length)`
- `key = HKDF-Expand-Label(traffic_secret, "key", "", key_len)`
- `iv = HKDF-Expand-Label(traffic_secret, "iv", "", 12)`

**Why it matters:** every secret is bound to the transcript hash. If an attacker changed anything in the ClientHello (say, removed the strong cipher suites), the two sides would compute **different keys** and **Finished would fail**.

#### Server authentication (§7.5)

1. **Certificate:** the server's chain, leaf first, then intermediates. **The root is not sent** (the client already has it).
2. **CertificateVerify:** the server signs, with the leaf's private key:
   `0x20 × 64 || "TLS 1.3, server CertificateVerify" || 0x00 || Transcript-Hash(ClientHello .. Certificate)`
   The 64 spaces and the context string prevent the signature being reused in another protocol. This proves the server holds the private key **for this handshake**, so a copied or replayed certificate is useless.
3. **Finished:** `HMAC(finished_key, Transcript-Hash(...))`, where `finished_key = HKDF-Expand-Label(server_handshake_traffic_secret, "finished", "", Hash.length)`. Proves both sides saw the same handshake.

#### Record protection (§7.6)

How each chunk of data is encrypted:
- `TLSInnerPlaintext = content || content_type (1 byte) || zero padding`
- `nonce = iv XOR (64-bit record sequence number, left-padded to 12 bytes)`
- `additional_data = 17 03 03 || length (2 bytes)` (the record header)
- `ciphertext = AEAD-Encrypt(key, nonce, additional_data, TLSInnerPlaintext)`
- On the wire: `17 03 03 <len> <ciphertext + 16-byte tag>`

Because the sequence number is built into the nonce (and never sent), **reordering, replaying or dropping records breaks decryption**. The per-record nonce is never reused (Module 05 explains why AES-GCM nonce reuse is catastrophic).

#### 0-RTT and resumption (§7.7)

After a first connection, the server gives the client a **session ticket** (a **PSK**). On reconnect the client can send **early data** ("0-RTT") encrypted under that PSK in its very first message, saving a round trip.

**The catch:**
- 0-RTT data is **replayable**: an attacker can capture and resend the first flight.
- It lacks forward secrecy relative to the PSK.

**Rule:** only allow **idempotent** requests (safe to repeat, like a GET with no side effects) as 0-RTT. Servers must reject or deduplicate anything else (RFC 8446 §8).

#### Certificates and PKI (§7.8)

An **X.509 certificate** binds a **public key** to **names**, signed by an issuer. Its fields:

| Field | Example | Meaning |
|---|---|---|
| Version | 3 | |
| Serial Number | `4f:1a:...` | Unique ID from the issuer |
| Signature Algorithm | ecdsa-with-SHA256 | How the issuer signed it |
| **Issuer** | CN = Lab Root CA | Who signed it |
| **Validity** | Not Before / Not After | **CA/Browser Forum maximum: 200 days since March 2026, 100 days in 2027, 47 days by 2029** |
| Subject | CN = bank.test | Legacy name field |
| Subject Public Key Info | EC P-256 public key | The key being certified |
| **Subject Alternative Name (SAN)** | DNS:bank.test | **The names that actually count.** CN is legacy and ignored by browsers. |
| Extended Key Usage | TLS Web Server Authentication | What it may be used for |
| **Basic Constraints** | CA:FALSE | Whether it may sign other certificates |
| Authority / Subject Key Identifier | | Link a cert to its issuer's key |
| Authority Information Access | OCSP / CA Issuers URLs | Where to check revocation / get the issuer |
| **CT Precertificate SCTs** | | Proof it was logged in Certificate Transparency |

**What a correct client verifies** (RFC 5280 path validation + RFC 6125/9525 name checks):
1. **A chain** from the leaf up to a **trust anchor** in the local store, with every signature valid.
2. Every certificate is **within its validity period**.
3. Intermediates have **`basicConstraints CA:TRUE`** (and respect path-length limits); the leaf has the right **keyUsage / extendedKeyUsage (serverAuth)**; **name constraints** are respected.
4. **The leaf's SAN matches the hostname the client intended to reach**: not the IP it happened to connect to, and not whatever the server claims. **Wildcards cover exactly one label**: `*.bank.test` matches `www.bank.test`, but **not** `a.b.bank.test` and **not** `bank.test`.
5. **Revocation** (OCSP/CRL). In practice browsers use pushed CRL sets, and short-lived certificates are replacing revocation.
6. Browsers also require **Certificate Transparency SCTs**.

**Certificate Transparency (CT):** every publicly trusted certificate must be logged in public, append-only (Merkle-tree) logs. You can't *stop* a rogue CA issuing a cert for your domain, but you can **see** it. Monitor CT for your domains. **CAA** DNS records restrict which CAs may issue for your domain.

#### How TLS breaks: skipped verification and MITM (§7.9)

**The vulnerable client** (lab `vulnerable/client.py`):
```python
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False        # don't check SAN against bank.test
ctx.verify_mode = ssl.CERT_NONE   # don't check the chain at all
```
**The same bug in other ecosystems** (learn to spot these in code review):

| Ecosystem | The bug |
|---|---|
| Python requests | `requests.get(url, verify=False)` |
| Shell | `curl -k` / `--insecure` |
| Go | `&tls.Config{InsecureSkipVerify: true}` |
| Node | `https.request({rejectUnauthorized: false})` |
| Node, process-wide! | `NODE_TLS_REJECT_UNAUTHORIZED=0` |
| Java / Android | a TrustManager that accepts everything, or a HostnameVerifier that always returns true |

**The exploit** (`exploit/mitm.py`): get on-path (ARP spoofing, a rogue Wi-Fi access point, DNS poisoning). Accept the victim's TLS with **any** certificate. Read the plaintext. Forward the request upstream over a properly verified connection so the victim sees a normal response.
```
[mitm] captured -> Bearer s3cr3t-session-token-4242
[victim] client got: HTTP/1.0 200 OK          ← victim notices nothing
EXPLOIT SUCCEEDED
```
The lab uses two attacker certificates to show both failure modes:
- **Self-signed for bank.test:** defeats clients that skip **chain** validation.
- **CA-issued for attacker.test:** defeats clients that check the chain but **not the hostname**. Sneakier, because "the certificate is valid" is *true*; it just isn't bank.test's certificate. Many libraries and apps shipped this exact bug (*"The Most Dangerous Code in the World"*, Georgiev et al., 2012).

**The patched client:**
```python
ctx = ssl.create_default_context(cafile="ca.pem")   # CERT_REQUIRED + check_hostname=True
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
with ctx.wrap_socket(raw, server_hostname="bank.test") as s: ...
```
`server_hostname` does double duty: it sends the SNI *and* sets the name the certificate's SAN must match.

**Why the patch is enough (against this attacker):** to pass, the MITM must present a chain to a trusted root, whose SAN includes bank.test, **and** sign the transcript with that certificate's private key. Without the real server's private key, or a mis-issued certificate, they can't.

**What it doesn't cover, and the defenses:**

| Gap | Defense |
|---|---|
| **Mis-issuance**, or a **rogue root** in the trust store (corporate TLS inspection, malware-installed roots) | CT monitoring and CAA; **pinning** for apps you fully control (pin the **SPKI**, the public-key hash, of your own intermediate or key, with backup pins) |
| **Compromised endpoints** | Out of TLS's scope |
| **SSL stripping** (downgrading to plain HTTP *before* TLS starts) | **HSTS**: `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload` (63072000 s = 2 years) |

**Detection:**
- Static analysis (Semgrep/CodeQL rules) for the patterns above.
- A test that the client *fails* against a self-signed server (the lab's `test.sh` is exactly that).
- CT monitoring.
- TLS fingerprinting (**JA3/JA4**) anomalies on egress.

#### Other TLS attacks (§7.10): historical, but interviewers love them

| Attack | Year | Root cause | Status in TLS 1.3 |
|---|---|---|---|
| **BEAST** | 2011 | CBC mode with a predictable IV (TLS 1.0) | CBC removed |
| **CRIME / BREACH** | 2012/13 | Compression + secrets + attacker-controlled data → the compressed length leaks the secret | TLS compression removed. **BREACH is HTTP-level, so still relevant.** |
| **Lucky13, POODLE** | 2013/14 | CBC padding oracles (Module 05); SSLv3 | CBC removed |
| **Heartbleed** | 2014 | OpenSSL buffer over-read in the heartbeat feature (an implementation bug, Module 04) | N/A (implementation) |
| **FREAK, Logjam** | 2015 | Downgrade to weak "export-grade" RSA/DH | Transcript signed; no export suites |
| **ROBOT** | 2017 | RSA PKCS#1 v1.5 decryption oracle (Bleichenbacher 1998) | RSA key exchange removed |
| **Raccoon** | 2020 | DH timing side channel | Fixed DH removed |

---

### 3.8 Firewalls and NAT (README §8)

#### Packet filtering and stateful inspection (§8.1)

- A **stateless** filter judges each packet on its own: source/destination IP, port, protocol, flags.
- A **stateful** firewall remembers connections (Linux **`conntrack`**). It allows replies belonging to connections it saw being set up, and drops unsolicited inbound packets.

**The Linux netfilter path** (iptables/nftables). Each named point is a **hook** where rules run:

| Packet's journey | Hooks it passes, in order |
|---|---|
| Arriving **for this machine** | **PREROUTING** (raw, mangle, nat: **DNAT**) → routing decision → **INPUT** (filter) → local process |
| Passing **through** (this machine is a router) | **PREROUTING** → routing decision → **FORWARD** (filter) → **POSTROUTING** (nat: **SNAT/MASQUERADE**) → out |
| **Sent by** a local process | **OUTPUT** → **POSTROUTING** → out |

**A minimal host firewall with nftables**, line by line:
```
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;       # default deny: drop anything not allowed below
    ct state established,related accept                   # allow replies to connections we started
    ct state invalid drop                                  # drop broken/out-of-state packets
    iif lo accept                                          # allow loopback (this machine talking to itself)
    tcp dport 22 ip saddr 10.0.0.0/8 accept               # SSH only from the admin range
    tcp dport { 80, 443 } accept                           # web open to all
    icmp type { echo-request, destination-unreachable, time-exceeded } limit rate 10/second accept
  }
  chain output { type filter hook output priority 0; policy accept; }   # consider egress filtering too
}
```
`inet` covers **both IPv4 and IPv6** in one table. The ICMP line keeps the useful types (including the ones PMTUD and traceroute need), rate-limited.

**Firewall pitfalls:**
- **Egress is usually wide open.** Malware calls out over 443; SSRF reaches the metadata service. **Egress allowlists** for servers are among the highest-value and least-deployed controls.
- **Docker bypasses host firewall rules.** It inserts its own DNAT rules for published ports *before* the INPUT chain, so your INPUT rules never see that traffic. Put rules in the **`DOCKER-USER`** chain.
- **IPv6 forgotten.** An `iptables` ruleset with no `ip6tables` equivalent leaves everything open over IPv6. Use `inet` tables in nftables.
- **Cloud security groups** are stateful firewalls too. **`0.0.0.0/0` (the whole internet) on port 22 (SSH), 3389 (RDP), 6379 (Redis) or 9200 (Elasticsearch)** is a top breach cause.

#### NAT (§8.2)

- **Source NAT (SNAT / masquerade):** the router rewrites private source addresses to its public one and remembers the mapping, e.g. `192.168.1.20:51515 ↔ 203.0.113.5:40001`. Inbound packets with **no mapping are dropped**, so NAT *behaves like* a stateful firewall for unsolicited inbound traffic.
- **Destination NAT (DNAT):** maps a public port to an internal host:port (port forwarding, load balancers).

**But NAT is not a security boundary by design.** These all go straight through it:
- port forwards
- **UPnP** (devices punching their own holes)
- NAT traversal (**STUN/ICE**, used by WebRTC)
- **IPv6** (often globally routable with no NAT at all)
- any **outbound** connection started by a compromised host

---

### 3.9 VPNs and WireGuard (README §9)

A **VPN** creates an encrypted, authenticated **tunnel** and makes remote hosts appear on (or route to) a private network.

| | IPsec (IKEv2 + ESP) | OpenVPN | WireGuard |
|---|---|---|---|
| **Layer** | L3 (in-kernel ESP) | L3/L2 over TLS (userspace) | L3 (in-kernel) |
| **Handshake** | IKEv2: negotiated suites, certs/PSK/EAP | TLS | **Noise_IKpsk2**, fixed crypto |
| **Crypto** | Negotiable (and historically misconfigurable) | Negotiable via TLS | **Curve25519, ChaCha20-Poly1305, BLAKE2s, SipHash, HKDF; no negotiation** |
| **Code size** | Large | ~100k+ lines | **~4k lines** (kernel module) |

#### WireGuard's design (§9.1)

A config file:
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
- **Identity is a static public key.** No certificates, no usernames. Distributing keys is your problem; **Tailscale / Headscale / Netbird** add a control plane for that.
- **Cryptokey routing:** `AllowedIPs` is **both** a routing table (outbound: which peer gets packets for `10.8.0.0/24`) **and** an access list (inbound: a packet decrypted with peer X's keys is accepted only if its inner source IP is in X's AllowedIPs). That makes spoofing another peer's inner address impossible.
- **Handshake:** **Noise IK** in **1 round trip**. The initiator already knows the responder's static key. Temporary (ephemeral) keys give **forward secrecy**. An optional pre-shared key is mixed in as a **post-quantum hedge**. **Keys rotate every 2 minutes.**
- **Stealth and DoS resistance:** it **doesn't respond at all** to unauthenticated packets, so it's **invisible to scanners**. Under load it replies with a **cookie** (a MAC of the source IP) that the initiator must echo, which proves the source IP is real *before* the expensive Curve25519 work (like SYN cookies).
- **No crypto agility:** if an algorithm breaks, a new protocol version replaces the whole suite. A deliberate trade-off: agility (negotiable algorithms) is what causes downgrade and misconfiguration bugs (Module 05).

#### VPNs in a modern security architecture (§9.2)

A traditional VPN puts a device "inside" the network, which brings back the implicit-trust problem: **a compromised laptop on the VPN can reach everything.**

**Zero-trust networking** (BeyondCorp, Module 15) moves the decision to **each request**: authenticate the user **and** the device, and authorize **per application**, with an **identity-aware proxy** in front of each app. WireGuard meshes with per-node ACLs (e.g. Tailscale ACLs) are a middle ground.

---

### 3.10 Reading traffic (README §10)

| Command | What it shows |
|---|---|
| `tcpdump -i eth0 -nn -X host 93.184.216.34` | Everything to/from one host, no DNS lookups (`-nn`), with hex + ASCII (`-X`) |
| `tcpdump -nn 'tcp[tcpflags] & (tcp-syn\|tcp-ack) == tcp-syn'` | Only SYNs without ACK: connection attempts, useful for **scan detection** |
| `tcpdump -nn -i any udp port 53 -vv` | DNS traffic, verbose |
| `tcpdump -nn 'tcp port 443 and (tcp[((tcp[12:1] & 0xf0) >> 2):1] = 0x16)'` | **TLS ClientHellos**: skips the TCP header (its length is in byte 12) and matches a first payload byte of `0x16` (handshake) |
| `ss -lntup` | Which process listens on which port (TCP and UDP) |
| `ip neigh show` | ARP / neighbor cache |
| `conntrack -L` | The firewall's connection-tracking table |
| `openssl s_client -connect example.com:443 -servername example.com -showcerts </dev/null` | A server's TLS details and full certificate chain |
| `SSLKEYLOGFILE=/tmp/keys.log curl https://example.com` | Saves TLS session keys so **Wireshark can decrypt your own traffic** |

`tcpdump` and `conntrack` need root. Run these inside the `lab` VM.

---

## 4. Labs, with full answers

Run all three: `make test-labs M=02` from the repo root (inside `lab`). Each lab follows the same pattern: attack the vulnerable version, fix it, and `bash test.sh` checks that the exploit **succeeds against `vulnerable/` and fails against `patched/`**.

### Lab 02.1: Port scanning and the forgotten debug port

[LAB.md](../modules/02-networking/labs/port-scan/LAB.md) · [SOLUTION.md](../modules/02-networking/labs/port-scan/SOLUTION.md) · Easy · 1–2 h · folder `modules/02-networking/labs/port-scan`

**Goal:** write a connect() scanner with banner grabbing, find a forgotten unauthenticated debug console, steal secrets from it, then fix the host. Compare with a raw SYN scan.

**The setup:** `vulnerable/services.py --base 18200` runs three services on 127.0.0.1:
- `base+0` (18200): web server, banner `Server: nginx/1.24.0`
- `base+2` (18202): SSH banner `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13`
- `base+7` (18207): **DEBUG CONSOLE, no auth**. Left on from development.

**The bug:** `serve(a.base + 7, Debug)` always starts the console on a TCP port. It needs no password, announces itself (`DEBUG CONSOLE v0.3 (dev build, no auth)`), and its `env` command prints the app's environment, including `DB_PASSWORD` and `STRIPE_KEY`. Three conditions make it exploitable: **reachable**, **unauthenticated**, **secrets in reach**.

**The attack, step by step:**
```bash
cd modules/02-networking/labs/port-scan
python3 vulnerable/services.py --base 18200 &
python3 exploit/scan.py 127.0.0.1 18200-18260          # scan
python3 exploit/scan.py 127.0.0.1 18200-18260 --loot   # scan + exploit
```
Real output (run while writing this sheet):
```
scanned 10 ports on 127.0.0.1: 3 open, 7 closed
  18200/tcp open   http: Server: nginx/1.24.0
  18202/tcp open   ssh: SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13
  18207/tcp open   debug-console: DEBUG CONSOLE v0.3 (dev build, no auth) - commands: env, quit
  [loot] DB_PASSWORD=hunter2-prod-7f3a
  [loot] STRIPE_KEY=sk_live_51Hx_lab_fake
EXPLOIT SUCCEEDED: unauthenticated debug console on 18207 leaked secrets
```
(That's test.sh's 10-port range. Scanning 18200–18260 by hand shows 61 ports: 3 open, 58 closed.)

What the scanner did: `connect_ex()` on each port with 64 threads in parallel; read banners (sending `HEAD /` to the silent HTTP port); recognized "DEBUG"/"CONSOLE" in a banner; connected, threw away the banner line, sent `env\nquit\n`, and kept lines containing PASSWORD/KEY/TOKEN that weren't `[REDACTED]`.

**Why no "filtered" results?** On loopback nothing drops packets, so closed ports answer with an instant RST. To see "filtered", add `iptables -A INPUT -p tcp --dport 18205 -j DROP` (stretch goal).

**Connect vs SYN scan:** the SYN scan (`sudo python3 exploit/syn_scan.py 127.0.0.1 18200-18210` → `open=[18200, 18202, 18207] closed=8 no-reply=0`) never completes the handshake: your *kernel* sends the RST after the SYN/ACK. The app's `accept()` never returns, so it often isn't logged. The connect scan does complete it, so the app can log a request-less connection.

**The fix** (`patched/services.py`): a **configuration and design** change. Three independent layers, each of which alone would stop this scanner:
1. **Off by default:** only starts if `DEBUG_CONSOLE=1` (production never sets it).
2. **Unix socket, not a TCP port:** `tempfile.mkdtemp()` creates a **0700** directory; the socket `console.sock` inside it is chmod **0600** (only the service's own user). A network scanner can't reach a Unix socket at all.
3. **Redaction:** values of keys containing PASSWORD, KEY, TOKEN or SECRET print as `[REDACTED]`.

After the patch: `scanned 10 ports on 127.0.0.1: 2 open, 8 closed … EXPLOIT FAILED: no exposed debug console / no secrets`. Even with `DEBUG_CONSOLE=1`, the console appears only at `unix:/tmp/debug-XXXX/console.sock`, invisible to the scanner.

**What the fix doesn't cover:** a local attacker already running as the service user can still use the console when it's enabled; redaction only matches those four keywords; and that same user can read the secrets from **`/proc/<pid>/environ`** anyway (Module 03). The deeper fix: keep secrets out of environment variables and use a secrets manager with short-lived credentials (Module 15).

**Detection ideas:** scheduled scans (`nmap -sS -p- --open`) diffed against an allowlist; `ss -lntup` in a fleet agent alerting on unexpected `0.0.0.0` listeners; scan detection from many SYNs to many ports (Zeek `conn.log` states `S0`/`REJ`).

**What test.sh checks:** picks a free 10-port block in 18200–18290, starts `vulnerable/`, runs the scanner with `--loot` (must exit 0 = succeeded), then `patched/` (must exit non-zero). The SYN scan runs only if you're root. Result here: **PASS**.

**Common mistakes:** querying before the server is up (everything "closed"); a scan range that misses `base+7`; running `syn_scan.py` without root.

### Lab 02.2: DNS cache poisoning

[LAB.md](../modules/02-networking/labs/dns-poisoning/LAB.md) · [SOLUTION.md](../modules/02-networking/labs/dns-poisoning/SOLUTION.md) · Medium · 2–3 h · folder `modules/02-networking/labs/dns-poisoning`

**Goal:** poison a caching resolver from **off-path** (you never see its traffic to the real server), using only the fact that it's **predictable**. Then patch it with RFC 5452 defenses.

**The pieces:**
- `common/dnsmsg.py`: the DNS wire format
- `common/upstream.py`: the real authoritative server for `bank.test`, with a **300 ms** delay (the attacker's race window). `bank.test → 93.184.216.34`, `mail.bank.test → 93.184.216.35`.
- `vulnerable/resolver.py`: fixed source port, sequential TXIDs, no validation
- `patched/resolver.py`: random port per query, CSPRNG TXID, 0x20, strict validation, bailiwick
- `exploit/poison.py`: the attacker's name server for `attacker.test` + the forged-reply spray

**The bug:** the four lines listed in [§3.6](#cache-poisoning-63): one fixed source port, `txid + 1`, only the TXID is checked (the sender `_src` is ignored), and every returned record is cached. The attacker has to guess **zero bits**.

**The attack:**
```bash
cd modules/02-networking/labs/dns-poisoning
python3 common/upstream.py --port 18302 --delay 0.3 &
python3 vulnerable/resolver.py --port 18301 --upstream 18302 --src-port 18303 \
        --delegate attacker.test=18304 &
python3 exploit/poison.py --resolver 18301 --attacker-ns 18304
```
`--delegate attacker.test=18304` makes the resolver send `*.attacker.test` queries to the attacker's own name server (port 18304), which is how an off-path attacker who *owns a domain* gets to see the resolver's port and TXID.

Real output (from test.sh, run while writing this sheet):
```
[*] resolver queried us: sport=18303 txid=12078
[*] resolver queried us: sport=18303 txid=12079
[*] source port fixed: True; txid step: 1
[*] sprayed 50 forged answers to port 18303 (txids 12080..12129)
[*] victim lookup bank.test -> 6.6.6.6
EXPLOIT SUCCEEDED: resolver cache poisoned
      resolver|   53400 asked bank.test -> 6.6.6.6 (upstream)
      resolver|   60658 asked bank.test -> 6.6.6.6 (cache)
```
The four phases in `poison.py`:
1. **Learn the state:** two probes (`probe1-xxxx.attacker.test`, `probe2-xxxx.attacker.test`) show a fixed port and TXID step 1.
2. **Trigger:** ask the resolver for `bank.test`.
3. **Spray:** 50 forged replies with TXIDs last+1 … last+50 to the known port, each saying `bank.test A 6.6.6.6`, **TTL 86400**. The first matching one wins; the real reply 300 ms later is ignored.
4. **Verify:** an innocent lookup now returns `6.6.6.6`, from **cache**, for every future client.

On the real internet the forged packets would also need a **spoofed source IP** (the real server's). Here everything is on 127.0.0.1, so the lab isolates the *guessing* problem from the *spoofing* problem.

**The fix** (`patched/resolver.py`):

| | Vulnerable | Patched |
|---|---|---|
| Source port | one fixed port for life | `bind(("127.0.0.1", 0))`: **new random port per query** (~2^15) |
| TXID | `txid + 1` | `secrets.randbits(16)`: random, 2^16 |
| Case | as-is | `randomize_case(name)`: **0x20**, ~1 bit per letter |
| Validation | TXID only | source == server, is a response, TXID, exact qname (case included), qtype A |
| Caching | everything returned | **bailiwick:** only the exact name asked |
| Bad packet | n/a | **drop it and keep waiting** for the real reply |

After the patch (real output):
```
[*] resolver queried us: sport=51834 txid=16593
[*] resolver queried us: sport=58409 txid=51425
[*] source port fixed: False; txid step: 34832
[*] sprayed 50 forged answers to port 58409 (txids 51426..51475)
[*] victim lookup bank.test -> 93.184.216.34
EXPLOIT FAILED: resolver returned the genuine address
```
**Why the spray misses completely:** the patched resolver opens a **new socket per query** and closes it afterwards. The attacker aims at the port it saw for probe2, which is already closed; the real `bank.test` query used a different random port it never saw. The kernel discards the forged packets before the resolver even looks at them.

**The numbers:** port ~2^15 × TXID 2^16 ≈ 2^31, plus ~2^8 case patterns for `bank.test` ≈ **2^39** combinations to cover within one 300 ms round trip, versus ~2^0 before.

**Not covered:** on-path attackers (need DNSSEC, or DoT/DoH for the first hop); SAD DNS and fragmentation side channels (randomized ICMP rate limits, DNS cookies RFC 7873, DNSSEC); NATs that de-randomize ports.

**Detection:** count replies dropped for TXID/port/question mismatch (Unbound `unwanted-reply-threshold`); Zeek `dns_unmatched_reply`; alert when your login domain resolves outside your known IP ranges.

**What test.sh checks:** picks four free UDP ports in 18300–18399; starts the upstream with a 0.3 s delay; for each resolver, sanity-checks that `mail.bank.test → 93.184.216.35` works, then runs the exploit. Vulnerable must exit 0 and patched must exit 1. Result here: **PASS**.

**Common mistake:** sanity-checking with `bank.test` itself. That caches the real answer for 300 s, so the attack has nothing to race and "fails" even on the vulnerable resolver. Always test with `mail.bank.test`.

### Lab 02.3: TLS MITM

[LAB.md](../modules/02-networking/labs/tls-mitm/LAB.md) · [SOLUTION.md](../modules/02-networking/labs/tls-mitm/SOLUTION.md) · Easy–Medium · 1–2 h · folder `modules/02-networking/labs/tls-mitm`

**Goal:** a client uses TLS but switches off certificate and hostname checks "to make the error go away". Play an active MITM, read its bearer token in plaintext, and forward the request so the victim notices nothing. Then fix the client and watch both attacker certificates get rejected, for two different reasons.

**The lab PKI** (`bash exploit/gen_certs.sh /tmp/labpki`):

| File | Subject / SAN | Issued by | Role |
|---|---|---|---|
| `ca.pem` | Lab Root CA | itself | The client's trust anchor |
| `server.pem` | bank.test | Lab Root CA | The real server (EC P-256 key, SAN `DNS:bank.test`, EKU serverAuth, `CA:FALSE`) |
| `evil-self.pem` | bank.test | **itself** | Attacker scenario A: right name, **self-signed** |
| `attacker-test.pem` | attacker.test | Lab Root CA | Attacker scenario B: valid chain, **wrong name** |

`openssl verify -CAfile ca.pem …` says `server.pem: OK` and `attacker-test.pem: OK`, and `evil-self.pem` fails with `error 18 … self-signed certificate`. **`openssl verify` only checks the chain, never the name.** That gap is exactly the hostname check.

**The three things a TLS server must prove** (and the client must check):
1. **Chain of trust** to a root the client holds → self-signed fails here.
2. **Name match**: the SAN contains the name the client meant (`bank.test`) → a valid cert for another name fails here.
3. **Proof of possession**: CertificateVerify signs the transcript with the private key → a downloaded copy of the real certificate is useless without its key.

The attacker can only do #3 for keys they own, so they must present a cert that fails #1 or #2.

**The bug** (`vulnerable/client.py`): `check_hostname = False` (bug 1) and `verify_mode = ssl.CERT_NONE` (bug 2). It sends `POST /login` with `Authorization: Bearer s3cr3t-session-token-4242`.

**The attack:**
```bash
cd modules/02-networking/labs/tls-mitm
bash exploit/gen_certs.sh /tmp/labpki
python3 common/bank_server.py --port 18401 --cert /tmp/labpki/server.pem --key /tmp/labpki/server.key &
python3 exploit/mitm.py --listen 18402 --cert /tmp/labpki/evil-self.pem --key /tmp/labpki/evil-self.key \
    --upstream 127.0.0.1:18401 --cafile /tmp/labpki/ca.pem --client vulnerable/client.py
```
Output for both scenarios against the vulnerable client:
```
[mitm] captured -> Bearer s3cr3t-session-token-4242
[victim] client got: HTTP/1.0 200 OK
EXPLOIT SUCCEEDED: credentials read in plaintext by the MITM
```
How `mitm.py` works:
- It terminates the victim's TLS with whatever cert it was given (`load_cert_chain(evil cert)`).
- It reads the request in plaintext and regex-matches the `Authorization:` header.
- It connects **upstream** to the real bank **with proper verification** (`create_default_context(cafile=…)`: the attacker verifies correctly!) and relays the real `200 OK`, so the victim notices nothing.
- The deciding line is `victim = ctx_srv.wrap_socket(raw, server_side=True)`: it succeeds against the vulnerable client, and throws an error against the patched one.

There are **two** encrypted connections (victim ↔ attacker, attacker ↔ bank), but neither protects the victim, because the victim never checked **who** holds the other key.

**The fix** (`patched/client.py`):
```python
ctx = ssl.create_default_context(cafile=a.cafile)   # verify_mode=CERT_REQUIRED, check_hostname=True
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
with ctx.wrap_socket(raw, server_hostname=a.host) as s: ...
```
During the handshake the patched client checks, in order: (1) chain to a trust anchor, (2) validity dates, EKU serverAuth, CA constraints, (3) SAN contains `bank.test`, (4) proof of the private key. Only then does it send the token.

Against the patched client, the two scenarios fail for **different** reasons (from SOLUTION.md):
```
[mitm] victim aborted the handshake: TLSV1_ALERT_UNKNOWN_CA
[victim] client refused connection: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate
EXPLOIT FAILED: client refused our certificate; nothing captured

[mitm] victim aborted the handshake: SSLV3_ALERT_BAD_CERTIFICATE
[victim] client refused connection: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: Hostname mismatch, certificate is not valid for 'bank.test'.
EXPLOIT FAILED: client refused our certificate; nothing captured
```
Self-signed fails the **chain** check ("unknown CA"). The attacker.test cert passes the chain but fails the **name** check ("Hostname mismatch"). Either way the client aborts **before** sending the token.

**Not covered:** a mis-issued cert for bank.test from any CA the client trusts (a CA compromise like **DigiNotar 2011**, or a corporate inspection root) → CT monitoring, CAA, pinning with a backup pin; compromised endpoints; downgrade to plaintext before TLS (first HTTP request without HSTS, SMTP STARTTLS stripping) → HSTS preload, MTA-STS.

**Detection:** Semgrep/CodeQL rules for `verify=False`, `CERT_NONE`, `check_hostname = False`, `InsecureSkipVerify: true`, `rejectUnauthorized: false`, `curl -k`, failing CI outside tests; JA3/JA4 fingerprint changes on egress; CT log monitoring (crt.sh, Cert Spotter).

**What test.sh checks:** generates the PKI; a **sanity** step that **both** clients can talk to the real server (proving the patched client doesn't just reject everything); then for each attacker cert, the vulnerable client must leak the token and the patched client must not.

> **Good to know:** newer Python (3.13 and later) checks certificates more strictly by default (`VERIFY_X509_STRICT`). One thing it requires is an **Authority Key Identifier** extension, which says which CA key signed the certificate. The lab's certificate script (`exploit/gen_certs.sh`) adds it, so the lab works on new and old Python. If you ever see `Missing Authority Key Identifier` in your own projects, that's the cause.

**Common mistakes:** pointing the MITM at the wrong client; using the wrong `--cafile` or `--host`; misreading both errors as the same (read the part after `CERTIFICATE_VERIFY_FAILED`).

### Project 02 (portfolio): External attack-surface monitor

[project.md](../modules/02-networking/project.md). Build a tool that continuously finds what an organization exposes to the internet (within an authorized scope) and alerts on **drift**:
- a **scope file** (YAML) of allowed domains, IP ranges and expected services; it **refuses** to scan anything outside scope
- **discovery:** subdomains from Certificate Transparency (crt.sh) plus wordlist brute-forcing; A/AAAA/CNAME resolution; **dangling CNAME** detection
- an **async connect scanner** (asyncio) with banners (optional SYN mode)
- **TLS checks:** versions offered, chain, hostname, days to expiry, key type/size, signature algorithm, OCSP stapling, HSTS, expected issuers
- **DNS checks:** DNSSEC, CAA, SPF/DMARC, no open resolvers
- **SQLite history + diff + alerts** (new ports, new subdomains, unexpected issuers, certs expiring in **<21 days**, dangling CNAMEs)
- should-haves: rate limiting, a clear scanner identity, a dashboard, SARIF/JSON export; nice-to-haves: JA3/JA4, CISA KEV matching, screenshots

Milestones: (1) scope + async scanner, (2) TLS checker that flags the lab's bad certs, (3) CT discovery + dangling CNAMEs, (4) history + exactly-one-alert-per-new-port, (5) DNS hygiene, (6) dashboard.

Interview pitch: *"Most breaches start with something exposed that nobody knew about. I built continuous attack-surface monitoring with an allowlist, so the signal is drift, not inventory."*

---

## 5. Commands to remember

| Command | What it does | Where to run it |
|---|---|---|
| `ip neigh show` | ARP / neighbor cache (IP → MAC) | `lab` VM |
| `ss -tan` | All TCP connections and their states | `lab` VM |
| `ss -lntup` | Listening ports and which process owns each | `lab` VM |
| `ping -c 3 host` | ICMP echo; shows TTL in replies | `lab` VM or Mac |
| `traceroute host` | Path to a host via TTL expiry (`sudo apt install traceroute`) | `lab` VM |
| `sudo tcpdump -i any -nn` | Live traffic | `lab` VM |
| `sudo tcpdump -i lo -nn 'tcp portrange 18200-18210'` | Watch the port-scan lab's handshakes | `lab` VM |
| `nmap -sT / -sS / -sU / -sA host` | Connect / SYN / UDP / ACK scan (only hosts you own) | `lab` VM |
| `dig @127.0.0.1 -p 18301 bank.test` | Query the lab resolver | `lab` VM |
| `openssl s_client -connect host:443 -servername host -showcerts </dev/null` | TLS details and the certificate chain | anywhere |
| `openssl x509 -in cert.pem -noout -text` | Read every certificate field | anywhere |
| `openssl verify -CAfile ca.pem cert.pem` | Check a chain (**not** the hostname) | anywhere |
| `sudo sysctl -w net.ipv4.conf.all.accept_redirects=0` | Ignore ICMP redirects | `lab` VM |
| `sysctl net.ipv4.tcp_syncookies` | Check SYN cookies are on (1) | `lab` VM |
| `conntrack -L` | Firewall connection-tracking table | `lab` VM (root) |
| `SSLKEYLOGFILE=/tmp/keys.log curl https://example.com` | Save TLS keys so Wireshark can decrypt | `lab` VM or Mac |
| `make test-labs M=02` | Run all three Module 02 lab tests | `lab` VM, repo root |

---

## 6. Defense in depth

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| **802.1X, port security, DAI, RA Guard** | L2 | Rogue devices, ARP/NDP spoofing, MAC flooding on managed networks | Attacks from authenticated hosts; Wi-Fi without client isolation |
| **BCP 38 ingress filtering** | L3 (ISP) | Spoofed-source traffic leaving a network (reflection DDoS) | Non-spoofed floods; your network if *other* networks don't filter |
| **Stateful firewall / security groups, default deny** | L3/L4 | Unsolicited inbound to ports you didn't mean to open | Attacks over allowed ports; abuse of open egress |
| **Egress allowlisting** | L3/L4/L7 | Malware C2 callbacks, data exfiltration, SSRF to arbitrary hosts | Exfil over allowed destinations (DNS, cloud storage) |
| **SYN cookies, rate limits, scrubbing** | L4 | SYN floods, simple volume attacks | Application-layer floods; huge DDoS without upstream help |
| **Resolver hardening** (random port/TXID, 0x20, validation) | DNS | Off-path cache poisoning | On-path forgery; a compromised resolver |
| **DNSSEC validation** | DNS | Forged records, even on-path | Unsigned zones; the stub ↔ resolver hop; outages from operator mistakes |
| **DoH/DoT to a trusted resolver** | DNS transport | Eavesdropping and tampering on the local network | A malicious resolver; the resolver ↔ authoritative hop |
| **TLS with full verification** | L5–7 | Eavesdropping, tampering, impersonation by on-path attackers | Mis-issued certs, rogue roots, compromised endpoints, metadata leaks (SNI without ECH, sizes, timing) |
| **HSTS preload** | HTTP | SSL stripping on the first visit | Non-browser clients; subdomains not covered |
| **CT monitoring + CAA** | PKI | *Undetected* mis-issuance for your domains | Mis-issuance by a CA you allow; it only detects, doesn't block |
| **mTLS / WireGuard between services** | L3/L4–7 | Spoofing between services; lateral movement over the network | Compromised workloads holding valid keys; authorization bugs |
| **Attack-surface scanning vs an allowlist** | Ops | Forgotten listeners (lab 02.1) | Vulnerabilities in services you *meant* to expose |

---

## 7. Common mistakes

1. **Turning off certificate verification "temporarily".** `verify=False` usually survives into production. Fix the trust store instead (`REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE`, or add the internal CA properly).
2. **Checking the chain but not the hostname** in custom TLS code (Java `HostnameVerifier`, OpenSSL without `X509_VERIFY_PARAM_set1_host`, a Go `VerifyPeerCertificate` that forgets `VerifyHostname`). Any valid cert for *any* domain then passes.
3. **Binding to `0.0.0.0` by default**, especially debug servers, metrics endpoints, Redis, Elasticsearch, Jupyter. It exposes them to every network.
4. **Trusting source IPs for authentication** ("requests from `10.0.0.0/8` are admins", or trusting `X-Forwarded-For` as-is). IPs can be spoofed, shared, or come from a compromised internal host.
5. **Treating NAT or the VPC as a security boundary** and skipping service authentication. NAT isn't designed as a firewall, and "internal" doesn't mean safe.
6. **Leaving egress open on servers.** That turns an SSRF or remote-code bug into full data exfiltration.
7. **Forgetting IPv6.** IPv4-only firewall rules leave IPv6 wide open; unmanaged SLAAC/DHCPv6 enables mitm6-style attacks.
8. **Blocking all ICMP.** It breaks Path MTU Discovery (big transfers hang), and people then "fix" it by lowering the MTU everywhere.
9. **Building UDP protocols without anti-amplification.** A reply much bigger than the request, sent to an unvalidated address, makes you a DDoS weapon.
10. **Assuming TLS hides everything.** SNI, IPs, packet sizes and timing still leak; traffic analysis can identify pages and even keystrokes.
11. **Accepting 0-RTT for non-idempotent requests.** 0-RTT data can be replayed, so a "transfer money" request could run twice.
12. **Logging DNS nowhere.** DNS logs are a cheap, high-value detection source for C2, DGAs and tunneling.

---

## 8. Interview questions, with short answers

**1. What happens at the network level when you type `https://bank.example` into a browser?**
Parse the URL; HSTS check (upgrade to https if preloaded). DNS: browser cache → OS stub → recursive resolver (maybe DoH) → root → TLD → authoritative; get A/AAAA (and the HTTPS record with ALPN/ECH keys). ARP/NDP for the gateway's MAC if needed. TCP handshake to port 443 (or QUIC over UDP for HTTP/3). TLS 1.3: ClientHello (SNI, key share, ALPN) → ServerHello (key share) → both derive keys → the server sends encrypted Certificate, CertificateVerify, Finished → the client validates the chain, SAN = bank.example, CT SCTs, dates → client Finished. Then the HTTP request over the encrypted channel, with cookies per SameSite/Secure. An on-path attacker can interfere with DNS (unless DNSSEC/DoH) and TCP (RST), but **not** TLS content if verification is correct.

**2. Explain ARP spoofing and how you'd defend a corporate LAN.**
ARP has no authentication and hosts accept unsolicited replies. The attacker tells the victim "the gateway is at my MAC" and the gateway "the victim is at my MAC", turns on forwarding, and is on-path. Defend with DHCP snooping + Dynamic ARP Inspection, 802.1X, client isolation / private VLANs, and above all end-to-end authenticated encryption (TLS everywhere, SMB signing, disable LLMNR/NBT-NS). Detect with arpwatch/Zeek: gateway IP → MAC changes.

**3. Connect scan vs SYN scan: what's different on the wire, and which shows in app logs?**
Connect: the OS does the full SYN, SYN/ACK, ACK, then closes; the app's `accept()` returns, so it can log it. SYN: a raw-socket SYN, read SYN/ACK (open) or RST (closed), never complete; the scanner's kernel sends a RST. The app never sees it (firewalls/IDS still do). SYN needs root/CAP_NET_RAW. Filtered = no reply or ICMP unreachable in both.

**4. Describe DNS cache poisoning and Kaminsky. What fixed it, and what didn't?**
A resolver takes the first reply matching TXID, ports and question; an off-path attacker sprays forgeries hoping to match first. With a fixed port only the 16-bit TXID was unknown. Kaminsky: query random nonexistent subdomains for unlimited races, and use authority/additional sections to hijack the whole zone's delegation. Fixes: source-port randomization, stricter bailiwick rules, 0x20, later DNS cookies. Not fixed: on-path attackers, port-inference side channels (SAD DNS). DNSSEC fixes data authenticity; DoT/DoH protect the stub-to-resolver hop.

**5. Walk through the TLS 1.3 handshake. Where are forward secrecy and server authentication?**
ClientHello (random, suites, ephemeral X25519 key share, supported_versions, SNI) → ServerHello (its ephemeral key share) → both compute ECDHE and derive handshake secrets with HKDF over the transcript → server sends encrypted EncryptedExtensions, Certificate, CertificateVerify (signature over the transcript), Finished (HMAC) → client verifies chain, hostname and signature, sends Finished. **Forward secrecy:** the ephemeral ECDHE keys are deleted, so stealing the long-term key later doesn't decrypt past sessions. **Authentication:** CertificateVerify plus certificate validation.

**6. What exactly must a TLS client verify about the server certificate? Which check is most often skipped?**
Chain to a trusted root with valid signatures; validity dates; CA basicConstraints and path length; key usage / EKU serverAuth; name constraints; hostname matches a SAN (wildcard rules); revocation; CT SCTs in browsers. **The hostname check is the most often skipped**, and any attacker with a cert for their own domain defeats that (lab 02.3 scenario B).

**7. Why did TLS 1.3 remove RSA key exchange?**
With RSA key exchange, the client encrypts the secret to the server's long-term key; steal that key later and every recorded session decrypts (no forward secrecy). RSA PKCS#1 v1.5 decryption also produced a long line of padding-oracle attacks (Bleichenbacher 1998, ROBOT 2017). TLS 1.3 requires ephemeral (EC)DHE and keeps RSA only for signatures (preferably PSS).

**8. What is SNI and why does it matter for privacy? What's ECH?**
SNI is the hostname in the ClientHello, so a server hosting many sites can pick the right certificate. It's plaintext, so observers learn which site you visit **even with TLS 1.3**. ECH encrypts an inner ClientHello (with the real SNI) to a public key published in DNS (HTTPS record), while the outer ClientHello shows a generic front-end name. It needs trustworthy DNS (DoH/DNSSEC) for the key to mean anything.

**9. How do SYN cookies work?**
Instead of storing a half-open connection, the server encodes the needed state in its ISN: a keyed hash of the 4-tuple and a coarse timestamp, plus an encoded MSS. It allocates nothing. When the ACK returns with ack = ISN+1, it recomputes and checks the hash and only then creates the connection, so spoofed SYNs cost no memory. Trade-off: limited room for TCP options (newer implementations stash some in timestamps).

**10. Is NAT a firewall?**
No. It acts like one for unsolicited inbound IPv4 (unmapped packets are dropped), but it isn't designed as a security control: port forwards, UPnP, NAT traversal, IPv6 global addresses and any outbound connection from a compromised host bypass it. Use an explicit default-deny stateful firewall, including for IPv6.

**11. What makes reflection/amplification DDoS possible, and how is it mitigated?**
UDP services that answer unauthenticated requests with much bigger replies (DNS ANY/DNSSEC, NTP monlist, memcached, SSDP, CLDAP), plus IP source spoofing. Mitigate with BCP 38, disabling or rate-limiting amplifying features (DNS response rate limiting, no monlist, memcached not on UDP), anti-amplification in protocol design (QUIC's 3× limit), and upstream scrubbing/anycast for victims.

**12. How would you design a UDP protocol so it can't be used for amplification?**
Never send more than about the request size to an unvalidated address. Validate the source with a stateless cookie/token round trip first (QUIC Retry, DTLS HelloVerifyRequest, WireGuard cookies). Pad client first messages so replies aren't bigger (QUIC requires **1200-byte Initial packets**). Rate-limit per source.

**13. What does DNSSEC protect, and what doesn't it?**
It protects the authenticity and integrity of DNS data from the zone owner to a validating resolver, including authenticated "doesn't exist" (NSEC/NSEC3), even against on-path attackers. It doesn't give confidentiality, doesn't protect stub → resolver unless the stub validates, does nothing for unsigned zones, and adds outage risk from operator mistakes.

**14. How does WireGuard stop a peer spoofing another peer's tunnel IP?**
Cryptokey routing: each peer's public key is tied to its AllowedIPs. After decrypting a packet with peer X's keys, WireGuard checks the inner source IP is within X's AllowedIPs and drops it otherwise. Outbound, the destination IP picks which peer's keys to use. So an inner IP is cryptographically bound to the key that sent it.

**15. Your service only accepts requests from the internal load balancer's IP. Is that enough?**
No. Anything that can send from or through that IP gets in: other tenants of the LB, SSRF through any service behind it, a compromised host in the subnet (for one-way attacks). It also doesn't identify the end user. Use mTLS or signed tokens between LB and service (or a service mesh), authenticate the user at the app layer, and keep the IP restriction only as attack-surface reduction.

**16. What is 0-RTT in TLS 1.3 and what risk does it add?**
On resumption, the client sends application data in its first flight, encrypted with a key from a previous session's PSK. An attacker who captures that flight can **replay** it, and it lacks forward secrecy relative to the PSK. Only allow idempotent requests in 0-RTT, or use server-side anti-replay (single-use tickets, a ClientHello recording window). Many deployments disable it for APIs.

**17. What is DNS rebinding and how do you defend a local service?**
A malicious site's domain first resolves to the attacker's server (which serves JavaScript), then (TTL 0) to 127.0.0.1 or an internal IP. The browser sees the same origin, so the JS can read the internal service's responses. Defend by validating the Host header against an allowlist, requiring auth even on localhost services (random tokens, as Jupyter does), HTTPS with proper certs, resolvers/browsers that block public → private rebinding, and Chromium's Private Network Access preflights.

**18. How would you detect a port scan and a DNS tunneling channel?**
Port scan: one source hitting many ports or hosts in a short window with mostly failed connections (Zeek `conn.log` states S0/REJ/RSTO, firewall deny logs, NetFlow fan-out). DNS tunneling: long or high-entropy subdomain labels, high query volume to one domain, unusual record types (TXT, NULL), many unique subdomains per domain, a client talking to external DNS directly instead of the corporate resolvers. Baseline normal and alert on outliers.

---

## 9. If you remember nothing else

1. **Network facts are not identity.** IPs, MACs, ports and (unprotected) DNS answers can all be faked. Prove identity with cryptography.
2. **TLS only protects the content.** Who you talk to, when, how much, and (without ECH) the site name still leak, and TCP RSTs can still kill connections.
3. **Encryption without verification is worthless against an active attacker.** Always check the chain **and the hostname**. Never ship `verify=False`.
4. **Local-network attacks (ARP spoofing) put attackers in the middle**, so assume the network is hostile and encrypt end to end.
5. **UDP + spoofing = reflection DDoS and DNS poisoning.** Good protocols validate the sender's address before sending big replies.
6. **DNS poisoning is a guessing game.** Random port + random TXID + 0x20 + strict validation beat off-path attackers; only DNSSEC (and DoT/DoH for the first hop) beat on-path ones.
7. **The easiest breach is a forgotten open port.** Bind to `127.0.0.1` or Unix sockets by default, and scan yourself against an allowlist.
8. **Default deny, including egress and IPv6.** NAT and "internal" networks aren't firewalls.
9. **TLS 1.3 removed the weak stuff** (RSA key exchange, CBC, compression, renegotiation) and signs the transcript, which is why the old named attacks don't apply to it.
10. **Only test networks you own or are authorized to test.** Scanning, spoofing and intercepting other people's traffic is illegal in most places (CFAA, Computer Misuse Act, wiretap laws); the labs all bind to 127.0.0.1 for that reason.

---

**Further reading** (from the README): RFC 9293 (TCP), 768 (UDP), 791 (IPv4), 826 (ARP), 6528 (ISN randomization), 5961 (blind in-window attacks), 4987 (SYN flooding); RFC 1034/1035 (DNS), 5452 (forged-answer resilience), 4033–4035 (DNSSEC), 7858 (DoT), 8484 (DoH), 7873 (DNS cookies); Kaminsky "Black Ops 2008"; SAD DNS (CCS 2020); RFC 8446 (TLS 1.3), 5869 (HKDF), 5280 (X.509), 9525 (service identity), 6962/9162 (CT), 8659 (CAA); [The Illustrated TLS 1.3 Connection](https://tls13.xargs.org/); Georgiev et al. 2012; the WireGuard paper (NDSS 2017); RFC 9000 §8 (QUIC anti-amplification); *Nmap Network Scanning*; *TCP/IP Illustrated, Vol. 1*.
