# Module 18 — Offensive Operations & Red Teaming

> You've spent seventeen modules learning to break, fix and detect individual
> flaws. A red team's job is to behave like a real adversary against the *whole*
> organization — people, process and technology at once — under written
> authorization, and to hand back findings the defenders can act on. For a
> software engineer moving into AppSec or a blue/purple-team role, the payoff of
> this module is not learning to "hack"; it's learning to **think in chains and
> campaigns** so you can predict, instrument and shorten an attacker's path.
> Every offensive concept here is paired with the telemetry it generates and the
> control that stops it. We stay at the level of a standard pentest textbook:
> methodology and concepts, never working weaponization.

> **Scope of this module.** This chapter deliberately contains **no** working
> malware, command-and-control code, phishing kits, or AV/EDR-evasion techniques.
> Those are not necessary to understand how red teams operate or how to defend
> against them, and publishing them would be reckless. Where a real engagement
> would use an offensive tool, we name the *category* and the *defensive
> signal*, and the labs exercise safe, local, non-weaponized analogues.

## Learning objectives

- **Explain** why authorization and rules of engagement (RoE) are the foundation
  of all offensive work, and what a sound scope and deconfliction process look
  like.
- **Map** an intrusion onto the kill chain and MITRE ATT&CK tactics, and use that
  map to reason about detection coverage.
- **Describe** reconnaissance and OSINT conceptually — passive vs active,
  certificate transparency, attack-surface management — and the defensive
  response to each.
- **Categorize** common initial-access vectors (exposed services, leaked secrets,
  weak credentials, phishing) and state the primary control against each.
- **Reason about** privilege escalation and lateral movement as graph problems,
  and explain Active Directory / Kerberos attacks (kerberoasting, pass-the-hash)
  from the defender's side: how to detect and prevent them.
- **Explain** command-and-control as a concept and why egress monitoring and
  network segmentation matter.
- **Write** a finding that a product team will actually fix, and run a purple-team
  loop that produces durable detections (labs 18a–18c).
- **Operate** ethically in a bug-bounty program: methodology, scope discipline and
  etiquette.

## Prerequisites

- Modules 06–12 (web, injection, authn/z, SSRF, APIs, supply chain) — the
  individual flaws a chain is built from.
- Modules 13–15 (cloud IAM, containers, identity) — where lateral movement and
  privilege escalation happen in modern estates.
- Module 16 (detection engineering) and 17 (incident response) — the blue side
  this module is in dialogue with. Lab 18c reuses the Module 16 engine.
- Python 3.9+ for the labs (stdlib only). A safe lab network or a single host;
  **never** point any of this at systems you don't own or aren't authorized to
  test.

---

## 1. Mental model: the engineer's view of an adversary

As a software engineer you reason about the *happy path* and a handful of error
cases. An attacker reasons about **everything else**: the forgotten subdomain,
the backup file, the service account whose password is in a wiki, the trust
relationship nobody documented. Red teaming is applied pessimism with a budget
and a deadline.

Two framings run through the whole module. The **kill chain** (Lockheed Martin)
is the linear story of one intrusion; **ATT&CK** is the matrix of *how* each step
is actually done, and it's what detection engineers organize around.

```
  Lockheed Martin Cyber Kill Chain                     where it shows up in this module
  ┌────────────────────────────────────────────┐
  │ 1 Recon         who/what is exposed          │ ── §3  OSINT, CT logs, ASM
  │ 2 Weaponize     build the lure/payload       │ ── (concept only; not covered operationally)
  │ 3 Deliver       email, web, USB, supply chain │ ── §4  initial-access categories
  │ 4 Exploit       run it on the target          │ ── §4  + labs 18a/18b
  │ 5 Install       persistence                   │ ── (concept only; Module 17 hunts it)
  │ 6 C2            remote control                 │ ── §7  egress monitoring
  │ 7 Act on Obj.   exfiltrate, encrypt, pivot     │ ── §5  lateral movement, §6 AD
  └────────────────────────────────────────────┘
```

The kill chain's value to a defender is that **breaking any one link stops that
intrusion**. You don't have to be perfect at every stage; you have to be good
enough at enough stages that the attacker's cost and noise exceed their budget.

ATT&CK refines this into **tactics** (the adversary's goal at a step) and
**techniques** (how they achieve it). The tactics, roughly in order:

```
  Recon ─► Resource Dev ─► Initial Access ─► Execution ─► Persistence ─► Priv Esc
    │                                                                        │
    └────────────◄───── Defense Evasion ◄── Credential Access ◄─────────────┘
                              │                    │
                              ▼                    ▼
                         Discovery ─► Lateral Movement ─► Collection ─► C2
                                                                        │
                                                                        ▼
                                                            Exfiltration / Impact
```

> **Interview tip:** When asked "how do you prioritize detections?", answer in
> ATT&CK terms: cover the **chokepoints** (credential access, lateral movement,
> C2) before the cheap, noisy edges (a single port scan). A scan is easy to see
> and cheap for the attacker to retry; credential theft is the pivot the whole
> campaign depends on.

The single most important idea in this module: **real breaches are chains of
small, individually-unremarkable weaknesses.** Lab 18a is the smallest honest
example — a served backup file plus an over-trusting API read the crown jewels
with no exploit code at all. Defenders who only chase "critical" single findings
miss the medium + low that chain into a critical path.

---

## 2. Authorization and rules of engagement

Everything in offensive security rests on one distinction: an authorized tester
and a criminal run the same commands. **The only thing that makes the work legal
and ethical is written authorization and staying inside it.** This is not
bureaucracy; it is the load-bearing wall. Get this wrong and the "red team" is a
computer crime.

### 2.1 The authorization package

Before a single packet is sent, a real engagement has, in writing and signed by
someone with the authority to grant it:

```
  ┌─────────────────────────── Engagement authorization ───────────────────────────┐
  │ Signed authority to test  : signed by an officer who OWNS the systems           │
  │ Scope (in / out)          : exact domains, IP ranges, apps, accounts, people    │
  │ Time window               : dates AND hours; blackout periods                   │
  │ Techniques allowed/denied : e.g. no DoS, no real phishing of named execs,       │
  │                             no production data exfil, social-eng limits         │
  │ Rules of engagement       : handling of discovered PII, "stop" conditions,      │
  │                             data retention/destruction, evidence handling       │
  │ Deconfliction             : a channel + who's on it, so blue can tell "us" from │
  │                             "a real attacker" without aborting the test          │
  │ Emergency contacts        : 24/7, both sides                                     │
  │ Get-out-of-jail letter    : testers carry proof of authorization on-site        │
  └────────────────────────────────────────────────────────────────────────────────┘
```

> **Pitfall:** "My manager said it was fine" is not authorization. The signer must
> *own* the asset. Testing a SaaS vendor, a cloud provider, or a third party you
> merely *use* requires **their** permission too — your contract with them usually
> forbids testing their multi-tenant control plane. Cloud providers publish what
> customer-side testing is allowed without prior approval; read it.

### 2.2 Scope discipline

Scope is both a legal boundary and a quality control. A scope that's too wide
invites accidental damage and un-reproducible findings; too narrow and the test
doesn't reflect how an attacker (who respects no scope) would actually move.

- **In-scope** is an explicit allowlist: these registrable domains, these CIDR
  ranges, these app URLs, these test accounts. If it isn't listed, it's out.
- **Out-of-scope** names the landmines even if they'd be in-range: production
  payment systems, third-party-hosted assets, employees' personal devices,
  anything regulated (medical devices, ICS/SCADA) unless specifically contracted.
- **Scope creep during an engagement** (you find a path to an out-of-scope
  system) stops at the boundary: you *report* the path, you don't cross it
  without a written scope change.

### 2.3 Deconfliction

A red team op and a real incident look identical to the SOC. **Deconfliction** is
the pre-agreed way for blue to ask "is this you?" and get a truthful answer,
without the testers tipping their hand to the whole org. Typically a trusted
control (the "white cell") holds a log of source IPs, tooling and timestamps; if
an alert fires, a named defender can confirm it was the exercise. This protects
the test (blue doesn't burn a day on a fake incident) *and* reality (a real
breach during the test still gets handled). In an **assumed-breach** or
**purple** exercise, deconfliction is continuous and collaborative.

> **In production:** Keep an engagement record even for internal tests: who
> authorized, scope, window, source IPs. When an auditor or your own IR team asks
> "what was this traffic?", you want the answer on file, not in someone's memory.

---

## 3. Reconnaissance and OSINT

Reconnaissance is building the map before you move. Conceptually it splits by
whether you touch the target.

```
     PASSIVE  (no packets to target; uses third parties & public data)
     ┌───────────────────────────────────────────────────────────────┐
     │ Certificate Transparency logs   WHOIS / RDAP   DNS history      │
     │ Search engines & code search    Job ads (tech stack)           │
     │ Public cloud storage indexes    Breach/combo dumps             │
     │ Social media (people, orgs)     GitHub/GitLab leaks            │
     └───────────────────────────────────────────────────────────────┘
                              │  build candidate asset & identity list
                              ▼
     ACTIVE   (packets to target; observable by the target)
     ┌───────────────────────────────────────────────────────────────┐
     │ DNS resolution & zone probing   Port/service scanning          │
     │ Web crawling & content disc.    Banner/version grabbing        │
     │ Vhost/subdomain brute force     TLS/HTTP fingerprinting        │
     └───────────────────────────────────────────────────────────────┘
```

**Passive recon** leaves no trace on the target because it queries third parties.
The richest source today is **Certificate Transparency (CT)**: every publicly
trusted TLS certificate is logged to append-only CT logs (RFC 6962), so anyone
can enumerate the subdomains an org has ever requested a cert for — including the
`staging.`, `vpn-test.`, `admin.` hosts someone thought were private.
`crt.sh`-style searches turn a domain into a subdomain list in seconds. Other
passive sources: **WHOIS/RDAP** for ownership and ranges, **passive DNS** for
historical resolutions, public **code search** for leaked secrets and internal
hostnames, and job postings that advertise the exact tech stack.

**Active recon** sends packets and is therefore observable: DNS lookups, port
scans (Module 02), web content discovery (the `/config.bak` guessing in lab 18a
is active recon), and version fingerprinting. It's faster and more current than
passive but it's the first thing a defender can *see*.

### Attack-surface management (ASM): the defender's recon

The defender's counter to recon is to **run the attacker's recon against
themselves, continuously**, and fix what shows up. That discipline is
**attack-surface management**:

```
  ASM loop (continuous):
     discover  ──►  what do we expose? (CT logs, DNS, cloud APIs, acquisitions)
        │
        ▼
     attribute ──►  is it really ours? who owns it?
        │
        ▼
     assess    ──►  is it patched, authed, meant to be public?
        │
        ▼
     remediate ──►  take it down / lock it down / put it behind SSO
        └────────────────── repeat; the surface changes daily ───────────────────┘
```

| Attacker recon | Defender's control |
|---|---|
| Enumerate subdomains from CT logs | **Monitor your own CT logs**; alert on certs you didn't request; inventory every name |
| Find forgotten/staging hosts | Asset inventory tied to provisioning; kill orphaned DNS (dangling-CNAME → subdomain takeover) |
| Port/service scan | Reduce exposure: default-deny egress/ingress, no management ports on the internet, put apps behind SSO/VPN/mTLS |
| Code/secret search | Secret scanning in CI and on public repos (Module 12); rotate on leak |
| Banner/version fingerprint | Patch cadence; suppress verbose version banners (defense in depth, not a fix) |

> **Interview tip:** "How would you reduce your company's attack surface?" — start
> with *inventory* ("you can't defend what you don't know you own"), then
> *exposure reduction* (SSO/VPN in front of everything, default-deny), then
> *continuous discovery* (CT + cloud-API enumeration), and note that **mergers &
> acquisitions** and **shadow IT** are where surface silently grows.

---

## 4. Initial access and the controls against each

Initial access is the attacker's first foothold inside the boundary. Four
categories cover the overwhelming majority of real intrusions. For each, the
*primary* control is the one that removes the category, not the one that merely
makes it harder.

```
   Internet ──► [ the four doors ] ──► foothold
                 ┌───────────────────────────────┐
                 │ 1 Exposed/vulnerable services  │
                 │ 2 Leaked secrets               │
                 │ 3 Weak / stuffed credentials   │
                 │ 4 Phishing (the human door)    │
                 └───────────────────────────────┘
```

### 4.1 Exposed and vulnerable services

An internet-reachable service with a known CVE, a default credential, or a
dangerous misconfiguration (an open admin panel, an unauthenticated API, the
`/config.bak` of lab 18a). This is **T1190, Exploit Public-Facing Application**.

- **Primary control:** *don't expose it.* Default-deny ingress; put management
  and internal apps behind SSO/VPN/mTLS; expose only what must be public.
- **Then:** patch on a cadence (and fast for internet-facing critical CVEs), kill
  default creds, and run ASM so you *know* what's exposed.
- **Detect:** scanning and exploitation attempts at the edge (WAF, IDS); new
  listening services (host telemetry); unusual first-seen paths. Lab 18a's served
  backup is detected in lab 18c.

### 4.2 Leaked secrets

An API key, token or password in a public repo, a client-side bundle, a container
image layer, CI logs, or a backup file. **T1552, Unsecured Credentials.** This is
the fastest-growing initial-access vector because it skips exploitation entirely
— the attacker just logs in.

- **Primary control:** keep secrets out of code and artifacts (Module 12): secret
  managers, short-lived/workload identity (Module 15), pre-commit and CI secret
  scanning, and scanning your *public* footprint.
- **Then:** make leaked secrets low-value — short TTLs, least privilege, and
  scoping so one key isn't god. Rotate on any suspected exposure.
- **Detect:** use of a credential from a new IP/ASN/geo; a key used outside its
  normal service context; Module 16's "login without MFA → CreateAccessKey" is
  this pattern in the cloud.

### 4.3 Weak and stuffed credentials

Guessable passwords, reused passwords (credential **stuffing**, lab 18b), and
password **spraying** (one common password across many accounts to dodge
per-account lockout). **T1110, Brute Force.**

- **Primary control:** **MFA**, ideally phishing-resistant (WebAuthn/passkeys).
  A stolen or guessed password alone stops being a credential.
- **Then:** breached-password screening (NIST 800-63B), per-IP throttling with
  backoff, and risk-based step-up. Lab 18b builds the screening and backoff
  (step-up is out of scope there).
- **Detect:** failed-login spikes, high distinct-username-per-source counts,
  impossible-travel successes, and a success right after a failure burst.

### 4.4 Phishing — the human door (awareness level)

Email, SMS, voice, or chat that tricks a human into running something or handing
over credentials/MFA. We treat phishing at **awareness and defense** level only —
this module builds no lures, kits, or payloads.

- **Primary control:** phishing-resistant MFA (so a phished password + OTP still
  fails), because you cannot patch people to zero.
- **Then:** email authentication (SPF, DKIM, DMARC with enforcement) to cut
  spoofing; attachment/link sandboxing; least privilege so a phished user is a
  small blast radius; and training that measures behavior, not quiz scores.
- **Detect:** newly-registered look-alike domains (CT logs again), mail-gateway
  verdicts, users reporting lures (make reporting one click), and OAuth
  consent-grant abuse ("illicit consent" — a malicious app the user approves).

> **Pitfall:** Simulated-phishing programs can do real harm — eroding trust,
> punishing victims, or using cruel lures (fake bonuses, layoffs). If your org
> runs them, they belong under the same authorization and ethics rules as any
> other offensive activity, and the goal is a *reporting* culture, not a *gotcha*
> culture.

| Door | Primary control (removes it) | Secondary | Key detection |
|---|---|---|---|
| Exposed service | default-deny ingress, behind SSO/VPN | patch, no defaults, ASM | edge scan/exploit, new paths |
| Leaked secret | secrets out of code; short-lived identity | least priv, rotation | credential use from new context |
| Weak/stuffed creds | phishing-resistant MFA | throttling, breach screening | failed-login spikes, impossible travel |
| Phishing | phishing-resistant MFA | SPF/DKIM/DMARC, least priv | look-alike domains, consent grants |

---

## 5. Privilege escalation and lateral movement

A foothold is rarely the goal. The attacker now works two directions: **up**
(more privilege on this host/account) and **sideways** (to other hosts, accounts,
services) toward the objective. Both are best understood as **graph** problems —
nodes are principals and resources, edges are "can authenticate / assume / admin
this".

```
      foothold (low priv)                       objective (crown jewels)
            │                                            ▲
            │  priv-esc (local)        lateral movement  │
            ▼                           (identity/trust) │
      ┌───────────┐  harvest creds  ┌───────────┐  reuse ┌───────────┐
      │  host A    │ ──────────────► │  host B    │ ─────► │  domain / │
      │ (user)     │                 │ (admin on  │        │  cloud    │
      │            │ ◄─ token/hash ─ │  B)        │        │  admin    │
      └───────────┘                 └───────────┘        └───────────┘
        the campaign is a PATH through this graph; defenders cut edges
```

**Privilege escalation** on a host exploits local misconfiguration: writable
service binaries or units, sudo rules, SUID binaries, kernel bugs, injectable
`PATH`/library search (Module 03), or on cloud/K8s a permissive IAM/RBAC policy
(Modules 13–14). The idea is always the same: find something you *can* change
that runs as something more privileged.

**Lateral movement** reuses *identity*. Once you have a credential, token, hash,
ticket, or key valid elsewhere, you move without re-exploiting anything. In cloud
it's assuming a role or using instance metadata creds (Module 13's IMDS SSRF); in
a Windows domain it's the AD/Kerberos techniques in §6.

### The defender's levers

- **Least privilege & segmentation** cut *edges* in the graph. The fewer places a
  credential is valid, the shorter every path. Micro-segment networks;
  scope cloud roles; separate tiers of admin (don't let a workstation admin log
  into a domain controller).
- **Credential hygiene** removes the fuel: no secrets in files/memory longer than
  needed, short-lived tokens (Module 15), no password reuse across tiers.
- **Attack-path mapping** is the defender running the graph analysis first. Tools
  like BloodHound (AD) or cloud IAM analyzers (Module 13's evaluator lab) compute
  "who can reach domain admin / crown-jewel bucket, and by what edges", so you
  can cut the shortest paths deliberately.
- **Detection** focuses on the *movement*: a credential used from a new host, a
  service account doing interactive logon, east-west traffic that normally never
  happens, anomalous role assumption.

> **Interview tip:** "What's the difference between privilege escalation and
> lateral movement?" — Priv-esc gains *more rights where you already are*; lateral
> movement *reuses rights somewhere else*. Modern estates are compromised mostly
> by lateral movement over **identity**, not by exploits — which is why
> credential hygiene and least privilege beat patching alone.

---

## 6. Active Directory and Kerberos (defender-oriented)

Most enterprises run on Active Directory, and most real-world lateral movement
goes through it. You don't need to be an AD red-teamer to defend it, but you do
need the mental model of how Kerberos authentication works and where its two
famous abuses live. We stay at the "what it is, how you detect and prevent it"
level.

### 6.1 Kerberos in one diagram

```
   client                         KDC (Domain Controller)                 service
     │  1. AS-REQ (I'm alice)          │                                      │
     │ ───────────────────────────────►│  checks alice, returns...            │
     │  2. AS-REP: TGT (encrypted      │                                      │
     │     with KRBTGT key) + session  │                                      │
     │ ◄───────────────────────────────│                                      │
     │  3. TGS-REQ: "give me a ticket   │                                      │
     │     for service HTTP/app"  +TGT  │                                      │
     │ ───────────────────────────────►│  returns...                          │
     │  4. TGS-REP: service ticket,     │                                      │
     │     encrypted with the SERVICE   │                                      │
     │     account's password hash      │                                      │
     │ ◄───────────────────────────────│                                      │
     │  5. AP-REQ: present service ticket to the service ───────────────────► │
```

The two things to hold onto: a **TGT** proves who you are (sealed with the
domain's `KRBTGT` key), and a **service ticket** is sealed with the **service
account's password hash**. Those two facts are exactly what the two attacks
abuse.

### 6.2 Kerberoasting

**What it is.** Any authenticated domain user can *request* a service ticket
(step 3–4) for any account that has a Service Principal Name (SPN) — typically
service accounts. That ticket is encrypted with the **service account's password
hash**. The attacker takes the ticket **offline** and brute-forces the password
against it. Service accounts often have old, human-chosen, never-expiring
passwords, so this works alarmingly often. It needs only a normal domain account
— no admin.

```
   normal user  ── TGS-REQ for SPN "MSSQLSvc/db01" ──►  KDC
                ◄── service ticket (enc. w/ db-svc's pw hash) ──
                        │
                        ▼  offline crack (no more traffic to AD)
                   db-svc password ──► log in as the service account
```

**How you detect it.** The ticket request itself is a normal event
(`4769`, Kerberos service-ticket request). The signals are *patterns*: one
account requesting tickets for **many** SPNs in a short time; requests specifying
weak **RC4** encryption (`0x17`) when your domain should be AES; and ticket
requests for sensitive service accounts from unusual hosts. This is a textbook
Module-16 correlation (fan-out of distinct SPNs per principal within a window).

**How you prevent it.**
- **Long, random passwords** for service accounts — use **group Managed Service
  Accounts (gMSA)**, which rotate automatically with 120+ character machine-set
  passwords that can't be cracked offline.
- **Disable RC4**; require AES, so a cracked ticket is far more expensive.
- **Least privilege** on service accounts: a cracked account you can't do much
  with is a contained loss.
- Remove unnecessary SPNs; audit which accounts are "kerberoastable".

### 6.3 Pass-the-hash (and pass-the-ticket)

**What it is.** NTLM authentication proves knowledge of a password by using its
**hash** directly — the plaintext is never needed. So an attacker who steals the
NTLM hash from one machine's memory (LSASS) can **authenticate as that user to
other machines without ever cracking it**. Pass-the-ticket is the Kerberos
cousin: steal and replay a TGT/service ticket. The nightmare variant,
**Golden Ticket**, is forging TGTs with a stolen `KRBTGT` key — total domain
compromise.

```
   host A (user is local admin)                 host B
     │ dump LSASS ─► NTLM hash of "svc-admin"     │
     │                                            │
     │ ── NTLM auth AS svc-admin, using the HASH ►│  "valid!" (no password needed)
     │                                            │  attacker is now svc-admin on B
```

**How you detect it.**
- Logon events where an account authenticates to many hosts in a way it never
  normally does; **NTLM** logons where you expect Kerberos; type-3 network logons
  from unexpected sources.
- Credential-dumping behavior on the host: processes reading LSASS memory (EDR
  signal), suspicious access to `lsass.exe`.
- A TGT used from a different machine/IP than it was issued to (pass-the-ticket);
  tickets with impossible lifetimes (golden-ticket forgery often gets lifetimes
  wrong).

**How you prevent it.**
- **Credential Guard / LSASS protection** so hashes can't be scraped from memory.
- **Tiered administration**: a privileged credential never logs into a
  lower-trust machine, so its hash is never in that machine's memory to steal.
  (This single control breaks most pass-the-hash paths.)
- **Disable NTLM** where possible; prefer Kerberos; **LAPS** so every local admin
  password is unique (a stolen local hash opens one box, not all of them).
- Protect `KRBTGT`: rotate it (twice) on compromise; monitor DC access; treat
  domain controllers as the highest tier.

> **Interview tip:** Kerberoasting is an *offline password* attack enabled by a
> design feature (anyone can request service tickets); pass-the-hash is an
> *authentication-protocol* attack (the hash *is* the credential). Prevention for
> the first is "make the password uncrackable" (gMSA, AES); for the second it's
> "never let the valuable credential touch an untrusted host" (tiering,
> Credential Guard).

---

## 7. Command and control (concept) and why egress matters

Once an attacker has a foothold they need to **control** it and move data — this
is **command and control (C2)**. We treat it strictly as a concept; this module
contains no C2 code or evasion technique.

Conceptually, an implant on the inside "calls home" to attacker-controlled
infrastructure and receives instructions. The defining design goal of modern C2
is to **blend into normal outbound traffic**: beacon over HTTPS to a
reputable-looking domain, or hide in DNS, or ride a legitimate SaaS/CDN
("domain fronting", "living-off-trusted-sites"). The key asymmetry for defenders:

```
          inside  │  outside
                  │
   implant ──────►│──────► C2 server
     (beacons out │        (attackers rarely connect IN; the host
      on a timer) │         initiates, to defeat inbound firewalls)
                  │
   defender's leverage is the EGRESS point ───────────┘
```

Because the implant initiates **outbound**, the choke point is **egress**, not
ingress. This is why egress monitoring and control matter so much:

- **Default-deny egress & proxying.** Make hosts reach the internet only through a
  proxy that logs and can filter by destination/category. A server that should
  only talk to your database and one API has no business making arbitrary HTTPS
  calls — deny it and the implant can't beacon.
- **Beaconing detection.** C2 beacons are periodic. Detect regular,
  low-jitter callbacks; long-lived connections with small, even data exchanges;
  and connections to newly-registered or low-reputation domains. DNS telemetry
  catches DNS-tunneling (high entropy, high volume of subdomain queries).
- **Segmentation.** Even with C2, a segmented network limits what the controlled
  host can reach — shrinking "act on objectives".
- **TLS inspection / JA3-style fingerprinting** where lawful and feasible, to spot
  tooling that doesn't look like a browser.

Lab 18c's egress-shaped lesson is small but real: the attacker's activity is a
*pattern across requests from one source*, and the detection is a correlation,
not a single bad packet. The same thinking scales to beaconing.

> **In production:** The highest-value, lowest-glamour C2 control is **egress
> allowlisting for servers**. Most server workloads have a tiny, known set of
> destinations. Default-deny egress there turns "the implant beacons out" into
> "the implant can't reach anything", and it's invisible to users.

---

## 8. Reporting

The deliverable of offensive work is **not** the shells you got; it's a report
that makes the organization measurably harder to breach. A finding nobody fixes
is wasted effort. Engineers consistently under-invest here, and it's the single
biggest differentiator between a good tester and a great one.

A finding that gets fixed has:

```
  ┌──────────────── one finding ────────────────────────────────────────────┐
  │ Title          : specific, not "Server misconfigured"                     │
  │ Severity        : risk-based (impact × likelihood), with your reasoning    │
  │ Affected assets : exact hosts/URLs/accounts                                │
  │ Reproduction    : numbered steps a dev can follow; least-privilege PoC     │
  │ Impact          : what it means for the BUSINESS, not just "RCE"           │
  │ Evidence         : screenshots/requests, enough to prove, not to re-attack │
  │ Remediation      : concrete, prioritized, with the root cause not just the │
  │                    symptom; link to the paved road (Module 26)             │
  │ References        : CWE/ATT&CK/OWASP so the fix generalizes                 │
  └───────────────────────────────────────────────────────────────────────────┘
```

Alongside per-finding detail, a report carries an **executive summary** (risk in
business language, for decision-makers) and a **narrative / attack path** (the
chain — this is where you show medium+low findings combining into critical, as in
lab 18a). Severity should be **risk-based**: a "critical" CVE on an isolated host
with no data is lower risk than a "medium" IDOR exposing all customer records.
Always propose the **root-cause** fix (and the systemic one — "add this to the
secure baseline") not just the point patch.

> **Pitfall:** Don't report the *tool output*. "Nessus says plugin 12345" is not a
> finding. Triage it, confirm it, and explain the real risk in context, or you
> train the org to ignore you.

---

## 9. Purple teaming

**Red** attacks, **blue** defends, and historically they met once a year in a
report. **Purple teaming** collapses that into a tight, collaborative loop: red
executes a technique, blue checks whether they saw it, and together they fix the
gap — then re-test immediately. It is the fastest way to turn offensive knowledge
into durable detections.

```
   ┌──────────────────────────── purple loop ────────────────────────────┐
   │ 1 pick a technique (ATT&CK ID)    e.g. T1552.001 creds-in-files      │
   │ 2 red executes it (safely, in scope)                                 │
   │ 3 blue checks telemetry: did anything fire? could it have?           │
   │ 4 gap? write/tune the detection  ──►  Module 16 rule                 │
   │ 5 red re-runs + tries a variation to test the rule's robustness      │
   │ 6 record coverage against the ATT&CK matrix; repeat next technique   │
   └──────────────────────────────────────────────────────────────────────┘
```

The point isn't to "win"; it's **coverage**. You walk the ATT&CK matrix,
technique by technique, and for each one answer: *can we prevent it, can we detect
it, and is our detection robust to the obvious variation?* Frameworks like MITRE
**Caldera** and **Atomic Red Team** provide safe, catalogued technique executions
so blue can validate detections without a full red-team engagement.

**Lab 18c is a purple loop in miniature:** the 18a exploit is the "red" execution,
its access log is the telemetry, the naive rule is the gap, and the robust rule is
the tuned detection — complete with a precision check so it doesn't page the SOC
on normal traffic. That precision check is the part beginners skip and
practitioners obsess over: a detection that cries wolf is worse than none.

---

## 10. Bug bounty methodology and etiquette

Bug bounty and public vulnerability-disclosure programs (VDPs) are authorized
testing at internet scale, and they're the most accessible on-ramp for an
engineer who wants hands-on offensive practice **legally**. The authorization is
the program's **policy page** — it is your scope and your rules of engagement, and
it is binding.

**Methodology** mirrors the chapter: read the scope and rules first; enumerate the
in-scope attack surface (subdomains via CT, endpoints, APIs, mobile apps); map
functionality and auth boundaries; probe for the flaw classes you know (Modules
06–12); and when you find something, **stop at proof** — demonstrate impact with
the least intrusive PoC that convinces, then write it up.

**Etiquette and ethics** are what keep it legal and keep you welcome:

- **Stay in scope.** Out-of-scope assets are off-limits even if reachable. Found a
  path to one? Report the path; don't walk it.
- **Minimize harm.** No DoS/stress testing unless explicitly allowed. Don't access
  more data than needed to prove impact — one record, not the whole table. Never
  pivot, persist, or exfiltrate.
- **Respect privacy.** If you encounter real user data (PII), stop, don't
  download it, and say so in the report.
- **Disclose responsibly.** Report privately through the program; give the vendor
  time to fix before any public write-up; follow **coordinated disclosure** norms
  (ISO/IEC 29147 for receiving, 30111 for handling).
- **No extortion, ever.** "Pay me or I release it" is a crime, not a bounty. The
  report is not conditional on payment.
- **One finding, one report; be reproducible; be kind.** Triagers are people with
  a queue. Clear, de-duplicated, reproducible reports get fixed and rewarded.

> **Pitfall:** "It was reachable so it was fair game" is not a legal defense.
> Authorization comes from the *policy*, not from the *reachability*. Programs
> (and the law) prosecute out-of-scope testing. The **Safe Harbor** clause in a
> program's policy is what protects you — read it, and stay inside it.

---

## Defense-in-depth summary

| Control | Layer | Stops / enables | Does NOT stop |
|---|---|---|---|
| Written authorization + RoE + deconfliction | process | illegal/uncoordinated testing; confusion with real incidents | a careless tester inside scope |
| Attack-surface management (continuous) | recon | forgotten/exposed assets becoming initial access | a well-known, intended, but vulnerable public app |
| Monitor your own CT logs | recon | mis-issued/look-alike certs; shadow subdomains | assets never given a public cert |
| Default-deny ingress, apps behind SSO/VPN/mTLS | network/edge | most exposed-service initial access (T1190) | an authenticated user who is phished/compromised |
| Secrets out of code; short-lived workload identity | identity | leaked-secret initial access (T1552); long-lived key theft | a secret leaked *and* used before rotation |
| Phishing-resistant MFA (WebAuthn/passkeys) | identity | stuffed/sprayed/phished passwords becoming access | session-token theft after login; consent-grant abuse |
| Per-IP throttling + breach-password screening (lab 18b) | auth | single-source credential stuffing; known-bad passwords | distributed low-and-slow stuffing |
| Least privilege + network segmentation | authz/network | lateral movement edges; blast radius | movement within an over-broad segment |
| Tiered admin + Credential Guard + LAPS | identity/host | pass-the-hash paths to high-value accounts | a credential stolen *within* its own tier |
| gMSA + AES-only Kerberos | identity | offline kerberoasting of service accounts | tickets for accounts still using RC4/weak pw |
| Default-deny **egress** + proxy logging | network | C2 beaconing from server workloads | C2 over an allowed destination (SaaS/CDN) |
| Purple-team loop + detections-as-code (M16) | detection | undetected techniques staying undetected | a technique you never tested for |
| Risk-based, root-cause reporting | process/learning | findings that never get fixed | findings you never discovered |

## Common mistakes engineers make

1. **Running offensive tooling without written authorization.** Same commands,
   very different legal outcome. Authorization first, always.
2. **Chasing only "critical" single findings.** Real breaches chain medium + low
   (lab 18a). Map the *path*, not just the CVSS leaderboard.
3. **Treating recon as a one-time step.** The attack surface changes daily;
   M&A and shadow IT add assets you don't know you own.
4. **Assuming the perimeter is the boundary.** Once identity is compromised,
   "inside" is wherever the credential is valid. Segment and least-privilege.
5. **Forgetting egress.** Teams lock down inbound and leave outbound wide open, so
   C2 and exfil walk out the front door.
6. **Service accounts with old, weak, never-expiring passwords.** Kerberoasting's
   fuel. Use gMSA.
7. **Letting privileged credentials touch untrusted hosts.** That's how
   pass-the-hash reaches domain admin. Tier your administration.
8. **Reporting tool output instead of triaged, business-framed risk.** It trains
   the org to ignore security.
9. **Writing detections that page on everything.** Low precision kills a detection
   program faster than low recall. Always test against benign traffic (lab 18c).
10. **Red and blue in separate rooms.** The value is in the purple *loop*, not the
    annual report.
11. **Cruel or unauthorized phishing simulations.** Build a reporting culture, not
    a gotcha culture, and put sims under the same ethics rules.
12. **Crossing scope "because it was reachable."** Reachability is not
    authorization — in a bounty or an engagement.

## Labs

| Lab | What you do | Difficulty | Time |
|---|---|---|---|
| [18a — Attack chain to a flag](labs/attack-chain-flag/LAB.md) | chain a served `/config.bak` backup → leaked admin token → secret flag; patch all three links (allowlist, remove secret, real session) with no command execution | ★★☆☆ | 45–75 min |
| [18b — Credential stuffing](labs/credential-stuffing/LAB.md) | replay a synthetic combo list against a login within a request budget; patch with per-IP/per-account exponential backoff and breached-password screening | ★★☆☆ | 45–75 min |
| [18c — Purple team](labs/purple-team/LAB.md) | capture 18a's JSON access log, see why a naive detection misses it, and write a robust Module-16 rule that fires on the attack and stays silent on benign traffic | ★★☆☆ | 60–90 min |

Run all: `bash scripts/test-labs.sh 18`. Mapping, as in Modules 16–17: for the
detection lab, "vulnerable" = weak rule, "patched" = robust rule, and the exploit
"succeeds" when the attack **evades** detection. All labs are localhost-only,
Python-stdlib, and contain no weaponization.

## Interview questions

<details><summary>1. What makes authorized offensive work legal, and what's in the authorization package?</summary>

Written authorization from someone who **owns** the systems, plus a scope
(explicit in/out allowlist), a time window, allowed/denied techniques, rules of
engagement (PII handling, stop conditions, data destruction), a deconfliction
channel, and emergency contacts. The same commands run by an authorized tester
and an attacker differ only in that signed authority and staying inside it.
Testing third parties (SaaS, cloud control planes, vendors) needs *their*
permission too.
</details>

<details><summary>2. Explain the kill chain and how a defender uses it.</summary>

Recon → Weaponize → Deliver → Exploit → Install → C2 → Act on Objectives. It's the
story of one intrusion. Its defensive value is that **breaking any single link
stops that intrusion**, so you don't need perfection at every stage — you need
enough coverage across stages to raise the attacker's cost and noise above their
budget. ATT&CK complements it by cataloguing *how* each stage is done, which is
what detections organize around.
</details>

<details><summary>3. Passive vs active reconnaissance — give examples and the defensive response.</summary>

Passive queries third parties and leaves no trace on the target: Certificate
Transparency logs (subdomain enumeration), WHOIS/RDAP, passive DNS, public code
search, breach dumps. Active sends packets to the target and is observable: DNS
probing, port/service scanning, web content discovery, version fingerprinting.
Defense: run the same recon against yourself continuously (attack-surface
management), monitor your own CT logs, kill orphaned DNS, and reduce exposure
(default-deny, SSO/VPN in front of everything).
</details>

<details><summary>4. Why do Certificate Transparency logs matter to both attacker and defender?</summary>

Every publicly trusted TLS cert is logged to append-only CT logs (RFC 6962). An
attacker enumerates an org's subdomains — including private-looking `staging.`,
`admin.`, `vpn.` hosts — just by reading them, no packets to the target. A
defender monitors their *own* CT logs to inventory every name they expose, catch
mis-issued or look-alike certificates (phishing-domain early warning), and find
shadow assets. It's free recon for both sides; the defender should use it first.
</details>

<details><summary>5. Name the four common initial-access categories and the primary control for each.</summary>

Exposed/vulnerable services → don't expose them (default-deny ingress, SSO/VPN).
Leaked secrets → keep secrets out of code/artifacts and use short-lived workload
identity. Weak/stuffed credentials → phishing-resistant MFA. Phishing →
phishing-resistant MFA (plus SPF/DKIM/DMARC and least privilege). The pattern:
the *primary* control removes the category; patching, throttling, and training
are secondary hardening.
</details>

<details><summary>6. What is credential stuffing, how is it different from brute force, and how do you stop it?</summary>

Stuffing replays **real** `user:password` pairs from someone else's breach,
betting on password reuse — so it's high-hit-rate and uses a different username
per request (dodging per-account lockout). Classic brute force guesses many
passwords for one account. Stop stuffing with phishing-resistant MFA (the real
fix), breached-password screening (NIST 800-63B), and per-IP/per-ASN throttling
with backoff and risk-based challenges. Lab 18b builds the throttle + breach
screen; note that distributed low-and-slow stuffing needs reputation and device
signals too.
</details>

<details><summary>7. Privilege escalation vs lateral movement.</summary>

Priv-esc gains *more rights where you already are* (writable service unit, sudo
rule, SUID, kernel bug, over-broad IAM/RBAC). Lateral movement *reuses an
identity valid somewhere else* (a credential, token, hash, ticket, or key) to
reach new systems without re-exploiting. Modern estates fall mostly to lateral
movement over identity, which is why least privilege, segmentation and credential
hygiene matter more than patch cadence alone. Both are graph problems: defenders
cut edges.
</details>

<details><summary>8. Explain kerberoasting and how you'd detect and prevent it.</summary>

Any authenticated domain user can request a Kerberos **service ticket** for any
account with an SPN; that ticket is encrypted with the **service account's
password hash**, which the attacker cracks **offline**. Detect: one principal
requesting many SPNs' tickets quickly, RC4 (`0x17`) requests in an AES domain, and
requests for sensitive accounts from odd hosts (event `4769` correlation).
Prevent: gMSA (auto-rotated 120-char passwords that can't be cracked), disable
RC4/require AES, least-privilege service accounts, and remove unnecessary SPNs.
</details>

<details><summary>9. What is pass-the-hash, and what single control breaks most of it?</summary>

NTLM proves knowledge of a password using its **hash** directly, so a stolen hash
*is* a usable credential — authenticate to other machines without cracking it.
The attacker scrapes it from LSASS memory on a host where a privileged account
logged in. The single most effective control is **tiered administration**: never
let a high-value credential authenticate to a lower-trust host, so its hash is
never in that host's memory to steal. Add Credential Guard (protect LSASS),
disable NTLM where possible, and LAPS so each local admin password is unique.
</details>

<details><summary>10. What is a Golden Ticket and why is it catastrophic?</summary>

A Golden Ticket is a forged Kerberos TGT created with the domain's stolen
**KRBTGT** account key. Because every TGT is sealed with that key, an attacker who
has it can mint tickets for any user (including domain admins) with arbitrary
validity — effectively permanent, stealthy domain dominance. Recovery requires
rotating the KRBTGT password **twice** (and treating the whole domain as
compromised). It's why domain controllers and KRBTGT are the crown jewels of an
AD estate.
</details>

<details><summary>11. C2 is about to beacon out of a compromised server. Where's your leverage?</summary>

The **egress** point. Implants initiate outbound (to defeat inbound firewalls and
NAT), so default-deny egress with a logging proxy is the highest-value control:
most server workloads have a tiny, known set of destinations, so arbitrary
outbound HTTPS/DNS is anomalous by definition. Detect periodic low-jitter
beacons, long-lived small-exchange connections, newly-registered/low-reputation
domains, and high-entropy DNS (tunneling). Segmentation then limits what a
controlled host can still reach.
</details>

<details><summary>12. What separates a report that gets fixed from one that doesn't?</summary>

Risk-based severity (impact × likelihood, in business terms), exact affected
assets, reproducible least-privilege steps, real business impact (not just "RCE"),
and a **root-cause** remediation tied to the paved road — plus an executive
summary and an attack-path narrative showing how medium+low findings chain into
critical. Reporting raw tool output, or symptom-only fixes, trains the org to
ignore security. The deliverable is a safer organization, not a trophy wall.
</details>

<details><summary>13. What is purple teaming and why is it more valuable than a once-a-year red-team report?</summary>

Purple teaming is a tight collaborative loop: red executes an ATT&CK technique,
blue checks whether they detected it, and together they close the gap and
immediately re-test — including the obvious evasion variation. It optimizes for
**coverage** across the ATT&CK matrix (can we prevent, detect, and robustly
detect each technique) rather than a single "we got in" narrative. Tools like
Atomic Red Team and Caldera make technique execution safe and repeatable. Lab 18c
is a miniature purple loop with a precision check.
</details>

<details><summary>14. Why is a low-precision detection worse than no detection?</summary>

A detection that fires on normal traffic trains analysts to ignore it (alert
fatigue), so the one true positive is dismissed with the noise, and it burns the
team's time and trust. Recall ("did we catch it") is worthless without precision
("was it real"). That's why every detection must be tested against a benign
corpus, as in labs 16 and 18c — the robust rule only alerts on the attack's
structural shape (ordered sequence, same principal, success outcomes, time
window), not a noisy single signal.
</details>

<details><summary>15. What are the ethics and limits of a bug-bounty engagement?</summary>

The program's policy page is your authorization and scope — binding. Stay in
scope (report, don't walk, paths to out-of-scope assets); minimize harm (no DoS
unless allowed, one record not the whole table, no persistence/pivot/exfil);
respect privacy (stop at real PII); disclose responsibly through the program and
honor coordinated-disclosure timelines; never extort. Reachability is not
authorization. The Safe Harbor clause is what legally protects good-faith
testing — read it and stay inside it.
</details>

<details><summary>16. You find a reachable path from an in-scope app to an out-of-scope production database. What do you do?</summary>

Stop at the boundary. Document the path and demonstrate it only up to the point
that proves the risk *without crossing into* the out-of-scope system (e.g. show
you can reach it, not that you dumped it). Report it immediately — including as a
potential high-severity finding and a scope-change question — and get written
authorization before going further. Crossing "because you could" is outside scope
and outside the law, regardless of good intentions.
</details>

## Further reading

- MITRE ATT&CK (Enterprise matrix, tactics & techniques): <https://attack.mitre.org/>
- Lockheed Martin, *Cyber Kill Chain*: <https://www.lockheedmartin.com/en-us/capabilities/cyber/cyber-kill-chain.html>
- PTES (Penetration Testing Execution Standard): <http://www.pentest-standard.org/>
- NIST SP 800-115, *Technical Guide to Information Security Testing and Assessment*
- OWASP Web Security Testing Guide (WSTG) and OWASP Amass (attack-surface mapping)
- NIST SP 800-63B, *Digital Identity Guidelines* (breached-password screening, MFA)
- RFC 6962, *Certificate Transparency*; crt.sh and the CT ecosystem
- RFC 4120, *The Kerberos Network Authentication Service (V5)*
- Microsoft, *Securing Privileged Access* / tiered administration model; gMSA; LAPS; Credential Guard docs
- MITRE Caldera (<https://caldera.mitre.org/>) and Atomic Red Team (<https://atomicredteam.io/>) for purple-team technique validation
- SpecterOps, *BloodHound* and the "attack paths" body of work (AD and cloud)
- ISO/IEC 29147 (vulnerability disclosure) and 30111 (vulnerability handling)
- The Computer Fraud and Abuse Act (US) and equivalents; HackerOne/Bugcrowd disclosure and Safe Harbor guidance
- *The Hacker Playbook* (Kim); *Penetration Testing* (Weidman); the Red Team Field Manual — as methodology references

## Ethics & legal note

Offensive security is defined by **authorization**. An authorized tester and a
criminal type the same commands; the difference is written permission from the
system owner and staying strictly inside the agreed scope, time window and rules
of engagement. Only test systems you **own** or are **explicitly authorized** to
test — for public programs, the policy page is that authorization, and its Safe
Harbor clause is your legal protection, so read it and stay inside it. Never test
third-party services, cloud control planes, or other people's accounts without
their permission. Minimize harm: don't access more data than needed to prove a
finding, don't persist or pivot beyond scope, stop at the first sight of real
personal data, and never run denial-of-service without explicit sign-off. Never
extort. Do not "hack back." Every lab in this module is deliberately
non-weaponized and runs only against local, synthetic targets you control; the
concepts here are taught so you can **defend**, and that is the only purpose for
which they should be used.
