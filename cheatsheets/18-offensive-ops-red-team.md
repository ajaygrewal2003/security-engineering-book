# Module 18 cheat sheet: Offensive Operations & Red Teaming

> Plain-English notes for [Module 18](../modules/18-offensive-ops-red-team/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every important fact, number and lab result is here, explained simply, with the defender's view first.
>
> **What this sheet is and isn't.** The module (and this sheet) teaches how *authorized* engagements are run and how defenders predict, detect and stop each attacker step. It contains no malware, command-and-control code, phishing kits, evasion tricks or working attack tooling. For the labs, this sheet explains the bug, what the exercise proves, the fix, the detection and what `test.sh` checks. For hands-on steps, use each lab's `SOLUTION.md` and its code folders.
>
> **Spoiler note:** the lab sections (part 4) explain the answers. Try each lab from its `LAB.md` first if you want to work it out yourself.

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [3.1 Mental model: chains, the kill chain and ATT&CK (README §1)](#31-mental-model-chains-the-kill-chain-and-attck-readme-1)
   - [3.2 Authorization and rules of engagement (§2)](#32-authorization-and-rules-of-engagement-2)
   - [3.3 Reconnaissance, OSINT and attack-surface management (§3)](#33-reconnaissance-osint-and-attack-surface-management-3)
   - [3.4 Initial access and the control against each door (§4)](#34-initial-access-and-the-control-against-each-door-4)
   - [3.5 Privilege escalation and lateral movement (§5)](#35-privilege-escalation-and-lateral-movement-5)
   - [3.6 Active Directory and Kerberos, from the defender's side (§6)](#36-active-directory-and-kerberos-from-the-defenders-side-6)
   - [3.7 Command and control, and why egress matters (§7)](#37-command-and-control-and-why-egress-matters-7)
   - [3.8 Reporting (§8)](#38-reporting-8)
   - [3.9 Purple teaming (§9)](#39-purple-teaming-9)
   - [3.10 Bug bounty methodology and etiquette (§10)](#310-bug-bounty-methodology-and-etiquette-10)
   - [3.11 Ethics, legal note and further reading](#311-ethics-legal-note-and-further-reading)
4. [Labs, with answers](#4-labs-with-answers)
5. [Commands to remember](#5-commands-to-remember)
6. [Defense in depth](#6-defense-in-depth)
7. [Common mistakes](#7-common-mistakes)
8. [Interview questions, with short answers](#8-interview-questions-with-short-answers)
9. [If you remember nothing else](#9-if-you-remember-nothing-else)

**Where each README section lives in this sheet**

| README section | This sheet |
|---|---|
| Intro, scope note, Learning objectives, Prerequisites | [Part 1](#1-what-this-module-is-about) |
| §1 to §10 | [Part 3](#3-topic-by-topic), 3.1 to 3.10, same order |
| Defense-in-depth summary | [Part 6](#6-defense-in-depth) |
| Common mistakes engineers make | [Part 7](#7-common-mistakes) |
| Labs | [Part 4](#4-labs-with-answers) |
| Interview questions (all 16) | [Part 8](#8-interview-questions-with-short-answers) |
| Further reading, Ethics & legal note | [3.11](#311-ethics-legal-note-and-further-reading) |

---

## 1. What this module is about

For seventeen modules you learned single flaws: how each one breaks, how to fix it, how to detect it. A **red team** puts them together. It behaves like a real adversary against the *whole* organization (people, process and technology at once), with written permission, and hands back findings the defenders can act on.

For a software engineer moving into AppSec, blue-team or purple-team work, the point is **not** learning to "hack". It's learning to **think in chains and campaigns**, so you can predict an attacker's path, put sensors (logs, alerts) along it, and make it shorter and noisier. Every attack idea in the module comes paired with the telemetry it leaves and the control that stops it.

> **The one big idea:** real breaches are **chains of small, individually unremarkable weaknesses**. A "medium" plus a "low" can add up to a "critical". Defenders who only chase single critical findings miss the path. And the only thing that separates an authorized tester from a criminal is **written authorization, and staying inside it**.

**What the module deliberately leaves out.** No working malware, no command-and-control (C2) code, no phishing kits, no antivirus/EDR evasion. Where a real engagement would use an offensive tool, the module names the *category* and the *defensive signal* instead. The labs use safe, local, synthetic stand-ins.

**Before this module (Prerequisites):**
- Modules 06–12 (web, injection, authentication/authorization, SSRF, APIs, supply chain): the individual flaws chains are built from.
- Modules 13–15 (cloud IAM, containers, identity): where privilege escalation and lateral movement happen in modern companies.
- Module 16 (detection engineering) and 17 (incident response): the blue side. **Lab 18c reuses the Module 16 detection engine.**
- Python 3.9+, standard library only. Run everything on your own machine. **Never** point any of it at systems you don't own or aren't authorized to test.

**After this module you should be able to (Learning objectives):**
- Explain why **authorization and rules of engagement (RoE)** are the foundation of all offensive work, and what good scope and deconfliction look like.
- **Map** an intrusion onto the **kill chain** and **MITRE ATT&CK**, and use that map to reason about where your detections are.
- Describe **reconnaissance** (passive vs active, Certificate Transparency, attack-surface management) and the defender's answer to each.
- Name the four common **initial-access** doors (exposed services, leaked secrets, weak credentials, phishing) and the primary control for each.
- Treat **privilege escalation and lateral movement** as graph problems, and explain **kerberoasting** and **pass-the-hash** from the defender's side.
- Explain **C2** as a concept and why **egress** (outgoing traffic) control and segmentation matter.
- **Write a finding** a product team will actually fix, and run a **purple-team loop** that produces lasting detections (labs 18a–18c).
- Behave ethically in a **bug bounty** program.

---

## 2. Key terms

| Term | Plain meaning |
|---|---|
| **Red team** | People who act like a real attacker against an organization, with permission, to find out how a breach would really happen. |
| **Blue team** | The defenders: the SOC (security operations center), detection engineers, incident responders. |
| **Purple team** | Red and blue working *together* in a tight loop: red runs a technique, blue checks if they saw it, both fix the gap. |
| **Penetration test (pentest)** | A narrower, time-boxed test of specific systems to find vulnerabilities. A red-team op is broader and goal-driven. |
| **Engagement** | One authorized testing job, with a scope, a time window and rules. |
| **Authorization** | Written, signed permission from someone who **owns** the systems. The legal basis of all testing. |
| **Rules of engagement (RoE)** | The agreed rules for an engagement: what's allowed, what's forbidden, how to handle personal data, when to stop. |
| **Scope** | The explicit list of what may be tested (in-scope) and what may not (out-of-scope). |
| **Deconfliction** | A pre-agreed way for defenders to ask "is this the test, or a real attacker?" and get a true answer. |
| **White cell** | The trusted referee of an exercise. Holds the log of the testers' source IPs, tools and times. |
| **Get-out-of-jail letter** | A letter testers carry on site proving they're authorized. |
| **Assumed breach** | A test that starts as if the attacker is already inside (for example with a normal employee account). |
| **Kill chain** | Lockheed Martin's 7-step story of one intrusion: Recon, Weaponize, Deliver, Exploit, Install, C2, Act on objectives. |
| **MITRE ATT&CK** | A public catalogue of real attacker behavior. **Tactics** = the attacker's goal at a step ("credential access"). **Techniques** = how they do it (each has an ID like `T1110`). |
| **TTPs** | Tactics, techniques and procedures: how an attacker operates. |
| **Chokepoint** | A step almost every attack must pass through (credential theft, lateral movement, C2). Best place for detections. |
| **Recon / OSINT** | Reconnaissance: building a map of the target. OSINT = open-source intelligence, using public information. |
| **Passive recon** | Recon that sends nothing to the target (it asks third parties or public data). The target can't see it. |
| **Active recon** | Recon that sends packets to the target (scans, crawling). The target *can* see it. |
| **Certificate Transparency (CT)** | Public, append-only logs of every publicly trusted TLS certificate (RFC 6962). Anyone can read which hostnames an org got certificates for. |
| **ASM** | Attack-surface management: continuously discovering and fixing what you expose to the internet. |
| **Shadow IT** | Systems set up without the security or IT team knowing. |
| **Subdomain takeover / dangling CNAME** | A DNS name still points at a cloud resource you deleted; someone else claims that resource and now serves content on your name. |
| **Initial access** | The attacker's first foothold inside. |
| **Foothold** | The first account or machine an attacker controls. |
| **Credential stuffing** | Replaying real `email:password` pairs leaked from *another* site's breach, betting people reuse passwords. |
| **Password spraying** | Trying one or two common passwords across *many* accounts, to stay under per-account lockout limits. |
| **Brute force** | Guessing many passwords for one account. |
| **Combo list** | A list of leaked `username:password` pairs. |
| **MFA / phishing-resistant MFA** | Multi-factor authentication. "Phishing-resistant" (WebAuthn, passkeys) means a fake site can't relay it, because the browser ties the login to the real site's domain. |
| **SPF / DKIM / DMARC** | Email authentication records that let receiving mail servers reject mail that fakes your domain. |
| **Privilege escalation (priv-esc)** | Getting *more rights where you already are* (user → admin on the same host or account). |
| **Lateral movement** | *Reusing rights somewhere else* to reach new hosts, accounts or services. |
| **Attack path / attack graph** | Nodes = accounts and resources; edges = "can log in to / assume / administer". An attack is a path through it. |
| **Blast radius** | How much damage is possible once one thing is compromised. |
| **Active Directory (AD)** | Microsoft's directory service that most companies use to manage Windows users, computers and permissions. |
| **Domain controller (DC)** | The server that runs AD and Kerberos for a Windows domain. The crown jewels. |
| **Kerberos** | The ticket-based login protocol AD uses (RFC 4120). |
| **KDC** | Key Distribution Center: the part of the DC that hands out Kerberos tickets. |
| **TGT** | Ticket-Granting Ticket: proves who you are. Sealed with the domain's `KRBTGT` key. |
| **Service ticket** | A ticket for one service, sealed with **that service account's password hash**. |
| **SPN** | Service Principal Name: the name that ties a service (like `MSSQLSvc/db01`) to the account it runs as. |
| **KRBTGT** | The special AD account whose key seals every TGT. Steal it and you can forge any ticket. |
| **NTLM** | An older Windows login protocol in which the password's **hash** itself works as the credential. |
| **LSASS** | The Windows process that holds logged-in users' credentials in memory. |
| **gMSA** | Group Managed Service Account: AD sets and rotates a long random password automatically (120 characters). |
| **LAPS** | Local Administrator Password Solution: gives every machine a unique, rotated local admin password. |
| **Credential Guard** | A Windows feature that isolates credential secrets so they can't be read from LSASS memory. |
| **Tiered administration** | Admin accounts are split by trust level, and a high-tier admin never logs into a lower-tier machine. |
| **C2 (command and control)** | How an attacker remotely controls a compromised machine: the machine "calls home" for instructions. |
| **Implant / beacon** | The attacker's program on a compromised host / its regular "call home" message. |
| **Egress / ingress** | Outgoing / incoming network traffic. |
| **Jitter** | Random variation in timing. Low-jitter, regular callbacks are a C2 tell. |
| **Telemetry** | The logs and events systems produce, which defenders analyze. |
| **Detection rule** | Logic that turns telemetry into an alert. Module 16 writes them as data (a mini Sigma format). |
| **Precision / recall** | Precision = of the alerts, how many were real. Recall = of the real attacks, how many alerted. |
| **False positive** | An alert on harmless activity. |
| **Alert fatigue** | Analysts learn to ignore a rule that cries wolf, so they miss the real one. |
| **Finding** | One documented weakness in a report. |
| **PoC** | Proof of concept: the smallest demonstration that a problem is real. |
| **Bug bounty / VDP** | A program that invites outsiders to report vulnerabilities (bounty = paid; VDP = vulnerability disclosure program, often unpaid). |
| **Safe Harbor** | The clause in a program's policy promising not to take legal action against good-faith testers who follow the rules. |
| **Coordinated disclosure** | Report privately, give the vendor time to fix, then publish. |
| **CFAA** | The US Computer Fraud and Abuse Act, the main US computer-crime law. Most countries have an equivalent (UK: Computer Misuse Act). |

---

## 3. Topic by topic

### 3.1 Mental model: chains, the kill chain and ATT&CK (README §1)

As an engineer you think about the *happy path* and a few error cases. An attacker thinks about **everything else**: the forgotten subdomain, the backup file, the service account whose password is on a wiki page, the trust relationship nobody wrote down. The module calls red teaming **"applied pessimism with a budget and a deadline."**

Two framings run through the module.

#### The kill chain (Lockheed Martin)

The kill chain is the **linear story of one intrusion**, in seven steps. Think of a burglary: case the house, get tools, approach, break the lock, hide a spare key, stay in contact with a lookout, take the valuables.

| # | Step | What happens | Where in the module | Defender's lever |
|---|---|---|---|---|
| 1 | **Recon** | Find out who and what is exposed | §3 | Know your own surface first (ASM, CT monitoring) |
| 2 | **Weaponize** | Build the lure or payload | concept only, not covered | (happens on the attacker's side, mostly invisible) |
| 3 | **Deliver** | Email, web, USB, supply chain | §4 | Mail filtering, default-deny ingress |
| 4 | **Exploit** | Run it on the target | §4, labs 18a/18b | Patching, MFA, no exposed admin panels |
| 5 | **Install** | Persistence (survive reboots, keep access) | concept only; Module 17 hunts it | Host monitoring, EDR |
| 6 | **C2** | Remote control | §7 | **Egress** control and beacon detection |
| 7 | **Act on objectives** | Steal data, encrypt it, pivot | §5, §6 | Segmentation, least privilege, tiered admin |

> **Note:** persistence itself isn't discussed in this module (§5 is about privilege escalation and lateral movement). Module 17 (incident response) is where persistence is hunted.

**The defender's value of the kill chain: breaking *any one* link stops that intrusion.** You don't have to be perfect at every step. You have to be good enough at enough steps that the attacker's **cost and noise** exceed their **budget**.

#### MITRE ATT&CK

ATT&CK zooms in. It splits each step into **tactics** (the attacker's *goal* right now) and **techniques** (*how* they reach it). It's what detection engineers organize their work around. The 14 enterprise tactics, roughly in order:

```
 Recon -> Resource Development -> Initial Access -> Execution -> Persistence -> Privilege Escalation
      -> Defense Evasion -> Credential Access -> Discovery -> Lateral Movement -> Collection
      -> Command and Control -> Exfiltration / Impact
```

Real attacks don't go in a straight line: attackers loop back (for example, steal credentials, move sideways, then escalate again).

Technique IDs you meet in this module:

| ID | Technique | Where |
|---|---|---|
| **T1190** | Exploit Public-Facing Application | §4.1, lab 18a |
| **T1552** / **T1552.001** | Unsecured Credentials / Credentials In Files | §4.2, lab 18a, §9 |
| **T1110** (.004 = Credential Stuffing) | Brute Force | §4.3, lab 18b |

Other standard IDs for this module's topics (not in the README, but useful to know): T1566 Phishing, T1558.003 Kerberoasting, T1550.002 Pass the Hash, T1550.003 Pass the Ticket, T1558.001 Golden Ticket, T1003.001 LSASS Memory, T1071 Application Layer Protocol (C2 over web/DNS), T1078 Valid Accounts.

> **Interview tip: "How do you prioritize detections?"** Answer in ATT&CK terms: cover the **chokepoints** first (credential access, lateral movement, C2), before the cheap, noisy edges (a single port scan). A scan is easy to see but costs the attacker nothing to retry somewhere else. Credential theft is the pivot the whole campaign depends on.

#### The most important idea: chains

**Real breaches are chains of small weaknesses.** Lab 18a is the smallest honest example: a backup file that's accidentally served, plus an API that trusts a fixed token, reads the crown-jewel secret **with no exploit code at all**. Each one alone scores "medium" or "low". Together they're critical. Defenders who only chase "critical" single findings miss the medium + low that chain into a critical path.

---

### 3.2 Authorization and rules of engagement (§2)

An authorized tester and a criminal **run the same commands**. The only thing that makes the work legal and ethical is **written authorization, and staying inside it**. The module calls this "the load-bearing wall", not bureaucracy. Get it wrong and the "red team" is a computer crime.

Analogy: a locksmith hired to test your locks and a burglar use the same picks. The signed work order is the difference.

#### The authorization package (§2.1)

Before a single packet is sent, a real engagement has all of this **in writing, signed by someone with authority to grant it**:

| Item | What it says |
|---|---|
| **Signed authority to test** | Signed by an officer who **owns** the systems |
| **Scope (in / out)** | Exact domains, IP ranges, apps, accounts, people |
| **Time window** | Dates **and** hours; blackout periods (e.g. no testing during month-end billing) |
| **Techniques allowed / denied** | e.g. no denial of service, no real phishing of named executives, no exfiltration of production data, limits on social engineering |
| **Rules of engagement** | What to do with personal data (PII) you find, "stop" conditions, how long data is kept and how it's destroyed, evidence handling |
| **Deconfliction** | A channel and the named people on it, so blue can tell "us" from a real attacker without stopping the test |
| **Emergency contacts** | Reachable 24/7, on both sides |
| **Get-out-of-jail letter** | Proof of authorization the testers carry on site |

> **Pitfall: "My manager said it was fine" is not authorization.** The signer must **own** the asset. Testing a SaaS vendor, a cloud provider, or any third party you merely *use* needs **their** permission too, and your contract with them usually forbids testing their shared (multi-tenant) control plane. Cloud providers publish what customers may test without asking first. Read it.

#### Scope discipline (§2.2)

Scope is both a **legal boundary** and a **quality control**. Too wide invites accidental damage and findings nobody can reproduce. Too narrow and the test doesn't reflect how a real attacker (who ignores scope) would move.

- **In-scope is an explicit allowlist:** these registrable domains, these IP ranges (CIDR), these app URLs, these test accounts. **If it isn't listed, it's out.**
- **Out-of-scope names the landmines**, even when they sit inside an in-scope range: production payment systems, assets hosted by third parties, employees' personal devices, anything regulated (medical devices, industrial control systems / ICS/SCADA) unless specifically contracted.
- **Scope creep during the test:** if you find a path to an out-of-scope system, you **stop at the boundary and report the path**. You don't cross it without a *written* scope change.

#### Deconfliction (§2.3)

To the SOC, a red-team operation and a real incident **look identical**. Deconfliction is the agreed way for blue to ask "is this you?" and get a truthful answer, without the testers revealing the exercise to the whole company.

How it usually works: a trusted **white cell** keeps a log of the testers' source IPs, tools and timestamps. When an alert fires, a named defender checks with the white cell. This protects:
- **the test:** blue doesn't burn a day on a fake incident, and
- **reality:** a *real* breach that happens during the test still gets handled.

In **assumed-breach** or **purple** exercises, deconfliction is continuous and open.

> **In production:** keep an **engagement record even for internal tests**: who authorized it, the scope, the window, the source IPs. When an auditor or your own incident-response team asks "what was this traffic?", the answer should be on file, not in someone's head.

---

### 3.3 Reconnaissance, OSINT and attack-surface management (§3)

Reconnaissance means **building the map before you move**. It splits by one question: *do you touch the target?*

| | **Passive** | **Active** |
|---|---|---|
| Sends packets to the target? | No. Uses third parties and public data | Yes |
| Can the target see it? | No | **Yes**, it's the first thing a defender can see |
| Examples | Certificate Transparency logs, WHOIS/RDAP, DNS history (passive DNS), search engines and code search, job ads (they reveal the tech stack), public cloud-storage indexes, breach dumps, social media, GitHub/GitLab leaks | DNS resolution and zone probing, port/service scanning (Module 02), web crawling and content discovery, banner/version grabbing, virtual-host/subdomain guessing, TLS/HTTP fingerprinting |
| Trade-off | Slower, may be out of date | Faster and current, but noisy |

Passive recon builds a **candidate list** of assets and people; active recon then checks it.

**Certificate Transparency is today's richest passive source.** Every publicly trusted TLS certificate is written to append-only public CT logs (RFC 6962). So anyone can list every subdomain an organization has *ever* got a certificate for, including `staging.`, `vpn-test.` and `admin.` hosts someone thought were private. A crt.sh-style search turns a domain into a subdomain list in seconds. Other passive sources: **WHOIS/RDAP** (who owns a domain or IP range), **passive DNS** (what a name used to resolve to), public **code search** (leaked secrets, internal hostnames), and job ads.

**Active recon** example from the labs: guessing `/config.bak` in lab 18a is active recon (web content discovery).

#### Attack-surface management (ASM): the defender's recon

The defender's answer is to **run the attacker's recon against yourself, continuously, and fix what shows up.** Like a shop owner walking around the building every night checking for unlocked windows, because the building keeps changing.

```
  discover  -> what do we expose? (CT logs, DNS, cloud APIs, acquisitions)
  attribute -> is it really ours? who owns it?
  assess    -> is it patched, authenticated, meant to be public?
  remediate -> take it down / lock it down / put it behind SSO
  ...repeat: the surface changes every day
```

| What the attacker does | The defender's control |
|---|---|
| Lists subdomains from CT logs | **Monitor your own CT logs**; alert on certificates you didn't request; keep an inventory of every name |
| Finds forgotten or staging hosts | Asset inventory tied to provisioning; delete orphaned DNS records (a dangling CNAME leads to subdomain takeover) |
| Port/service scanning | Reduce exposure: default-deny ingress and egress, no management ports on the internet, apps behind SSO/VPN/mTLS |
| Code / secret search | Secret scanning in CI and on public repos (Module 12); **rotate on leak** |
| Banner/version fingerprinting | Patch on a schedule; hide verbose version banners (defense in depth, **not** a fix) |

> **Interview tip: "How would you reduce your company's attack surface?"** Start with **inventory** ("you can't defend what you don't know you own"), then **exposure reduction** (SSO/VPN in front of everything, default-deny), then **continuous discovery** (CT logs + cloud-API enumeration). Point out that **mergers and acquisitions** and **shadow IT** are where the surface silently grows.

---

### 3.4 Initial access and the control against each door (§4)

Initial access is the attacker's **first foothold inside**. Four "doors" cover the vast majority of real intrusions. For each, the **primary control** is the one that *removes the door*, not one that just makes it harder to open.

```
  Internet --> [ 1 exposed/vulnerable services | 2 leaked secrets |
                 3 weak/stuffed credentials    | 4 phishing       ] --> foothold
```

#### Door 1: exposed and vulnerable services (§4.1)

An internet-reachable service with a known vulnerability (CVE), a default password, or a dangerous misconfiguration: an open admin panel, an API with no login, the `/config.bak` of lab 18a. ATT&CK **T1190, Exploit Public-Facing Application**.

- **Primary control: don't expose it.** Default-deny ingress. Put management and internal apps behind SSO, VPN or mTLS. Expose only what must be public.
- **Then:** patch on a schedule (fast for critical internet-facing CVEs), remove default passwords, run ASM so you *know* what's exposed.
- **Detect:** scanning and exploit attempts at the edge (WAF, IDS); new listening services (host telemetry); paths requested for the first time. Lab 18a's served backup is detected in lab 18c.

#### Door 2: leaked secrets (§4.2)

An API key, token or password in a public repo, a JavaScript bundle sent to browsers, a container image layer, CI logs, or a backup file. ATT&CK **T1552, Unsecured Credentials**. The README calls it the **fastest-growing** initial-access door, because it **skips exploitation entirely: the attacker just logs in.**

- **Primary control: keep secrets out of code and artifacts** (Module 12): secret managers, short-lived workload identity (Module 15), pre-commit and CI secret scanning, and scanning your *public* footprint.
- **Then: make leaked secrets low-value.** Short lifetimes, least privilege, narrow scope so no single key can do everything. Rotate on any suspected exposure.
- **Detect:** a credential used from a new IP, network (ASN) or country; a key used outside its normal service; Module 16's "login without MFA, then CreateAccessKey" is this pattern in the cloud.

#### Door 3: weak and stuffed credentials (§4.3)

Guessable passwords, reused passwords (**credential stuffing**, lab 18b), and **password spraying** (one common password across many accounts, to dodge per-account lockout). ATT&CK **T1110, Brute Force**.

| | Brute force | Spraying | Stuffing |
|---|---|---|---|
| Passwords tried | many | one or two common ones | real leaked ones |
| Accounts | one | many | many (one per leaked pair) |
| Beats per-account lockout? | no | yes | yes |
| Hit rate | low | low | **high** (people reuse passwords) |

- **Primary control: MFA, ideally phishing-resistant (WebAuthn / passkeys).** A stolen or guessed password alone stops being a credential.
- **Then:** breached-password screening (NIST SP 800-63B: reject passwords known to be compromised), per-IP throttling with backoff, and risk-based step-up (an extra check when a login looks risky).
- **Detect:** spikes in failed logins, many **distinct usernames from one source**, "impossible travel" successes, and **a success right after a burst of failures**.

> **Note:** lab 18b builds the breach screening, per-IP and per-account backoff and a global alert, but **not** a step-up challenge; that's named as out of scope in the lab.

#### Door 4: phishing, the human door (§4.4, awareness level only)

Email, SMS, voice or chat that tricks someone into running something or handing over a password or MFA code. The module covers phishing at **awareness and defense level only** and builds no lures or kits.

- **Primary control: phishing-resistant MFA**, so a phished password plus a one-time code still fails. You can't train people to zero mistakes.
- **Then:** email authentication (**SPF, DKIM, DMARC with enforcement**) to cut spoofing of your domain; sandboxing of attachments and links; least privilege so a phished user has a small blast radius; training that measures **behavior** (do people report?), not quiz scores.
- **Detect:** newly registered look-alike domains (CT logs again), mail-gateway verdicts, user reports (make reporting **one click**), and **OAuth consent-grant abuse** ("illicit consent": the user approves a malicious app, which gets access without a password).

> **Pitfall:** simulated-phishing programs can do real harm: eroding trust, punishing victims, using cruel lures (fake bonuses, fake layoffs). They belong under the same authorization and ethics rules as any offensive activity. The goal is a **reporting culture, not a gotcha culture**.

#### The four doors at a glance

| Door | Primary control (removes it) | Secondary | Key detection |
|---|---|---|---|
| Exposed service | default-deny ingress, behind SSO/VPN | patch, no defaults, ASM | edge scan/exploit, new paths |
| Leaked secret | secrets out of code; short-lived identity | least privilege, rotation | credential used from a new context |
| Weak/stuffed creds | phishing-resistant MFA | throttling, breach screening | failed-login spikes, impossible travel |
| Phishing | phishing-resistant MFA | SPF/DKIM/DMARC, least privilege | look-alike domains, consent grants |

---

### 3.5 Privilege escalation and lateral movement (§5)

A foothold is rarely the goal. From there the attacker works in two directions:
- **Up (privilege escalation):** more rights *where they already are*.
- **Sideways (lateral movement):** to *other* hosts, accounts and services, toward the goal.

Both are **graph problems**. Picture a map: nodes are accounts and resources; arrows are "can log in to", "can assume", "is admin of". The attack is a **path** across the map. **Defenders cut arrows.**

```
  foothold (low priv) --priv-esc--> host A as admin --harvest creds--> host B (admin) --reuse--> domain / cloud admin
                          the campaign is a PATH through this graph; defenders cut edges
```

**Privilege escalation** abuses a local misconfiguration: a service program or config the user can overwrite, loose `sudo` rules, SUID programs, kernel bugs, a hijackable `PATH` or library search (Module 03), or in cloud/Kubernetes an over-permissive IAM or RBAC policy (Modules 13–14). The idea is always the same: **find something you *can* change that runs with more privilege than you have.**

**Lateral movement reuses identity.** Once the attacker holds a credential, token, hash, ticket or key that's valid elsewhere, they move **without exploiting anything else**. In the cloud: assuming a role, or using instance-metadata credentials (Module 13's IMDS SSRF). In a Windows domain: the AD/Kerberos techniques in §6.

#### The defender's levers

| Lever | What it does | Analogy |
|---|---|---|
| **Least privilege and segmentation** | Cuts **edges**. The fewer places a credential works, the shorter every path. Micro-segment networks; scope cloud roles; separate admin tiers (a workstation admin must not be able to log into a domain controller). | Fewer doors between rooms |
| **Credential hygiene** | Removes the **fuel**: no secrets lying in files or memory longer than needed, short-lived tokens (Module 15), no password reuse across tiers. | No spare keys under mats |
| **Attack-path mapping** | The defender runs the graph analysis **first**. Tools like **BloodHound** (AD) or cloud IAM analyzers (Module 13's evaluator lab) compute "who can reach domain admin / the crown-jewel bucket, and by which edges", so you can cut the shortest paths on purpose. | Walking the burglar's route yourself |
| **Detection on the movement** | A credential used from a new host; a **service account doing an interactive logon**; east-west traffic that never normally happens; unusual role assumption. | Noticing someone in a corridor they never use |

> **Interview tip: "Priv-esc vs lateral movement?"** Priv-esc gains *more rights where you already are*; lateral movement *reuses rights somewhere else*. Modern companies are compromised **mostly by lateral movement over identity, not by exploits**, which is why credential hygiene and least privilege beat patching alone.

---

### 3.6 Active Directory and Kerberos, from the defender's side (§6)

Most companies run on **Active Directory**, and most real-world lateral movement goes through it. You don't need to be an AD attacker to defend it, but you do need the mental model of Kerberos and where its two famous abuses live. The module stays at "what it is, how you detect it, how you prevent it."

#### Kerberos in one diagram (§6.1)

Analogy: a theme park. At the gate you prove who you are and get a **wristband** (TGT). At each ride you show the wristband to the ticket booth and get a **ride ticket** (service ticket), which you hand to the ride operator.

```
 client                       KDC (domain controller)                  service
   | 1 AS-REQ  "I'm alice"  ---->|                                        |
   | 2 AS-REP  TGT (sealed with  |                                        |
   |           KRBTGT key)  <----|                                        |
   | 3 TGS-REQ "ticket for       |                                        |
   |           HTTP/app" + TGT ->|                                        |
   | 4 TGS-REP service ticket,   |                                        |
   |   sealed with the SERVICE   |                                        |
   |   ACCOUNT's password hash <-|                                        |
   | 5 AP-REQ  present service ticket ----------------------------------->|
```

**Hold on to two facts**, because the two famous attacks abuse exactly these:
1. A **TGT** proves who you are, sealed with the domain's **`KRBTGT`** key.
2. A **service ticket** is sealed with the **service account's password hash**.

#### Kerberoasting (§6.2)

**What it is.** Any logged-in domain user may *request* a service ticket (steps 3–4) for any account that has an **SPN**, which is usually a service account. That ticket is encrypted with the **service account's password hash**. The attacker takes the ticket away and guesses the password **offline**, with no more traffic to AD. Service accounts often have old, human-chosen, never-expiring passwords, so this works alarmingly often. It needs **only a normal domain account, no admin**.

Analogy: anyone in the building may ask for a locked box sealed with a manager's PIN. They take it home and try PINs at leisure; nobody sees the attempts.

**How you detect it.** The ticket request itself is a normal event (**Windows event `4769`**, Kerberos service-ticket request). The signals are **patterns**:
- one account requesting tickets for **many different SPNs** in a short time (a fan-out; a textbook Module 16 correlation rule: count distinct SPNs per principal within a window);
- requests asking for weak **RC4** encryption (**`0x17`**) when your domain should use AES;
- requests for sensitive service accounts from unusual hosts.

**How you prevent it.**
- **Long, random service-account passwords: use gMSA.** AD rotates them automatically with **120-character** machine-set passwords that can't realistically be cracked offline.
- **Disable RC4; require AES**, so cracking a ticket is far more expensive.
- **Least privilege** on service accounts: a cracked account that can't do much is a contained loss.
- Remove unnecessary SPNs; audit which accounts are "kerberoastable" (have an SPN and a human-set password).

#### Pass-the-hash and pass-the-ticket (§6.3)

**What it is.** NTLM authentication proves you know a password by using its **hash** directly; the plaintext is never needed. So an attacker who steals the NTLM hash from one machine's memory (**LSASS**) can **log in as that user on other machines without ever cracking it**. Analogy: the building accepts a photocopy of your key card.

- **Pass-the-ticket** is the Kerberos version: steal and replay a TGT or service ticket.
- **Golden Ticket** is the nightmare: with the stolen **`KRBTGT`** key the attacker can **forge TGTs** for anyone, with any lifetime. Total domain compromise.

```
 host A (attacker is local admin)                 host B
   reads LSASS memory -> NTLM hash of "svc-admin"
   NTLM login AS svc-admin using the HASH  ---->   "valid!" (no password needed)
```

**How you detect it.**
- An account authenticating to many hosts in a way it never normally does; **NTLM logons where you expect Kerberos**; type-3 (network) logons from unexpected sources.
- Credential-dumping behavior on the host: processes reading LSASS memory (an EDR signal), suspicious access to `lsass.exe`.
- A TGT used from a different machine or IP than it was issued to (pass-the-ticket); tickets with **impossible lifetimes** (forged Golden Tickets often get lifetimes wrong).

**How you prevent it.**
- **Credential Guard / LSASS protection**, so hashes can't be scraped from memory.
- **Tiered administration:** a privileged credential **never** logs into a lower-trust machine, so its hash is never in that machine's memory to steal. **This single control breaks most pass-the-hash paths.**
- **Disable NTLM** where possible and prefer Kerberos; **LAPS**, so every local admin password is unique (a stolen local hash opens one box, not all of them).
- Protect `KRBTGT`: **rotate it twice** after a compromise (AD keeps the previous key too, so one rotation leaves the stolen key valid); monitor DC access; treat domain controllers as the highest tier.

> **Interview tip:** kerberoasting is an **offline password attack** enabled by a design feature (anyone can request service tickets). Pass-the-hash is an **authentication-protocol attack** (the hash *is* the credential). Prevent the first with "make the password uncrackable" (gMSA, AES). Prevent the second with "never let the valuable credential touch an untrusted host" (tiering, Credential Guard).

---

### 3.7 Command and control, and why egress matters (§7)

After the foothold, the attacker needs to **control** the machine and move data out. That's **command and control (C2)**. The module treats it strictly as a concept, with no C2 code or evasion.

Conceptually, an **implant** inside "calls home" to attacker infrastructure and receives instructions. The main design goal of modern C2 is to **blend into normal outbound traffic**: regular HTTPS calls to a respectable-looking domain, hiding in DNS, or riding a legitimate SaaS or CDN ("domain fronting", "living off trusted sites").

**The key asymmetry for defenders:** the implant connects **outward**, because inbound connections would be blocked by firewalls and NAT. So the chokepoint is **egress, not ingress**.

```
     inside      |   outside
  implant ------>|------> C2 server      (the host starts the connection, on a timer)
                 |
        the defender's leverage is the EGRESS point
```

Analogy: a spy inside the building has to phone out. You can't stop every visitor walking in, but you *can* control which outside numbers the phones may call.

| Control | What it does |
|---|---|
| **Default-deny egress + a logging proxy** | Hosts reach the internet only through a proxy that logs and filters by destination. A server that should only talk to its database and one API has no business making arbitrary HTTPS calls. Deny it and the implant can't beacon. |
| **Beaconing detection** | Beacons are periodic. Look for regular, **low-jitter** callbacks; long-lived connections with small, even exchanges; connections to newly registered or low-reputation domains. **DNS telemetry** catches DNS tunneling (high-entropy names, high volumes of subdomain queries). |
| **Segmentation** | Even with working C2, a segmented network limits what the controlled host can reach, shrinking "act on objectives". |
| **TLS inspection / JA3-style fingerprinting** | Where lawful and feasible, spot tools whose TLS handshake doesn't look like a real browser. |

Lab 18c's link to this: the attacker's activity is a **pattern across several requests from one source**, so the detection is a **correlation, not one bad packet**. The same thinking scales up to beaconing.

> **In production:** the highest-value, lowest-glamour C2 control is **egress allowlisting for servers**. Most server workloads talk to a tiny, known set of destinations. Default-deny egress there turns "the implant beacons out" into "the implant can't reach anything", and users never notice.

---

### 3.8 Reporting (§8)

The product of offensive work is **not the shells you got**. It's a **report that makes the organization measurably harder to breach**. A finding nobody fixes is wasted effort. The module calls reporting the single biggest difference between a good tester and a great one, and the thing engineers most under-invest in.

**A finding that gets fixed has:**

| Part | What good looks like |
|---|---|
| **Title** | Specific ("Config backup served at /config.bak leaks admin token"), not "Server misconfigured" |
| **Severity** | **Risk-based** (impact × likelihood), with your reasoning |
| **Affected assets** | Exact hosts, URLs, accounts |
| **Reproduction** | Numbered steps a developer can follow; the least-privilege proof of concept |
| **Impact** | What it means for the **business**, not just "RCE" |
| **Evidence** | Screenshots or requests: enough to prove it, not enough to re-attack |
| **Remediation** | Concrete and prioritized; the **root cause**, not just the symptom; link to the paved road (Module 26) |
| **References** | CWE / ATT&CK / OWASP IDs, so the fix generalizes |

A report also has:
- an **executive summary**: the risk in business language, for decision-makers;
- a **narrative / attack path**: the chain. This is where you show medium + low findings combining into critical, as in lab 18a.

**Severity must be risk-based.** A "critical" CVE on an isolated host with no data is *lower* risk than a "medium" IDOR that exposes every customer record. Always propose the **root-cause** fix, and the systemic one ("add this to the secure baseline"), not only the point patch.

> **Pitfall: don't report the tool output.** "Nessus says plugin 12345" is not a finding. Triage it, confirm it, and explain the real risk in context, or you train the organization to ignore you.

---

### 3.9 Purple teaming (§9)

Traditionally **red** attacks, **blue** defends, and they meet **once a year in a report**. **Purple teaming** turns that into a tight, shared loop: red runs a technique, blue checks whether they saw it, together they fix the gap, then **re-test immediately**. It's the fastest way to turn offensive knowledge into lasting detections.

Analogy: a fire drill where the fire marshal and the building staff stand together, set off one alarm at a time, and fix each broken sensor before moving to the next.

```
 1 pick a technique (ATT&CK ID)      e.g. T1552.001 credentials in files
 2 red executes it (safely, in scope)
 3 blue checks the telemetry: did anything fire? could it have?
 4 gap? write or tune the detection  -> a Module 16 rule
 5 red re-runs it, plus a variation, to test the rule's robustness
 6 record coverage on the ATT&CK matrix; repeat with the next technique
```

**The point isn't to "win"; it's coverage.** Walk the ATT&CK matrix technique by technique, and for each answer three questions:
1. Can we **prevent** it?
2. Can we **detect** it?
3. Is our detection **robust** to the obvious variation?

Frameworks like **MITRE Caldera** and **Atomic Red Team** provide safe, catalogued technique executions, so blue can validate detections without a full red-team engagement.

**Lab 18c is a purple loop in miniature:**

| Purple-loop piece | In lab 18c |
|---|---|
| Red executes the technique | Lab 18a's chain is run |
| Telemetry | 18a's JSON access log |
| The gap | The naive rule (misses it) |
| The tuned detection | The robust rule |
| The precision check | Robust rule must stay silent on a benign log |

**The precision check is the part beginners skip and practitioners obsess over: a detection that cries wolf is worse than none.**

---

### 3.10 Bug bounty methodology and etiquette (§10)

Bug bounty programs and public vulnerability-disclosure programs (VDPs) are **authorized testing at internet scale**, and the most accessible **legal** way for an engineer to get hands-on offensive practice. **The program's policy page *is* your authorization**: it's your scope and your rules of engagement, and it's binding.

**Methodology** mirrors the module:
1. Read the scope and rules **first**.
2. Enumerate the in-scope attack surface (subdomains via CT, endpoints, APIs, mobile apps).
3. Map the functionality and the authentication/authorization boundaries.
4. Probe for the flaw classes you know (Modules 06–12).
5. When you find something, **stop at proof**: show impact with the least intrusive PoC that convinces, then write it up.

**Etiquette and ethics** (what keeps it legal and keeps you welcome):

| Rule | In practice |
|---|---|
| **Stay in scope** | Out-of-scope assets are off-limits even if reachable. Found a path to one? **Report the path; don't walk it.** |
| **Minimize harm** | No DoS or stress testing unless explicitly allowed. Access only enough data to prove impact: **one record, not the whole table**. Never pivot, persist or exfiltrate. |
| **Respect privacy** | If you see real personal data (PII): stop, don't download it, say so in the report. |
| **Disclose responsibly** | Report privately through the program; give the vendor time to fix before any public write-up; follow coordinated-disclosure norms (**ISO/IEC 29147** for receiving reports, **ISO/IEC 30111** for handling them). |
| **No extortion, ever** | "Pay me or I publish it" is a crime, not a bounty. The report is never conditional on payment. |
| **One finding, one report** | Be reproducible, de-duplicated and kind. Triagers are people with a queue. |

> **Pitfall: "It was reachable, so it was fair game" is not a legal defense.** Authorization comes from the **policy**, not from **reachability**. Programs (and the law) prosecute out-of-scope testing. The **Safe Harbor** clause in the policy is what protects you: read it, and stay inside it.

---

### 3.11 Ethics, legal note and further reading

**The module's ethics and legal note, in short:**
- Offensive security is defined by **authorization**. The difference between a tester and a criminal is written permission from the system owner and staying strictly inside the agreed **scope, time window and rules of engagement**.
- Only test systems you **own** or are **explicitly authorized** to test. For public programs, the policy page is that authorization and its Safe Harbor clause is your legal protection.
- Never test third-party services, cloud control planes, or other people's accounts without **their** permission.
- **Minimize harm:** access no more data than needed to prove a finding; don't persist or pivot beyond scope; stop at the first sight of real personal data; never run denial of service without explicit sign-off.
- **Never extort. Never "hack back"** (attacking someone who attacked you is still a crime).
- Every lab is non-weaponized and runs only against local, synthetic targets. The concepts are taught so you can **defend**, and that's the only purpose they should be used for.

**Further reading** (from the README): MITRE ATT&CK (<https://attack.mitre.org/>); Lockheed Martin *Cyber Kill Chain*; PTES (Penetration Testing Execution Standard); NIST SP 800-115 (technical guide to security testing); OWASP Web Security Testing Guide (WSTG) and OWASP Amass (attack-surface mapping); NIST SP 800-63B (breached-password screening, MFA); RFC 6962 (Certificate Transparency) and crt.sh; RFC 4120 (Kerberos V5); Microsoft *Securing Privileged Access* / tiered administration, gMSA, LAPS and Credential Guard docs; MITRE Caldera (<https://caldera.mitre.org/>) and Atomic Red Team (<https://atomicredteam.io/>); SpecterOps *BloodHound* and the "attack paths" work; ISO/IEC 29147 and 30111; the CFAA and equivalents, plus HackerOne/Bugcrowd disclosure and Safe Harbor guidance; *The Hacker Playbook* (Kim), *Penetration Testing* (Weidman), the Red Team Field Manual, as methodology references.

---

## 4. Labs, with answers

All three labs are **localhost-only, Python standard library only, and contain no weaponization**. They run natively on a Mac (no VM needed), in the `lab` VM, or in the lab container. Run all three from the repo root with `bash scripts/test-labs.sh 18` (or `make test-labs M=18`).

**How "vulnerable / patched / exploit" works here.** For 18a and 18b it's the usual pattern: `bash test.sh` checks that the exploit **succeeds against `vulnerable/`** and **fails against `patched/`**, and that real users still work. For the detection lab 18c (same as Modules 16–17): `vulnerable/` = a **weak rule**, `patched/` = a **robust rule**, and the "exploit succeeds" when the attack **evades detection**.

The three labs tell one story:

```
 18a  RED:    find the chain (served backup -> leaked token -> admin flag), then fix all 3 links
 18b  RED:    replay leaked passwords at a login, then add throttling + breach screening
 18c  PURPLE: take 18a's real log, see the naive rule miss it, write the robust rule
```

### Lab 18a: Attack chain to a flag

[LAB.md](../modules/18-offensive-ops-red-team/labs/attack-chain-flag/LAB.md) · [SOLUTION.md](../modules/18-offensive-ops-red-team/labs/attack-chain-flag/SOLUTION.md) · code: [vulnerable/](../modules/18-offensive-ops-red-team/labs/attack-chain-flag/vulnerable/) · [patched/](../modules/18-offensive-ops-red-team/labs/attack-chain-flag/patched/) · [exploit/](../modules/18-offensive-ops-red-team/labs/attack-chain-flag/exploit/) · ★★☆☆ · 45–75 min · port **21010**

**Goal:** chain two small flaws in a toy "Widgets API" to read `GET /admin/flag`, then patch all three weak links so the attacker can't reach the flag but a real logged-in admin still can. There's **no command execution anywhere**: you don't need it, and that's the lesson.

**The bug: three weaknesses that line up** (all in `vulnerable/server.py`):

| # | Weakness | Alone it looks like | ATT&CK |
|---|---|---|---|
| 1 | The static-file map includes `/config.bak`: a config **backup left in the web root** is served to anyone | "medium: information disclosure" | recon + **T1190** |
| 2 | The backup (and the live config) contains the secret `ADMIN_API_TOKEN` | "secret in config" | **T1552.001** credentials in files |
| 3 | `/admin/flag` authenticates by comparing the `Authorization: Bearer` header to that **static token**: no user, no session, no expiry. **Possession is authentication.** | "simple API auth" | broken access control |

Chained: one unauthenticated visitor, **two plain GET requests, all `200` responses**, and they hold the crown-jewel flag `FLAG{backup_file_leaked_the_admin_token}`. Hands-on steps are in [SOLUTION.md §3](../modules/18-offensive-ops-red-team/labs/attack-chain-flag/SOLUTION.md).

**What the exercise demonstrates:**
- Risk belongs to **paths**, not individual findings. Each link is "medium at worst"; the chain is critical.
- The attack is **quiet**: no errors, only `200`s. With `ACCESS_LOG=/path/file.jsonl` the server writes a JSON access log; the two lines it leaves are exactly what lab 18c detects. Note the attacker's request is `/config.bak?cb=1734`: the app ignores the query string when routing but **logs it as-is**, so a detection that looks for exactly `/config.bak` misses it.
- The exploit sets `X-Forwarded-For: 198.51.100.23` (a reserved documentation address), so the log has a meaningful client IP for 18c to correlate on.

**The fix** (`patched/server.py`). Each fix alone breaks the chain; together they survive a regression in any one:

| Link | Vulnerable | Patched | Why it closes the hole |
|---|---|---|---|
| 1. Backup served | `/config.bak` in the served map | `STATIC_ALLOW` lists only public pages (`/`, `/index.html`, `/login`); `/config.bak` → **404** | Nothing is reachable just because it sits next to the app |
| 2. Secret in a file | Token in `CONFIG` and `CONFIG_BAK` | **No token anywhere** | A future leaked backup contains nothing to spend |
| 3. Static bearer auth | `Bearer == static token` | Password login → **signed, server-tracked, 15-minute session cookie**; bearer tokens refused (**401 "login required"**) | Possessing a string no longer makes you admin |

Details of the patch worth remembering:
- Admin password stored as **PBKDF2-SHA256, 120,000 iterations** (a fixed demo salt; real systems use a random salt per user).
- Session cookie = `<random id>.<HMAC signature>`, signed with a **random 32-byte key** made at server start; the id must also be in the server's session table and not expired (TTL **900 s = 15 min**).
- Cookie flags `HttpOnly` (JavaScript can't read it) and `SameSite=Strict` (not sent on cross-site requests). Comparisons use `hmac.compare_digest` (constant time).
- If you can ship only **one** fix today, ship **fix 3**: it protects against the token leaking from *anywhere* (backups, logs, CI, chat). And rotate the leaked token immediately.

**What it still does NOT cover:**
- **Session theft:** a stolen live cookie (XSS, shared machine) is admin for up to 15 minutes (Modules 08, 09).
- **The admin password:** the problem moves to "can the attacker log in?", which is lab 18b. Add MFA.
- **The allowlist rots** if someone adds a path carelessly. Durable fix: serve static files from a directory that contains *only* public assets, and keep secrets in a secret manager.
- No logout or server-side revocation; sessions live in process memory; no rate limiting on `/login`.

**Detection:**
- Alert on **any `200` to a backup-suffixed path** (`.bak`, `.old`, `.swp`, `~`). There's no legitimate reason to serve one.
- Alert on the **sequence**: one client reads a backup/config file, then touches an admin endpoint, within a short window. Normalize the path first (strip the query string, decode, lower-case). That's lab 18c.

**Real test output** (run on this Mac while writing this sheet; matches SOLUTION.md §6):
```
== exploit vs vulnerable ==
[1] leaked admin token from /config.bak: adm_live_7f3c9a1e2b8d4f60
[2] GET /admin/flag with stolen token -> 200
    {"flag": "FLAG{backup_file_leaked_the_admin_token}"}
EXPLOIT SUCCEEDED
== exploit vs patched ==
[1] GET /config.bak -> 404: no backup served
EXPLOIT FAILED
== functional check vs patched (legit admin) ==
[legit] authenticated admin read the flag as intended
EXPLOIT SUCCEEDED
PASS: chain works on vulnerable, is blocked on patched, legit admin still works
```

**What test.sh checks:**
1. Port 21010 (override with `PORT=...`) is free; if not, it stops with `ERROR: port 21010 is already in use` and **exit code 3**.
2. Starts the vulnerable server, runs the exploit: must **exit 0** (chain works).
3. Starts the patched server, runs the exploit: must **exit 1** (blocked).
4. Starts the patched server, runs the exploit with `--legit` (log in as admin with the password, use the session cookie): must **exit 0** (a fix that locks out the real admin is a broken fix).

**Common mistake:** a stale server you started by hand still holds port 21010. On a Mac: `lsof -ti tcp:21010 | xargs kill` (`fuser -k 21010/tcp` is the Linux form).

### Lab 18b: Credential stuffing

[LAB.md](../modules/18-offensive-ops-red-team/labs/credential-stuffing/LAB.md) · [SOLUTION.md](../modules/18-offensive-ops-red-team/labs/credential-stuffing/SOLUTION.md) · code: [vulnerable/](../modules/18-offensive-ops-red-team/labs/credential-stuffing/vulnerable/) · [patched/](../modules/18-offensive-ops-red-team/labs/credential-stuffing/patched/) · [exploit/](../modules/18-offensive-ops-red-team/labs/credential-stuffing/exploit/) · [data/](../modules/18-offensive-ops-red-team/labs/credential-stuffing/data/) · ★★☆☆ · 45–75 min · port **21020**

**Goal:** replay a **100% synthetic** combo list against a login endpoint until the valid pair lands, **within a request budget of 25**. Then patch the server so the same attacker runs out of budget before confirming anything, while a real user still logs in.

**The data:**
- `data/leaked_credentials.txt`: **30** synthetic `email:password` pairs (reserved `example.com`/`example.org` addresses). The **20th pair** is `victim@example.com:hunter2-breached`, a password the victim reused. (It's on file line 27, after the comment header.)
- `data/breached_passwords.txt`: a synthetic breach corpus of **15** passwords, which includes `hunter2-breached`.

**The bug:** the vulnerable `/login` does one thing: correct password → `200` with a session, else `401`. **No limit on attempts**, no per-IP or per-account counter, and no check of whether a password is already public. `/register` accepts any password, even `password`. Nothing was "guessed": the weakness is **unlimited attempts plus a reused, already-breached password**. One good property already there: unknown user and wrong password give the **same** `401 {"error": "invalid credentials"}`, so the login doesn't reveal which emails have accounts.

**What the exercise demonstrates:**
- Against the vulnerable server the valid pair is confirmed on **request 20 of 25**, with **0 throttled** responses: the attacker's own budget is the only limit. (With `--budget 10` the same attack fails, which shows what "budget" means.)
- The **request budget** models reality: attackers have finite proxies, time and patience. **A defense wins if it pushes the valid pair out of budget.**
- **Why a per-account limit barely helps against stuffing:** every request uses a *different* username, so no account accumulates failures. What repeats is the **source** (IP, network, device).

**The fix: four layers** in `patched/server.py`:

| Layer | How it works | Hole it closes |
|---|---|---|
| **1. Per-peer exponential backoff** | Keyed on the real **TCP peer address**. **5 free failures** (`THRESHOLD = 5`), then locked: **2 s**, doubling each further failure (4, 8, 16 s …), capped at **3600 s (1 h)**. Failures older than **900 s (15 min)** drop out. Locked attempts get **429 + `Retry-After`**. | One source spraying a combo list |
| **`X-Forwarded-For` trusted only from `TRUSTED_PROXIES`** | The header is attacker-controlled text. It's believed only when the direct peer is your own load balancer (list empty by default); then the client is the right-most hop that isn't a trusted proxy. | The header-rotation trick; source spoofing |
| **2. Per-account backoff** | Same mechanism, keyed by username. Lenient and cleared on success. | Many sources hammering one account |
| **3. Global failed-login signal** | Counts failed + throttled logins across **all** sources in a **60 s** window; above **20** it logs an `ALERT` (in production: page the SOC, turn on a challenge). | Distributed stuffing where no single source is hot |
| **4. Breached-password check** | At **registration**: a breached password → **422** (case-insensitive exact match). At **login**: a correct-but-breached password gets the **byte-for-byte same 401** as a wrong one, **no session**, and the account is flagged for an **out-of-band reset** (simulated by a log line and a `RESET_REQUIRED` set). This is NIST SP 800-63B compromised-credential screening. | A publicly known password is no longer a credential, and the response doesn't confirm the pair |

Also: the server **always hashes** (a dummy hash for unknown users) so timing doesn't reveal which usernames exist; a lock protects the counters because the server handles requests concurrently; `429` rejections **don't** count as new failures; success clears both counters.

**Why the same 401 matters (no oracle):** if "correct but breached" had its own response (an earlier version returned 403), the login would *confirm* the pair to the attacker, who could then try it on other sites. Identical responses remove the signal; the real owner is told through a channel the attacker doesn't control (the email on file).

**Result against the patched server:** 5 real attempts (pairs 1–5), then **20 bounces off 429**. The victim's pair 20 is never even tried, and even if it were, it would get the same 401 and no session. Sending a different fake `X-Forwarded-For` each time (`--rotate-xff`) changes nothing, because all 25 requests come from one real TCP peer. During that run the global signal also fires: `ALERT global failed-login rate 21/60s exceeds 20: possible distributed credential stuffing`.

**What it still does NOT cover:**
- **Distributed low-and-slow stuffing** from genuinely different IPs (residential proxies, botnets). The per-peer throttle sees one try per address. The global signal here only *alerts*; production needs challenges (CAPTCHA, proof-of-work) or step-up, backed by IP/ASN reputation, device fingerprinting and velocity across all accounts.
- **A wrong `TRUSTED_PROXIES` list.** Trust too much and the header trick works again; trust too little and every user looks like your load balancer's IP and the whole site locks out.
- **Lockout as DoS:** a per-account limit lets anyone lock a victim out on purpose. Avoid hard lockouts.
- **The corpus is tiny.** Real screening uses Pwned Passwords (the k-anonymity range API: send only the first 5 hex characters of the SHA-1 hash, filter locally) or a large offline hash set.
- **The real fix is MFA**, ideally phishing-resistant. Then a correct password alone isn't enough.

**Detection:** in auth logs, look for a spike in **failed** logins from one IP or ASN across **many distinct usernames**, a high failure-to-success ratio, then a sudden success. Alert on `distinct_usernames_per_ip` over a window, on `429` volume, and on a success right after a failure burst from the same source. Feed these to the Module 16 engine.

**Real test output** (run on this Mac while writing this sheet; matches SOLUTION.md §6):
```
== stuffing vs vulnerable ==
[20/25] VALID PAIR FOUND: victim@example.com (combo line 20) session=sess-ffbe8cff4f9f8d8b
EXPLOIT SUCCEEDED
== stuffing vs patched ==
spent 25 requests, 20 throttled (429), no session obtained within budget
EXPLOIT FAILED
== functional check vs patched (real user) ==
[legit] strong-password user registered and logged in fine
EXPLOIT SUCCEEDED
== XFF-rotation trick vs vulnerable ==
[20/25] VALID PAIR FOUND: victim@example.com (combo line 20) session=sess-ffbe8cff4f9f8d8b
EXPLOIT SUCCEEDED
== XFF-rotation trick vs patched ==
spent 25 requests (rotating X-Forwarded-For), 20 throttled (429), no session obtained within budget
EXPLOIT FAILED
PASS: stuffing (plain and XFF-rotating) succeeds on vulnerable, is blocked on patched, real login still works
```

**What test.sh checks:** port 21020 is free (else exit 3); then **five runs**, each on a freshly started server: stuffing vs vulnerable must exit **0**; vs patched must exit **1**; the `--legit` check vs patched (register and log in `newcomer@example.com` with a strong unique password) must exit **0**; `--rotate-xff` vs vulnerable must exit **0**; `--rotate-xff` vs patched must exit **1**.

**Common mistakes** (from SOLUTION.md §7): keying the throttle on username only (never fires for stuffing); keying it on `X-Forwarded-For` (the rotation trick bypasses it); counting `429`s as failures or never clearing on success (locks out the legit user); checking breached passwords only at registration (the victim's password predates the check, so screen at login too). Running `--legit` right after a stuffing run on the same server gets a `429`, because it comes from the same locked peer; restart the server.

### Lab 18c: Purple team

[LAB.md](../modules/18-offensive-ops-red-team/labs/purple-team/LAB.md) · [SOLUTION.md](../modules/18-offensive-ops-red-team/labs/purple-team/SOLUTION.md) · code: [engine.py](../modules/18-offensive-ops-red-team/labs/purple-team/engine.py) · [vulnerable/rules/](../modules/18-offensive-ops-red-team/labs/purple-team/vulnerable/rules/) · [patched/rules/](../modules/18-offensive-ops-red-team/labs/purple-team/patched/rules/) · [exploit/](../modules/18-offensive-ops-red-team/labs/purple-team/exploit/) · [data/](../modules/18-offensive-ops-red-team/labs/purple-team/data/) · ★★☆☆ · 60–90 min · offline

**Goal:** red found the path in 18a; blue has to **see** it. Capture the telemetry 18a really produces, understand why a naive detection misses it, and keep a robust detection firing on the attack while staying **silent on normal traffic** (the precision test). Do labs 18a and 16a first.

**The pieces:**
- `engine.py`: a copy of Module 16's mini-Sigma engine ([lab 16a](../modules/16-detection-engineering/labs/sigma-mfa-accesskey/)) plus one extra transform, `pathnorm`. Key rules of the engine: default comparison is **equality**; `|re` means "regex found anywhere"; `|startswith`; strings compare **case-insensitively unless `|cased`**; transforms (`urldecode`, `lower`, `strip`, `pathnorm`) run left to right on the log value first; a **sequence** rule alerts when its steps happen **in order, for the same join key, within `within_seconds`**.
- `exploit/capture.py`: runs lab 18a's own vulnerable server and exploit (on a random free port) with the access log on, writing `exploit/attack_access.jsonl`. Nothing in that log is hand-written.
- `exploit/attack_variants.jsonl`: five more chains from five more IPs, each fetching the backup with an equivalent spelling: `/config.bak;sessionid=x`, `/config.bak%3Fcb=1734`, `/config.bak/`, `/settings.php~`, `/.config.swp`.
- `exploit/evade.py`: replays all the attack telemetry through a rule set; the attack counts as **detected only if every one of the 6 attacking IPs appears as an alert's join key**.
- `data/benign_access.jsonl`: **16** normal events (browsing, a health monitor, a real admin, a backup service, an editor, and a scanner).

**The telemetry the detection must catch:**
```
 198.51.100.23  GET /config.bak?cb=1734  200   (backup disclosure)
 198.51.100.23  GET /admin/flag          200   (admin API with the stolen token)
   -> same IP, backup THEN admin, about a millisecond apart
```

**The bug: the naive rule** (`vulnerable/rules/backup_then_admin.json`) was written by copying literals out of one imagined event:
- step 1: `"path|cased": "/config.bak"` (exact, case-sensitive equality)
- step 2: `"path|cased": "/admin/flag"`
- joined `by: "src_ip"`, within **600 s**; **no status check**

It fails in **both** directions:

| Failure | Why |
|---|---|
| **Misses the real attack** | `/config.bak?cb=1734` is not equal to `/config.bak`. Step 1 never matches, so the sequence never starts, even though the attack is plainly in the log. Misses all 6 sources. |
| **Fires on harmless traffic** | A scanner (`scanbot/0.9`, `192.0.2.99`) got **404** for `/config.bak` and **401** for `/admin/flag`. With no status check, failed probes look like a completed chain. |

A rule that misses the real attack *and* pages on a 404 scan is worse than nothing.

**The fix: the robust rule** (`patched/rules/backup_then_admin.json`):

| Change | Hole it closes |
|---|---|
| `path\|urldecode\|pathnorm\|re` before matching: decode `%xx` (repeatedly), then drop `?query`, `;params` and a trailing `/` | Every spelling in `attack_variants.jsonl` collapses to the same resource |
| Regex on the **suffix**: `.bak .old .bkp .backup .save .config`, vim `.swp .swo`, or a trailing `~`, case-insensitive | Other backup names and editor backups; case tricks like `/CONFIG.BAK` |
| **`status: 200` on both steps** | Scanner probes (404/401) no longer look like a chain |
| Admin step is `startswith: /admin/` | Any admin endpoint, not just `/admin/flag` |
| Join key `src_ip\|strip\|lower` | Stray whitespace or case in a forwarded header can't split the join |
| Kept: **sequence**, same IP, **600 s** window | Legitimate backup downloads and legitimate admin use don't alert on their own |

The alert keeps the **raw** events (`/config.bak?cb=1734`), so the evidence isn't rewritten by normalization, and `"session": "admin-token"` tells the analyst which credential was used.

**Why each benign actor stays silent** (the precision check):

| Benign events | Verdict |
|---|---|
| scanner `192.0.2.99`: `/config.bak` 404, `/backup.old` 404, `/admin/flag` 401 | both steps require `200` |
| monitor `192.0.2.50`: `/admin/health` 200 ×3 | admin only, no backup read first |
| real admin `192.0.2.70`: `/admin/flag` 200, `/admin/users` 200 | admin only |
| backup service `192.0.2.60`: `/reports/export.backup` 200 | backup read, but never touches `/admin/` |
| editor `192.0.2.80`: `/templates/app.config` 200 | same: backup read alone |
| normal browsing (`/`, `/login`, `/style.css`, `/favicon.ico` 404) | matches neither step |

**Proof that each precision feature is needed** (SOLUTION.md step 6, real outputs): remove `status: 200` and the scanner causes **2 false positives**; drop the sequence (alert on the backup read alone) and the backup service and editor cause **2 false positives**. The outcome check removes scanner noise; the sequence removes legitimate-download noise. **Neither alone is enough.**

**What it still does NOT cover:**
- **Two different IPs** for the two steps (read the backup from one host, use the token from another). Add a second rule on the credential: any use of the static admin token from a new IP.
- **A chain with no served backup** (token leaked via Git history, logs, or SSRF to the metadata service). Each leak source needs its own detection.
- **Telemetry gaps:** if the proxy drops the query string or `X-Forwarded-For`, both the evasion and the join change. And `X-Forwarded-For` is client-controlled unless your load balancer overwrites it (lab 18b).
- **A legitimately public backup endpoint** followed by admin use from the same IP: allowlist it with a `not filter` selection.
- **Non-canonical paths on the admin step.** Spellings like `//config.bak`, `/./config.bak` and `/a/../config.bak` **don't** evade the *backup* step, because the regex is searched anywhere and the string still ends in `.bak`. The canonicalization gap is the *admin* step: `//admin/flag` or `/./admin/flag` fail `startswith: /admin/`. Canonicalize paths (collapse `//`, `.`, `..`) **at ingest**. With `pathnorm` in the modifier chain, the query string is already removed before the regex runs, so the regex itself needn't allow for one.

**Detection ideas (meta):** normalize URLs **at ingest** (keep the raw path in a separate field) so every rule sees one spelling; then this is a two-line sequence rule. Also keep a standalone low-severity hunting rule: **any `200` to a backup-suffixed path**. It's not page-worthy on its own (legitimate exports exist), but it's worth a look.

**Real test output** (run on this Mac while writing this sheet):
```
== capture attacker telemetry by running lab 18a ==
[1] leaked admin token from /config.bak: adm_live_7f3c9a1e2b8d4f60
[2] GET /admin/flag with stolen token -> 200
    {"flag": "FLAG{backup_file_leaked_the_admin_token}"}
EXPLOIT SUCCEEDED
captured 2 access-log events to .../labs/purple-team/exploit/attack_access.jsonl (exploit rc=0)
== vulnerable (naive rule) ==
alerts fired: 0; attacking sources 6, caught 0, missed 6
  MISSED: 198.51.100.23
  MISSED: 203.0.113.10
  MISSED: 203.0.113.11
  MISSED: 203.0.113.12
  MISSED: 203.0.113.13
  MISSED: 203.0.113.14
EXPLOIT SUCCEEDED (attack evaded detection)
[ok] attack evades the naive rule
== patched (robust rule) ==
alerts fired: 6; attacking sources 6, caught 6, missed 0
EXPLOIT FAILED (attack was detected)
[ok] robust rule catches the attack chain
== false-positive check: robust rule on benign corpus ==
[ok] robust rule: 0 alerts on benign corpus
== the naive rule's lesson: it BOTH misses the real chain AND false-positives on benign ==
[ok] naive rule false-positives on the benign scanner (       1 alert(s)) -- that's the point of the lab:
      FP: 192.0.2.99 -> /config.bak (404) , /admin/flag (401)
PASS
```
(The spaces in `(       1 alert(s))` are macOS `wc -l` padding; on Linux it prints `(1 alert(s))`.)

**What test.sh checks:**
1. Regenerates the attack telemetry by running lab 18a (falls back to the committed `attack_access.jsonl` if that fails). The committed copy is restored when the test exits, so `git status` stays clean.
2. `evade.py vulnerable` must exit **0**: the naive rule misses the attack.
3. `evade.py patched` must exit **1**: the robust rule catches **all 6** sources.
4. The robust rule on the benign corpus must print **0** alerts.
5. The naive rule on the benign corpus must print **at least 1** alert (the scanner false positive is part of the lesson).

### Project 18 (portfolio): `pathfinder`, an attack-path and purple-team toolkit

[project.md](../modules/18-offensive-ops-red-team/project.md). Defenders drown in individual findings while attackers think in paths. Build a CLI that (1) models an estate as an **attack graph** and finds the shortest paths to the crown jewels, and (2) runs a **purple-team loop** that checks detection coverage, all against **local, synthetic, authorized targets only**.

**Must have:**

| Command | What it does |
|---|---|
| `pathfinder scope` | Parses and **enforces** an engagement definition: in-scope allowlist, out-of-scope landmines, time window, allowed/denied technique IDs. Every other command refuses anything out of scope and logs an **engagement record** (who authorized, window, source identity) for deconfliction. |
| `pathfinder graph` | Builds a directed attack graph from inventory files (principals, resources, "can authenticate/assume/admin" edges, incl. Module 13 IAM exports and a synthetic AD export), ranks shortest paths from a foothold to crown-jewel nodes, and outputs the **edges to cut**. |
| `pathfinder chain` | Composes individual checks into an ordered chain against a local target, like lab 18a; least-privilege proof, **stop at proof**, read-only actions only. |
| `pathfinder purple` | Lab 18c generalized: run a catalogue of safe technique analogues, collect telemetry, run it through the Module 16 engine, report per technique **prevented / detected / robustly detected / missed** against ATT&CK. |
| `pathfinder report` | Findings (title, risk-based severity, assets, reproduction, business impact, root-cause fix, CWE/ATT&CK refs) + executive summary + attack-path narrative. |

**Should have:** an ATT&CK Navigator coverage heatmap; a detection-robustness check that auto-generates equivalent variations (query string, case, encoding) and confirms rules still fire; a credential-hygiene scanner (kerberoastable accounts, reused local-admin passwords, long-lived cloud keys). **Could have:** egress-beacon detection (periodicity/jitter) on a synthetic connection log; a bug-bounty scope checker; BloodHound-style data import.

**Milestones:** week 1 `scope` + `graph` (shortest paths and minimal edge cut); week 2 `chain` + `report`; week 3 `purple` with **8–10** safe technique analogues and an ATT&CK layer; week 4 credential-hygiene scanner, docs, one end-to-end "found → chained → detected → reported → fixed" story.

**A great version:** scope is unbypassable with a tamper-evident engagement log; the graph tells a story ("cut these three edges and a phished laptop can't reach the crown jewels"); purple output separates "detected" from "**robustly** detected" and tests precision against benign traffic; reports are risk-based with root-cause fixes; nothing is weaponized.

**Interview pitch:** *"Attackers think in paths, so I built a tool that makes the defender think in paths too, and then closes the loop to detection."* Stress the discipline: scope enforcement and a deconfliction record built in, precision-tested detections, root-cause reporting.

---

## 5. Commands to remember

All lab commands work natively on a **Mac** (Python 3 standard library only), in the **`lab` VM**, or in the lab container. Run them from the lab folder unless noted. Never point any of them at anything but `127.0.0.1`.

| Command | What it does | Where |
|---|---|---|
| `bash scripts/test-labs.sh 18` | Run all three Module 18 lab tests | repo root (Mac, `lab` VM or container) |
| `make test-labs M=18` | Same, via the Makefile | repo root |
| `bash test.sh` | Run one lab's check | that lab's folder |
| `PORT=21099 bash test.sh` | Run 18a/18b on another port if the default is busy | lab folder |
| `lsof -ti tcp:21010 \| xargs kill` | Stop a stale server holding a lab port (use 21020 for 18b) | Mac or `lab` VM |
| `fuser -k 21010/tcp` | Same, Linux form | `lab` VM |
| `ACCESS_LOG=/tmp/18a.jsonl python3 vulnerable/server.py 21010 &` | Run the 18a server with its JSON access log on, to see the telemetry | 18a folder |
| `curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:21010/config.bak` | Check whether a backup path is served (vulnerable 200, patched 404). Same idea as a "secrets in web root" CI check | 18a folder, server running |
| `python3 exploit/capture.py` | Regenerate 18c's attack log from lab 18a | 18c folder |
| `python3 engine.py --rules patched/rules --logs exploit/attack_access.jsonl \| python3 -m json.tool` | Run the robust rule over the attack log, pretty-printed | 18c folder |
| `python3 engine.py --rules patched/rules --logs data/benign_access.jsonl` | Precision check: must print nothing | 18c folder |
| `python3 engine.py --rules vulnerable/rules --logs data/benign_access.jsonl` | Shows the naive rule's false positive | 18c folder |
| `python3 exploit/evade.py patched` | Score a rule set against all 6 attacking sources | 18c folder |
| `git checkout -- modules/18-offensive-ops-red-team/labs/purple-team/exploit/attack_access.jsonl` | Undo a manual `capture.py` run's rewrite of the committed attack log | repo root |
| `dig TXT _dmarc.example.com` | Check a domain's DMARC policy (your own domains) | anywhere |

---

## 6. Defense in depth

| Control | Layer | Stops / enables | Does NOT stop |
|---|---|---|---|
| **Written authorization + RoE + deconfliction** | process | Illegal or uncoordinated testing; confusing a test with a real incident | A careless tester inside scope |
| **Attack-surface management (continuous)** | recon | Forgotten or exposed assets becoming initial access | A well-known, intended, but vulnerable public app |
| **Monitor your own CT logs** | recon | Mis-issued or look-alike certificates; shadow subdomains | Assets that never got a public certificate |
| **Default-deny ingress; apps behind SSO/VPN/mTLS** | network/edge | Most exposed-service initial access (T1190) | An authenticated user who is phished or compromised |
| **Secrets out of code; short-lived workload identity** | identity | Leaked-secret initial access (T1552); theft of long-lived keys | A secret leaked *and* used before it's rotated |
| **Phishing-resistant MFA (WebAuthn/passkeys)** | identity | Stuffed, sprayed or phished passwords becoming access | Session-token theft after login; OAuth consent-grant abuse |
| **Per-IP throttling + breached-password screening (lab 18b)** | auth | Single-source credential stuffing; known-bad passwords | Distributed low-and-slow stuffing |
| **Least privilege + network segmentation** | authz/network | Lateral-movement edges; blast radius | Movement inside an over-broad segment |
| **Tiered admin + Credential Guard + LAPS** | identity/host | Pass-the-hash paths to high-value accounts | A credential stolen *within* its own tier |
| **gMSA + AES-only Kerberos** | identity | Offline kerberoasting of service accounts | Tickets for accounts still on RC4 or weak passwords |
| **Default-deny egress + proxy logging** | network | C2 beaconing from server workloads | C2 over an allowed destination (SaaS, CDN) |
| **Purple-team loop + detections-as-code (Module 16)** | detection | Undetected techniques staying undetected | A technique you never tested for |
| **Risk-based, root-cause reporting** | process/learning | Findings that never get fixed | Findings you never discovered |

How to read it: every control has a "does NOT stop" column, so no single row is enough. Lab 18a is the model: three independent fixes, each enough alone, so one regression doesn't reopen the path.

---

## 7. Common mistakes

1. **Running offensive tooling without written authorization.** Same commands, very different legal outcome. Authorization first, always.
2. **Chasing only "critical" single findings.** Real breaches chain medium + low (lab 18a). Map the *path*, not just the CVSS leaderboard.
3. **Treating recon as a one-time step.** The attack surface changes daily; acquisitions and shadow IT add assets you don't know you own.
4. **Assuming the perimeter is the boundary.** Once an identity is compromised, "inside" is wherever that credential works. Segment and use least privilege.
5. **Forgetting egress.** Teams lock down inbound and leave outbound wide open, so C2 and data theft walk out the front door.
6. **Service accounts with old, weak, never-expiring passwords.** That's kerberoasting's fuel. Use gMSA.
7. **Letting privileged credentials touch untrusted hosts.** That's how pass-the-hash reaches domain admin: the hash sits in the low-trust machine's memory. Tier your administration.
8. **Reporting tool output instead of triaged, business-framed risk.** It trains the organization to ignore security.
9. **Writing detections that page on everything.** Low precision kills a detection program faster than low recall. Always test against benign traffic (lab 18c).
10. **Red and blue in separate rooms.** The value is in the purple *loop*, not the annual report.
11. **Cruel or unauthorized phishing simulations.** They destroy trust. Build a reporting culture, not a gotcha culture, and put simulations under the same ethics rules.
12. **Crossing scope "because it was reachable".** Reachability is not authorization, in a bounty or an engagement.

Lab-level mistakes worth remembering: a throttle keyed on username (useless against stuffing) or on `X-Forwarded-For` (bypassed by changing a header); a breach check only at registration; a detection rule copied from one example event (exact string, no outcome check).

---

## 8. Interview questions, with short answers

**1. What makes authorized offensive work legal, and what's in the authorization package?**
Written authorization from someone who **owns** the systems, plus: an explicit in/out scope allowlist, a time window, allowed and denied techniques, rules of engagement (PII handling, stop conditions, data destruction), a deconfliction channel, and 24/7 emergency contacts. An authorized tester and an attacker run the same commands; the only difference is that signed authority and staying inside it. Testing third parties (SaaS, cloud control planes, vendors) needs *their* permission too.

**2. Explain the kill chain and how a defender uses it.**
Recon → Weaponize → Deliver → Exploit → Install → C2 → Act on objectives: the story of one intrusion. Its defensive value is that **breaking any single link stops that intrusion**, so you don't need perfection everywhere, just enough coverage across stages to push the attacker's cost and noise above their budget. ATT&CK complements it by cataloguing *how* each stage is done, which is what detections are organized around.

**3. Passive vs active reconnaissance: examples and the defensive response.**
Passive uses third parties and leaves no trace on the target: CT logs, WHOIS/RDAP, passive DNS, public code search, breach dumps. Active sends packets and is observable: DNS probing, port scans, web content discovery, version fingerprinting. Defense: run the same recon on yourself continuously (ASM), monitor your own CT logs, delete orphaned DNS, and reduce exposure (default-deny, SSO/VPN in front).

**4. Why do Certificate Transparency logs matter to both attacker and defender?**
Every publicly trusted TLS certificate is logged publicly (RFC 6962). An attacker lists an organization's subdomains (including "private" `staging.`, `admin.`, `vpn.` hosts) without sending a packet to the target. A defender monitors their *own* CT logs to inventory every exposed name, catch mis-issued or look-alike certificates (early phishing warning), and find shadow assets. Free recon for both sides; the defender should use it first.

**5. Name the four common initial-access doors and the primary control for each.**
Exposed services → don't expose them (default-deny ingress, SSO/VPN). Leaked secrets → keep secrets out of code and artifacts, use short-lived workload identity. Weak/stuffed credentials → phishing-resistant MFA. Phishing → phishing-resistant MFA (plus SPF/DKIM/DMARC and least privilege). The *primary* control removes the door; patching, throttling and training are secondary hardening.

**6. What is credential stuffing, how does it differ from brute force, and how do you stop it?**
Stuffing replays **real** leaked `user:password` pairs from someone else's breach, betting on reuse, so it has a high hit rate and uses a different username per request (dodging per-account lockout). Brute force guesses many passwords for one account. Stop it with phishing-resistant MFA (the real fix), breached-password screening (NIST 800-63B), and per-IP/per-ASN throttling with backoff and risk-based challenges. Lab 18b builds the throttle and breach screen; distributed low-and-slow stuffing also needs reputation and device signals.

**7. Privilege escalation vs lateral movement.**
Priv-esc gains *more rights where you already are* (writable service file, sudo rule, SUID, kernel bug, over-broad IAM/RBAC). Lateral movement *reuses an identity that's valid somewhere else* (credential, token, hash, ticket, key) to reach new systems without exploiting anything. Modern companies fall mostly to lateral movement over identity, so least privilege, segmentation and credential hygiene matter more than patching alone. Both are graph problems: defenders cut edges.

**8. Explain kerberoasting and how you'd detect and prevent it.**
Any domain user can request a service ticket for any account with an SPN; that ticket is encrypted with the **service account's password hash**, which the attacker cracks **offline**. Detect: one account requesting tickets for many SPNs quickly, RC4 (`0x17`) requests in an AES domain, requests for sensitive accounts from odd hosts (correlate event `4769`). Prevent: gMSA (auto-rotated 120-character passwords), disable RC4 / require AES, least-privilege service accounts, remove unneeded SPNs.

**9. What is pass-the-hash, and what single control breaks most of it?**
NTLM uses the password **hash** directly as proof, so a stolen hash *is* a working credential: log in elsewhere without cracking it. Attackers scrape it from LSASS memory on a host where a privileged account logged in. The single most effective control is **tiered administration**: a high-value credential never logs into a lower-trust host, so its hash is never there to steal. Add Credential Guard, disable NTLM where possible, and LAPS for unique local admin passwords.

**10. What is a Golden Ticket and why is it catastrophic?**
A forged Kerberos TGT made with the domain's stolen **KRBTGT** key. Every TGT is sealed with that key, so the holder can mint tickets for any user (including domain admins) with any validity: effectively permanent, stealthy control of the domain. Recovery means rotating the KRBTGT password **twice** and treating the whole domain as compromised. That's why domain controllers and KRBTGT are the crown jewels of AD.

**11. C2 is about to beacon out of a compromised server. Where's your leverage?**
**Egress.** Implants connect outward to get past inbound firewalls and NAT, so default-deny egress with a logging proxy is the top control: most servers have a tiny, known set of destinations, so arbitrary outbound HTTPS or DNS is anomalous by definition. Detect periodic low-jitter beacons, long-lived small-exchange connections, newly registered or low-reputation domains, and high-entropy DNS (tunneling). Segmentation then limits what a controlled host can still reach.

**12. What separates a report that gets fixed from one that doesn't?**
Risk-based severity in business terms, exact affected assets, reproducible least-privilege steps, real business impact (not just "RCE"), and a **root-cause** fix tied to the paved road; plus an executive summary and an attack-path narrative showing medium + low chaining into critical. Raw tool output or symptom-only fixes train the organization to ignore security.

**13. What is purple teaming and why is it better than a once-a-year red-team report?**
A tight collaborative loop: red executes an ATT&CK technique, blue checks whether they detected it, together they close the gap and immediately re-test, including the obvious variation. It optimizes for **coverage** (can we prevent, detect, and robustly detect each technique) instead of one "we got in" story. Atomic Red Team and Caldera make technique execution safe and repeatable. Lab 18c is a miniature purple loop with a precision check.

**14. Why is a low-precision detection worse than no detection?**
A rule that fires on normal traffic trains analysts to ignore it (alert fatigue), so the one true positive is dismissed with the noise, and it wastes the team's time and trust. Recall is worthless without precision. So every detection must be tested against a benign corpus (labs 16 and 18c); the robust rule alerts only on the attack's **structure** (ordered sequence, same principal, success outcomes, time window), not on one noisy signal.

**15. What are the ethics and limits of a bug-bounty engagement?**
The policy page is your authorization and scope, and it's binding. Stay in scope (report paths to out-of-scope assets, don't walk them); minimize harm (no DoS unless allowed, one record not the whole table, no persistence, pivoting or exfiltration); stop at real PII; disclose through the program and honor coordinated-disclosure timelines; never extort. Reachability is not authorization; the Safe Harbor clause is what protects good-faith testing.

**16. You find a path from an in-scope app to an out-of-scope production database. What do you do?**
Stop at the boundary. Document the path and demonstrate it only far enough to prove the risk *without entering* the out-of-scope system (show you can reach it, not that you dumped it). Report it immediately, as a potential high-severity finding and a scope-change question, and get written authorization before going any further. Crossing "because you could" is outside scope and outside the law, whatever your intentions.

---

## 9. If you remember nothing else

1. **Authorization is the whole difference** between a tester and a criminal. Written, signed by the **owner**, with scope, window, rules and deconfliction. "Reachable" and "my manager said so" are not authorization.
2. **Breaches are chains.** Medium + low can equal critical (lab 18a: served backup + static token = admin, in two requests, no exploit code). Report and fix the **path**.
3. **Breaking any one link stops the intrusion.** Layer fixes so one regression doesn't reopen the path; cover the **chokepoints** (credential access, lateral movement, C2) first.
4. **Do the attacker's recon on yourself, continuously:** inventory, CT-log monitoring, kill orphaned DNS, default-deny exposure.
5. **Four doors, two master keys:** don't expose what needn't be public, keep secrets out of code, and use **phishing-resistant MFA**, which defeats stuffing, spraying and phishing at once.
6. **Modern compromise is lateral movement over identity.** Least privilege, segmentation, short-lived credentials and **tiered admin** cut the graph's edges.
7. **Kerberoasting** = offline cracking of a service ticket → gMSA + AES. **Pass-the-hash** = the hash is the password → tiering + Credential Guard + LAPS. **Golden Ticket** = stolen KRBTGT → rotate it **twice**.
8. **C2 has to call out, so egress is the chokepoint.** Default-deny egress for servers is cheap, invisible to users, and stops beacons cold.
9. **Detections must be robust *and* precise.** Normalize input, match the attack's structure (order, same source, success, window), and test against benign traffic. A rule that cries wolf is worse than none (lab 18c).
10. **The deliverable is a safer organization**, not a trophy wall: risk-based, root-cause findings, run as a purple loop with blue.
