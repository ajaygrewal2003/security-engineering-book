# Module 17 cheat sheet: Incident Response & Forensics

> Plain-English notes for [Module 17](../modules/17-incident-response/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every important phase, number, artifact, command and lab answer is here, explained simply.
>
> **Spoiler note:** the lab answers (part 4) are written out in full. If you haven't done a lab yet, try it from its `LAB.md` first.
>
> **Not legal advice.** The legal parts (privilege, notification deadlines) are what an engineer needs to know to make good decisions. In a real incident, work with counsel.

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [3.1 Mental model: an outage with an adversary, a court and a clock (README §1)](#31-mental-model-an-outage-with-an-adversary-a-court-and-a-clock-readme-1)
   - [3.2 The NIST SP 800-61 lifecycle (§2)](#32-the-nist-sp-800-61-lifecycle-2)
   - [3.3 Severity, incident command and communications (§3)](#33-severity-incident-command-and-communications-3)
   - [3.4 Legal and regulatory: evidence, custody and notification clocks (§4)](#34-legal-and-regulatory-evidence-custody-and-notification-clocks-4)
   - [3.5 Triage (§5)](#35-triage-5)
   - [3.6 Disk forensics and timelines (§6)](#36-disk-forensics-and-timelines-6)
   - [3.7 Memory forensics with Volatility (§7)](#37-memory-forensics-with-volatility-7)
   - [3.8 Live response on Linux (§8)](#38-live-response-on-linux-8)
   - [3.9 Cloud incident response (§9)](#39-cloud-incident-response-9)
   - [3.10 Containment versus eradication (§10)](#310-containment-versus-eradication-10)
   - [3.11 Ransomware playbook (§11)](#311-ransomware-playbook-11)
   - [3.12 Blameless postmortems (§12)](#312-blameless-postmortems-12)
   - [3.13 Tabletop exercises (§13)](#313-tabletop-exercises-13)
   - [3.14 Further reading and the ethics note](#314-further-reading-and-the-ethics-note)
4. [Labs, with full answers](#4-labs-with-full-answers)
   - [Lab 17a: Linux persistence hunter](#lab-17a-linux-persistence-hunter)
   - [Lab 17b: CloudTrail investigation](#lab-17b-cloudtrail-investigation)
   - [Lab 17c: Ransomware tabletop](#lab-17c-ransomware-tabletop)
   - [Lab 17d (bonus): macOS persistence auditor](#lab-17d-bonus-macos-persistence-auditor)
   - [Project 17: irkit](#project-17-irkit)
5. [Commands to remember](#5-commands-to-remember)
6. [Defense in depth](#6-defense-in-depth)
7. [Common mistakes](#7-common-mistakes)
8. [Interview questions, with short answers](#8-interview-questions-with-short-answers)
9. [If you remember nothing else](#9-if-you-remember-nothing-else)

---

## 1. What this module is about

Sooner or later one of your detections (Module 16) fires and it's real: someone is inside. **Incident response (IR)** is what you do next. What happens in the first hour decides whether this becomes a small, contained event or a company-defining breach. That outcome depends much more on **preparation, clear roles and careful evidence handling** than on heroics.

For a software engineer, an incident feels like a production outage, with three twists:
1. **The "bug" is a person who adapts.** The attacker watches what you do and reacts.
2. **Everything you touch may become evidence**, possibly in court. You must not destroy or change it.
3. **Legal clocks are running.** Some laws require you to notify regulators within hours of *becoming aware* of a breach.

The module covers:
- **The lifecycle:** NIST SP 800-61, the standard US government guide to handling incidents.
- **The people side:** severity levels, incident command, communications, legal.
- **Forensics:** memory, disk, timelines, live response on Linux, cloud (AWS CloudTrail).
- **Learning:** blameless postmortems and tabletop exercises.

> **The one big idea:** **the attacker reacts to you.** Rotate one password and they use the other three. Rebuild one server and they come back through the backdoor you missed. Talk in the wrong chat channel and they read your plan. So good IR is **quiet scoping, then one coordinated, decisive action**, not whack-a-mole. (The one exception: if damage is actively happening, like ransomware spreading, you contain immediately and accept that the attacker notices.)

**Before this module:** Module 03 (Linux processes, `/proc`, permissions), Module 13 (cloud IAM, STS, IMDS), Module 16 (detections and logs). The labs need only Python 3.10+ with no extra packages. Optional tools: `jq`, Volatility 3, plaso (`log2timeline.py`, `psort.py`), the AWS CLI with a sandbox account.

**After this module you should be able to:**
- Explain the NIST lifecycle and say which phase any IR activity belongs to.
- Run incident command: declare severity, assign roles, keep a decision log, send updates on a schedule.
- Handle evidence: order of volatility, hashing, chain of custody, legal privilege, breach-notification deadlines.
- Do live response on a Linux host: processes, network, users, and every common persistence location.
- Explain memory forensics (Volatility) and disk forensics (MFT, inodes, MACB timestamps, super-timelines).
- Investigate a cloud breach from CloudTrail: pivot on credentials, scope the damage, revoke sessions, snapshot.
- Choose between containing now and eradicating later, and justify it.
- Write a ransomware playbook and run a tabletop exercise.
- Write a blameless postmortem that leads to real fixes.

---

## 2. Key terms

| Term | Plain meaning |
|---|---|
| **Incident** | A real (or likely) security breach: someone did something they shouldn't, or is doing it now. |
| **IR (incident response)** | The process of detecting, containing, removing and recovering from an incident. |
| **IOC (indicator of compromise)** | A clue that points to the attacker: an IP address, domain, file hash, file name, user agent. |
| **TTPs** | Tactics, Techniques and Procedures: *how* an attacker behaves, as opposed to single clues like an IP. |
| **Scope / scoping** | Working out how far the breach goes: which hosts, accounts, keys and data. |
| **Blast radius** | Everything the attacker touched or could touch with what they stole. |
| **Containment** | Stopping the attacker from doing more damage (isolate a host, disable an account, block traffic). |
| **Eradication** | Removing the attacker completely: backdoors, stolen credentials, the original way in. |
| **Recovery** | Bringing systems back to normal from known-good sources, then watching closely. |
| **Persistence** | Anything the attacker sets up so they can get back in later (a scheduled job, an extra SSH key, a startup script). |
| **Severity (SEV1–SEV4)** | How bad an incident is, on a scale agreed in advance. SEV1 is the worst. |
| **IC (Incident Commander)** | The one person in charge of decisions during an incident. Doesn't type commands. |
| **Decision log** | A timestamped record of every decision: who, when, why, and what else was considered. |
| **OOB (out-of-band) communication** | A way to talk that doesn't depend on the systems the attacker may control (a separate chat tenant, a phone bridge, Signal). |
| **Evidence** | Anything that shows what happened: memory images, disk images, logs. |
| **Order of volatility** | The rule "collect the evidence that disappears fastest first" (RFC 3227). |
| **Chain of custody** | A written record of who had each piece of evidence, when, and why, from collection to court. |
| **Hash (SHA-256)** | A fingerprint of a file. If even one byte changes, the hash changes. Used to prove evidence wasn't altered. |
| **Privilege (attorney-client / work product)** | Legal protection that can keep investigation documents confidential if they're made at a lawyer's direction. |
| **Breach notification** | Telling regulators, customers or individuals about a breach, usually within a legal deadline. |
| **Forensics** | Careful, repeatable analysis of evidence to reconstruct what happened. |
| **Image** | An exact copy of a disk or of memory, taken for analysis. |
| **Write blocker** | A device that lets you read a physical disk without any possibility of writing to it. |
| **MACB timestamps** | Modified, Accessed, Changed (metadata), Born (created): the four times a filesystem keeps for a file. |
| **Timestomping** | An attacker changing file timestamps so their files look old and blend in. |
| **Super-timeline** | One sorted list of every timestamped event from every source (files, logs, browser history, cloud logs). |
| **Live response** | Collecting evidence from a running system, without switching it off. |
| **Rootkit** | Malware that hides itself (files, processes, network connections) by lying to the tools you use to look. |
| **EDR** | Endpoint Detection and Response: an agent on each computer that records activity and can isolate the machine. |
| **Dwell time** | How long the attacker was inside before you noticed. |
| **MTTD / MTTA / MTTC / MTTR** | Mean time to detect / acknowledge / contain / recover. |
| **CloudTrail** | AWS's log of API calls: who called what, from where, with which key, and whether it worked. |
| **Management event vs data event** | In CloudTrail: management = changes to resources (create user, list buckets). Data = reading or writing the data itself (S3 `GetObject`). Data events are off by default. |
| **IAM user key (`AKIA…`)** | A long-term AWS access key belonging to a user. Lasts until someone disables it. |
| **STS session key (`ASIA…`)** | A temporary AWS key from STS (Security Token Service), for example from assuming a role. Expires on its own. |
| **Instance role / IMDS** | An EC2 server gets temporary AWS keys from the Instance Metadata Service at `169.254.169.254`. IMDSv1 needs no token, so an SSRF bug can steal the keys. IMDSv2 requires a session token. |
| **SSRF** | Server-Side Request Forgery: tricking a server into making a web request for you (Module 10). |
| **VPC endpoint (VPCE)** | A private path from your AWS network to an AWS service. A call through one came from inside your network. |
| **Golden image / baseline** | A known-good copy of a system as it was built. Anything that differs from it is worth a look. |
| **ATT&CK** | MITRE's catalogue of attacker techniques, each with an ID like T1053.003 (cron). |
| **krbtgt** | The Windows Active Directory account whose key signs every Kerberos login ticket. If an attacker has it, they can forge tickets. |
| **Tier 0** | The most powerful identities and systems: domain admin, cloud org admin, code-signing keys. |
| **Double extortion** | Ransomware gangs both encrypt your data *and* threaten to leak copies they stole. |
| **Immutable backup** | A backup that can't be changed or deleted for a set time, even by an admin (for example S3 Object Lock in compliance mode). |
| **Tabletop exercise** | A practice incident run as a discussion around a table, with no real systems touched. |
| **Inject** | One timed piece of news in a tabletop ("the attackers are reading your Slack") that forces a decision. |
| **Postmortem** | The written review after an incident. **Blameless** means it looks at system weaknesses, not at who to blame. |
| **Runbook / playbook** | Step-by-step instructions for a type of incident. |

---

## 3. Topic by topic

### 3.1 Mental model: an outage with an adversary, a court and a clock (README §1)

**One-line idea:** a security incident is like a production outage, except the cause is a thinking enemy, your actions create legal evidence, and deadlines run from the moment you know.

**Analogy:** an outage is a burst water pipe. A security incident is a burglar still in the house. You don't just fix the pipe and go back to bed; you need to know which doors they have keys to, you mustn't wipe the fingerprints, and you have to call the insurer by a deadline.

How the two compare:

| | SRE outage | Security incident |
|---|---|---|
| Cause | A bug or a capacity problem | An adversary who **watches your response** |
| Goal | Restore service fast | Restore safely **and** evict the attacker **and** preserve evidence |
| Rebooting | Reboot and redeploy freely | Every reboot destroys evidence (memory) |
| Talking | Talk openly in `#incident` | The attacker may read `#incident`; legal privilege matters |
| Who reads the postmortem | Internal teams | Also regulators, customers, insurers, law enforcement |
| When are you done? | When service is green | When the attacker is **out and can't return** |

**What goes wrong:** treating it like an outage. You rotate one credential and the attacker uses another. You rebuild one host and they return through persistence you missed. You post your plan where they can read it.

**The right practice:** quiet scoping first (find everything), then one coordinated move. Exception: if damage is active (ransomware spreading, regulated data leaving), contain immediately.

> **Interview tip: "What's the first thing you do when you discover a breach?"**
> Don't say "unplug it". Say: **confirm and scope, declare severity, set up command and a decision log, preserve volatile evidence, then contain in a way that doesn't tip off the attacker before you know the full footprint**, unless active damage forces immediate containment. Then explain that trade-off.

---

### 3.2 The NIST SP 800-61 lifecycle (§2)

**One-line idea:** incidents go through four phases in a loop, and preparation is the phase that decides how the others go.

**Analogy:** a fire department. It trains and buys equipment (preparation), gets the call and sizes up the fire (detection and analysis), puts it out and makes the building safe (containment, eradication, recovery), then reviews what happened (post-incident).

**The versions:** NIST SP 800-61 **Rev. 2** defined the classic four phases. **Rev. 3 (2025)** re-aligns IR with the six NIST Cybersecurity Framework 2.0 functions (Govern, Identify, Protect, Detect, Respond, Recover). The day-to-day loop is the same.

The four phases, in order:
1. **Preparation**
2. **Detection & analysis**
3. **Containment, eradication & recovery**
4. **Post-incident activity**

Then it loops back to preparation (the lessons improve the plan). There's also an inner loop: new IOCs found during containment send you **back to analysis** to re-scope.

| Phase | Key activities | What it produces |
|---|---|---|
| **Preparation** | IR plan and playbooks; on-call and IC rota; logging coverage (Module 16); EDR deployed; forensic tools ready; out-of-band comms set up; retainers with legal, an IR firm and the insurer; golden baselines; tabletop exercises | Plan, contact sheet, runbooks, baselines |
| **Detection & analysis** | Triage alerts, confirm it's real, scope it (which hosts, identities, data), set severity, build an initial timeline, collect IOCs | Ticket, decision log, IOC list |
| **Containment** | Short-term: isolate, disable, block. Then capture evidence. Long-term: rebuild network segments, add temporary controls | Evidence items with hashes, custody forms |
| **Eradication** | Remove persistence, rotate **all** credentials the attacker could reach, patch the way in, do it as one coordinated cutover | Eradication checklist |
| **Recovery** | Restore from known-good copies, reconnect in phases, monitor heavily | Restore log, monitoring plan |
| **Post-incident** | Blameless review, action items, metrics, better detections | Postmortem, tickets |

(The README's table splits phase 3 into its three parts, so it has six rows.)

**Metrics interviewers ask about:**

| Metric | Measures from → to |
|---|---|
| **Dwell time** | Compromise → detection |
| **MTTD** (mean time to detect) | Start of the incident → detection |
| **MTTA** (mean time to acknowledge) | Alert → a human picks it up |
| **MTTC** (mean time to contain) | Detection → contained |
| **MTTR** (mean time to recover) | Detection → back to normal |

Reported industry dwell times have dropped from **hundreds of days a decade ago to around a week or two**, largely because ransomware announces itself (the ransom note is the detection).

**What goes wrong:** skipping preparation. The first time anyone reads the plan is during the real incident, and the phone numbers are wrong.

---

### 3.3 Severity, incident command and communications (§3)

#### Severity (§3.1)

**One-line idea:** decide in advance how bad each kind of incident is, so nobody argues about it at 3 a.m.

Severity = **impact × confidence × urgency.**

| SEV | Criteria (examples) | Staffing | Executive updates |
|---|---|---|---|
| **SEV1** | Active destructive attack; confirmed theft of regulated or customer data; tier-0 compromise (domain admin, cloud org admin, CI signing key) | IC + full team **now**, 24×7 | Within **30 min**, then **hourly** |
| **SEV2** | Confirmed compromise with contained scope (one host, one key) | IC within **1 h** | Daily |
| **SEV3** | Suspicious but unconfirmed; policy violation | On-call | None |
| **SEV4** | Informational | Queue | None |

**Rule:** anyone can **upgrade** severity freely. Only the **IC** can **downgrade**, with a written reason. (It's safer to over-staff and stand down than to under-react.)

#### Incident Command System (§3.2)

**One-line idea:** separate *deciding* from *doing*. One person decides; others do.

**Analogy:** a film director doesn't hold the camera. If the director is busy fixing a light, nobody is watching the whole scene.

ICS comes from emergency services and SRE practice. The roles:

| Role | Job |
|---|---|
| **Incident Commander (IC)** | Owns decisions, priorities and the timeline. **Does NOT type commands.** |
| **Ops / Tech lead** | Forensics and containment: the hands-on work |
| **Comms lead** | Internal and external messages |
| **Legal & privacy** | Privilege, notification duties |
| **Scribe** | Keeps the decision log, with UTC times |
| **Exec liaison** | Money and business priorities; keeps executives informed |
| **External liaisons** | IR firm, insurer, law enforcement, cloud provider |

Rules that matter in practice:
- **One IC at a time**, with an explicit handoff out loud: "I am handing IC to Priya at 14:05 UTC. Priya, do you accept?"
- **Decision log:** every decision with time, owner, rationale and the alternatives considered. It becomes the backbone of the postmortem and of your legal defence ("we acted reasonably, here's why").
- **Status cadence:** a fixed template on a fixed schedule, **even when nothing changed**: *current state · impact · actions · asks · next update at*. Regular updates stop executives from interrupting the responders.
- **Shift limits:** after about **12 hours**, people make bad decisions. In a SEV1, plan handoffs from hour one.

#### Communications (§3.3)

- **Need-to-know.** Incident channels are private. Use **code names** (the module's example is "GLASS HARBOR") so channel names and calendar invites don't leak "ransomware incident" to everyone.
- **Out-of-band (OOB).** If identity (Active Directory or your identity provider) or email is compromised, **assume the attacker reads Slack and email**. Keep a pre-set-up OOB channel: a separate chat tenant **not connected to corporate single sign-on (SSO)**, a phone bridge, and Signal. **Verify people by voice**, because the attacker could create a fake account.
- **External.** Only the **Comms lead** speaks to the outside, using statements Legal has approved. A **holding statement** is written in advance ("we are investigating a cybersecurity incident…"). Never speculate publicly about the cause or who did it.
- **Customers.** Contract notice duties (data processing agreements, DPAs, often require **24–72 h**) are separate from regulators' deadlines.

**What goes wrong:** the SRE asks in `#general` "did anyone change permissions?", the attacker reads it, and executives learn about the breach from Twitter.

---

### 3.4 Legal and regulatory: evidence, custody and notification clocks (§4)

#### Privilege (§4.1)

**One-line idea:** if a lawyer directs the investigation to give legal advice, the reports may be protected from being handed over in a lawsuit. If it looks like ordinary business work, they may not be.

In many places (especially the US), investigations directed by counsel can be protected by **attorney-client privilege** or the **work-product doctrine**. Courts have still ordered forensic reports handed over when the work looked like normal business. Example: **Capital One (2020)**, where the court ruled the IR vendor's report was **not** privileged.

What this means for you:
- **Counsel hires the IR firm**, and reports are addressed to counsel.
- Engineers write **facts, not speculation or blame**, in tickets and chat. "Host X encrypted at 09:04" is fine. "We got hacked because Bob didn't patch" is discoverable, probably wrong, and blames a person.

#### Order of volatility (§4.2, RFC 3227)

**One-line idea:** collect the evidence that vanishes fastest first.

**Analogy:** at a crime scene in the rain, you photograph the footprints in the mud before you dust the door for fingerprints. The footprints won't last.

From most volatile to least volatile:
1. CPU registers and cache
2. **Memory** (processes, network sockets, encryption keys, injected code)
3. Network state, ARP cache, routing table
4. Running processes and open files
5. Temporary filesystems (`/tmp`, `/dev/shm`)
6. **Disk**
7. Remote logs (logs already shipped to another system)
8. Physical configuration and network topology
9. Archival media and backups

> **Small correction:** RFC 3227 itself lists "routing table, ARP cache, process table, kernel statistics, memory" together as one item (item 2), right after registers and cache. The README splits that item into separate steps. The main point is the same: memory and live network state come before disk.

**The rule that follows:** rebooting or switching off destroys everything above "disk". So **isolate, don't power off**, unless the damage is so fast that you have no choice.

#### Chain of custody (§4.3)

**One-line idea:** a written, unbroken record proving each piece of evidence wasn't changed between collection and court.

For every evidence item, record:

| Field | Example |
|---|---|
| **Evidence ID** | `GH-2026-011-E003` |
| **Description** | Memory image of `web-03` (`i-0a1b…`), 16 GiB, LiME format |
| **Acquired by / when (UTC) / how** | J. Rivera, 2026-11-03T01:12Z, AVML via SSM Run Command |
| **Hash at acquisition** | SHA-256 `9f2c…` |
| **Storage** | `s3://ir-evidence-…/GH-2026-011/`, with Object Lock in compliance mode (can't be deleted) and a KMS key only the IR role can use |
| **Transfers** | 2026-11-03T03:00Z → IR firm analyst K. Osei via pre-signed URL, reason: analysis |

Handling rules:
- Work on **copies**, never the original.
- **Verify hashes before and after** analysis.
- Mount images **read-only**: `mount -o ro,noload,noexec` (`ro` = read-only; `noload` = don't replay the ext3/ext4 journal, which would write to the image; `noexec` = never run anything from it).
- Use **write blockers** for physical disks.

#### Breach notification clocks (§4.4)

**One-line idea:** laws give you a deadline to report, and the clock often starts when you *become aware*, not when you're sure.

| Regime | What triggers it | Deadline | Notes |
|---|---|---|---|
| **GDPR Art. 33** (EU) | Personal data breach; starts at **awareness** | **72 h** to the supervisory authority | Phased reporting allowed. Art. 34: tell individuals if high risk |
| **UK GDPR** | Same | **72 h** to the ICO | |
| **US state laws** (all 50 states) | Unauthorised acquisition of defined personal information | "Most expedient time" or a fixed deadline (often **30–60 days**) | Attorney-general notice thresholds vary; counsel keeps the list |
| **SEC Form 8-K Item 1.05** | **Determining that** a cyber incident is **material** | **4 business days** | US public companies |
| **HIPAA** | Breach of health data (PHI) | **≤ 60 days** to individuals; also HHS | |
| **NIS2** (EU) | Significant incident | **24 h** early warning, **72 h** notification, **1 month** final report | "Essential" and "important" entities |
| **PCI DSS** | Suspected cardholder data compromise | **Immediately**, per card-brand rules | A PCI Forensic Investigator (PFI) may be required |
| **Contracts** | Per DPA / MSA | Often **24–72 h** | Enterprise customers |

> **Pitfall: waiting for certainty.** GDPR's 72 hours runs from **awareness** (a reasonable degree of certainty that a breach occurred), not from the end of the investigation. Start the clock tracker (lab 17c's runbook §16) **the moment exfiltration is suspected**.

---

### 3.5 Triage (§5)

**One-line idea:** answer four questions fast, while touching as little as possible: **Is it real? How bad? Is it spreading? What next?**

**Analogy:** a hospital emergency room nurse. Quick checks, sort by urgency, then hand to the right team.

The flow, in steps:
1. **Alert arrives.** Is it a true positive? Use context: the user, the asset, what's normal for them (baseline), related alerts.
2. **If no:** close it with a written disposition (why it was benign), and save it as a test case ("fixture") so Module 16 can tune the detection.
3. **If yes:** scope quickly. Is the same IOC elsewhere? Is the same identity active elsewhere? Any lateral movement (the attacker hopping to other machines)?
4. **Set severity → declare the incident → appoint an IC.**
5. **Preserve volatile evidence** on the key hosts.
6. **Contain.**

Quick scoping queries every responder should be able to write:

| Question | Where to look |
|---|---|
| *Where else is this hash / domain / IP?* | EDR fleet search, DNS logs, proxy logs |
| *What else did this identity do?* | All login events and API calls for that account, **±7 days**, across all log sources |
| *What else did this host talk to?* | Flow logs and Zeek `conn.log` for the host, sorted by bytes (big transfers first) |
| *Who else logged in from this source?* | Auth logs filtered by `src_ip` |

---

### 3.6 Disk forensics and timelines (§6)

#### How filesystems remember (§6.1)

**One-line idea:** filesystems keep several timestamps per file, and some of them can't be faked by normal programs, so comparing them catches attackers who backdate their files.

**Analogy:** a library book has the date stamped inside the cover (anyone with a stamp can change it) and the library's own computer record of when it was checked out (only the library system can change it). If they disagree, someone used a fake stamp.

**NTFS (Windows).** Every file is an entry in the **Master File Table** (`$MFT`). Each record is usually **1,024 bytes**. Key parts ("attributes"):

| Attribute | What it holds | Can a normal program change it? |
|---|---|---|
| `$STANDARD_INFORMATION` (`$SI`) | MACB timestamps (Modified, Accessed, MFT-Changed, Born) | **Yes.** Ordinary user-mode APIs can set these. Doing so to hide is **timestomping** (ATT&CK T1070.006). |
| `$FILE_NAME` (`$FN`) | A second set of MACB timestamps, updated by the Windows kernel on create, rename or move | **No**, not directly through normal APIs |
| `$DATA` | The file's content. Small files (under **~700 bytes**) live *inside* the MFT record itself ("resident"); bigger files have a list pointing to disk clusters | |

**Timestomping signs on NTFS:**
- `$SI` timestamps **earlier than** `$FN` timestamps (the file claims to be older than when the kernel says its name was created).
- `$SI` times with **zeroed sub-second precision** (like `.0000000`), because many timestomping tools only set whole seconds.
- The change journal `$UsnJrnl:$J` and the `$LogFile` record changes **even after files are deleted**.

**ext4 (Linux).** Each file's **inode** (the metadata record) holds:

| Timestamp | Meaning | Can `touch` set it? |
|---|---|---|
| `atime` | Last accessed | Yes |
| `mtime` | Content last modified | Yes (`touch -d`, `touch -r`) |
| `ctime` | **Inode last changed** (metadata: permissions, owner, timestamps) | **No.** The kernel sets it to "now" on any inode change, **including the `touch` itself** |
| `crtime` | Birth (created) | No |

So a file with an **old mtime** but a **ctime inside the incident window** was probably backdated. The ext4 journal (jbd2) may also hold older copies of the inode.

The module's real example, from the lab 17a scenario:
```
$ stat /etc/cron.d/sysstat-update
  Modify: 2024-03-11 08:00:00.000000000 +0000   <- attacker ran touch -r /etc/crontab
  Change: 2026-11-02 21:31:07.482913114 +0000   <- kernel: when the inode really changed
   Birth: 2026-11-02 21:31:07.482913114 +0000
```
Read it as: "the file *claims* it was last modified in March 2024, but it was **born** and **changed** at 21:31 on the night of the breach." Note the all-zero nanoseconds on Modify, too.

#### Super-timelines with plaso (§6.2)

**One-line idea:** merge every timestamp from every source into one sorted list, so you can read the attack as a story.

A super-timeline includes: filesystem MACB times, Windows event logs, browser history, shell history, syslog, registry keys, prefetch (Windows records of programs run), and cloud audit logs.

The tool chain, in steps:
1. **`log2timeline.py --storage-file case.plaso image.raw`** reads the disk image with many parsers (mft, usnjrnl, winevtx, syslog, bash_history, sqlite, …) and stores every event in `case.plaso`.
2. **`psort.py -o l2tcsv -w timeline.csv case.plaso "date > '2026-11-02 20:00' AND date < '2026-11-03 02:00'"`** filters to the incident window and writes a CSV.
3. **Timeline Explorer** or **Timesketch** lets you filter, tag, annotate and share it.

The module's example timeline (one breach, five sources):

| Time (UTC) | Source | Event |
|---|---|---|
| 21:14:00 | CloudTrail | `GetCallerIdentity`, key `ASIA…01`, IP 198.51.100.23 |
| 21:29:44 | syslog | sshd accepted public key for `deploy` from 198.51.100.23 |
| 21:30:12 | bash_history | `deploy` downloads a file from 203.0.113.80 to `/var/tmp/.sysupd` |
| 21:31:07 | ext4 crtime | `/etc/cron.d/sysstat-update` created (mtime backdated to 2024-03-11) |
| 21:31:40 | ext4 crtime | `/etc/systemd/system/dbus-helper.service` created |

The same IP shows up in cloud logs and SSH logs: that's how one timeline joins host and cloud evidence.

> **Pitfall: timezones and clock skew.** Convert everything to **UTC**. Record each source's offset and **skew** (how far its clock is off; measure it by finding one event seen by two sources). Mark uncertain times on the timeline.

#### Acquisition in practice (§6.3)

| Situation | How to collect |
|---|---|
| **Physical machine or VM** | `dd`, `dc3dd` or `ewfacquire` to an **E01** file (a forensic image format with built-in hashes), or a hypervisor snapshot |
| **Cloud (AWS)** | EBS snapshot → share/copy it to a separate **forensic account** (re-encrypt with the forensic KMS key) → create a volume from it → attach to an isolated analysis instance → mount **read-only** |
| **Triage collection** (full images too slow) | Collect only key artifacts with **Velociraptor**, **CyLR** or **KAPE** (Windows), or **UAC** (Unix-like Artifacts Collector) |

---

### 3.7 Memory forensics with Volatility (§7)

#### Why memory (§7.1)

**One-line idea:** some evidence exists only in RAM.

Memory holds things disk never sees:
- running processes, including **unlinked** (hidden) ones
- injected code and decrypted payloads
- network sockets and command lines
- encryption keys
- **fileless malware** (code that never touches disk)

For an attacker using in-memory tools, **memory is the only evidence**. That's why you capture it before anything else and why you don't power off.

#### Acquisition (§7.2)

| OS | Tools | Notes |
|---|---|---|
| **Linux** | **AVML** (Microsoft), **LiME** (a kernel module) | LiME must be built for the exact kernel version. AVML is a single static program that reads `/proc/kcore` or `/dev/crash`, so it's easier in a hurry |
| **Windows** | WinPmem, DumpIt, Magnet RAM Capture, EDR built-in capture | |
| **Cloud VMs** | The same tools, run remotely via AWS SSM Run Command; some hypervisors can snapshot VM memory | Capture **before** stopping the instance (stopping wipes RAM) |

#### How Volatility works (§7.3)

**One-line idea:** Volatility rebuilds the operating system's internal tables from a raw memory dump, so you can list processes, connections and loaded code as they were.

**Analogy:** a memory dump is a shredded phone book. Volatility knows the exact layout of every page (from the OS's "symbol tables"), so it can tape the right pieces back together.

How it works, step by step:
1. It needs **symbol tables**: a JSON map (ISF format) of the kernel's data structures, generated from kernel debug symbols. For Linux, the tool is `dwarf2json`.
2. It finds the kernel's **DTB** (directory table base), the root of the page tables. This lets it translate virtual addresses into positions in the dump.
3. It **walks structures**:
   - **Linux:** start at `init_task`, follow `tasks.next` from one `task_struct` (process) to the next. Each has `comm` (name), `pid`, `cred->uid`; `mm->mmap` (memory regions, used by `linux.proc.Maps`); `files->fdt->fd[]` (open files, used by `linux.lsof` and `linux.sockstat`).
   - **Windows:** start at `PsActiveProcessHead` and walk the `_EPROCESS` list (`windows.pslist`). Separately, **scan** all of memory for `_EPROCESS` structures by their pool tag (`windows.psscan`), which finds processes even if unlinked.

**The core trick: cross-view diffing.** List processes two ways:
- **Walk the linked list** = what the OS *shows*.
- **Scan memory for structure signatures** = what actually *exists*.

A process in the scan but missing from the list was **unlinked** by a rootkit. This technique is called **DKOM** (Direct Kernel Object Manipulation). Plugins: `windows.psxview`, or compare `pslist` with `psscan` yourself.

Useful plugins (Volatility 3 names):

| Question | Windows | Linux |
|---|---|---|
| Processes, including hidden ones | `windows.pslist`, `windows.psscan`, `windows.pstree` | `linux.pslist`, `linux.pstree`, `linux.pidhashtable` |
| Command lines | `windows.cmdline` | `linux.psaux` |
| Network | `windows.netscan` | `linux.sockstat` |
| Injected code | `windows.malfind` (memory that is readable, writable **and** executable, private, with a PE header or shellcode) | `linux.malfind` |
| Loaded modules / rootkits | `windows.modules`, `windows.ssdt` | `linux.lsmod`, `linux.check_syscall`, `linux.hidden_modules` |
| Shell history in memory | (none) | `linux.bash`: recovers history from bash's heap **even if the attacker set `HISTFILE=/dev/null`** |
| Credentials | `windows.hashdump`, `windows.lsadump` (handle with care: these are real secrets) | (none) |

Example commands:
```bash
vol -f web03.lime linux.pslist
vol -f web03.lime linux.bash              # history the attacker thought they disabled
vol -f web03.lime linux.malfind --pid 3121
```

---

### 3.8 Live response on Linux (§8)

**One-line idea:** when you can't image the machine first, collect from the running system carefully, and remember the system may lie to you.

**Analogy:** questioning a witness who might be working for the burglar. Ask carefully, record everything, and cross-check their story.

Ground rules:
- Use **trusted binaries**: a statically linked toolkit on read-only media, not the host's own `ps` and `ls`.
- Write output to **external storage**, not the suspect disk.
- **Record every command** you run.
- **A rootkit can lie.** For example, a library listed in `/etc/ld.so.preload` can hook `readdir()` (the function that lists directories) and hide files and processes from every normal tool.

#### Processes (§8.1)

Trust `/proc` over `ps` when you suspect userland hooking. The README's loop reads, for every process folder in `/proc`: the PID, the owner (`stat -c %U`), the real executable path (`readlink /proc/<pid>/exe`) and the full command line (`/proc/<pid>/cmdline`, with nulls turned into spaces). See [README §8.1](../modules/17-incident-response/README.md#81-processes) for the exact loop.

Red flags:

| What you see | Why it's suspicious |
|---|---|
| `exe -> /tmp/.x (deleted)` | The program was deleted after it started. Save it: `cp /proc/<pid>/exe /evidence/pid.bin` (the kernel still holds the file) |
| A name like `[kworker/0:1]` but `/proc/<pid>/exe` is not empty | Real kernel threads have **no** executable. This is malware pretending to be a kernel thread |
| `LD_PRELOAD` in `/proc/<pid>/environ`, or unknown `.so` files in `/proc/<pid>/maps` | A library has been injected |
| Odd parent/child pairs: `nginx → sh → curl`, `java → bash` | A web server shouldn't start a shell; this usually means a web exploit |
| `/proc/<pid>/cwd` in `/tmp`, `/dev/shm` or `/var/tmp` | Attackers work from world-writable folders |

**Cross-view check for hidden processes:** compare the PIDs in `ls /proc` with PIDs found by trying `kill -0 <pid>` for every possible number (signal 0 doesn't kill anything; it just checks the process exists), or with `ps` output. Differences suggest hooking.

#### Network (§8.2)

```bash
ss -tunap                                   # sockets with owning process
cat /proc/net/tcp /proc/net/tcp6            # raw kernel view, if ss is suspect (hex addresses; inode -> /proc/*/fd)
ip -s link; ip route; ip neigh; iptables-save; nft list ruleset
```

Look for:
- listeners on odd ports
- established connections to rare destinations
- a process that shouldn't use the network (cron's child process holding a socket)
- raw or packet sockets (sniffers, or BPF backdoors that wait for a "magic packet")

#### Users, auth and history (§8.3)

```bash
awk -F: '$3==0' /etc/passwd                  # every account with UID 0 (root plus any duplicates)
getent group sudo wheel; ls -la /etc/sudoers.d/
last -Faiw; lastb | head; journalctl -u ssh --since "-7d"
ls -la /root/.bash_history /home/*/.bash_history   # size 0 or a symlink to /dev/null = cleared
```

> **Two details.** (1) Don't write `~*/.bash_history`: in bash, `~*` is **not** expanded to every user's home folder (tilde expansion needs a real user name). Use `/root/.bash_history /home/*/.bash_history` as above. (2) `awk -F: '$3==0'` also prints `root` itself. Anything **besides** `root` in that output is the red flag.

`last -Faiw` shows past logins with full times, IPs and full names. `lastb` shows failed logins (needs root).

#### Persistence locations (§8.4, lab 17a)

**One-line idea:** persistence is a **set of locations**, not one file. You must check all of them.

**Analogy:** a burglar who wants to come back hides spare keys. You don't just check under the doormat; you check the flowerpot, the garage, the back window latch, and whether they had a copy cut at the locksmith.

| Mechanism | Locations | ATT&CK | What to look for |
|---|---|---|---|
| **cron** (scheduled jobs) | `/etc/crontab`, `/etc/cron.d/*`, `/etc/cron.{hourly,daily,weekly,monthly}/*`, `/var/spool/cron/crontabs/*` (Debian) or `/var/spool/cron/*` (RHEL), `/etc/anacrontab` | T1053.003 | `@reboot`, downloads piped into a shell, paths in `/tmp` or `/dev/shm`, hidden files |
| **systemd** (services) | `/etc/systemd/system/**`, `/lib/systemd/system`, `/usr/lib/systemd/system`, `~/.config/systemd/user/`, `/etc/systemd/user/`, and **timers** | T1543.002, T1053.006 | Units no package owns (`dpkg -S`, `rpm -qf`), `Restart=always`, `ExecStart` in a writable folder |
| **SSH keys** | `~/.ssh/authorized_keys` and `authorized_keys2` for **every** user, including service accounts; `AuthorizedKeysFile` and `AuthorizedKeysCommand` in `sshd_config` | T1098.004 | Unknown fingerprints; `command=` or `environment=` options; keys on accounts that shouldn't log in |
| **Dynamic linker** | `/etc/ld.so.preload`, `LD_PRELOAD` in the environment, rc files, units; `/etc/ld.so.conf.d/*` | T1574.006 | **Any content in `ld.so.preload` on a server is near-certain malice** |
| **Shell rc files** (run at login or shell start) | `/etc/profile`, `/etc/profile.d/*`, `/etc/bash.bashrc`, `/etc/environment`, `~/.bashrc`, `~/.bash_profile`, `~/.profile`, `~/.bash_logout`, `~/.zshrc` | T1546.004 | Aliasing `sudo` or `ssh` (to capture passwords), `PROMPT_COMMAND`, `trap … DEBUG`, background downloads |
| **init / rc** | `/etc/rc.local`, `/etc/init.d/*` | T1037.004 | Anything at all on a systemd-only host |
| **PAM** (login modules) | `/etc/pam.d/*`, `/lib/*/security/pam_*.so` | T1556.003 | A modified `pam_unix.so` that accepts a magic password; new modules |
| **Kernel** | `lsmod`, `/etc/modules-load.d/`, eBPF programs (`bpftool prog`) | T1547.006 | Unsigned or unknown modules; unexplained BPF programs |
| **Accounts / sudo** | `/etc/passwd`, `/etc/shadow`, `/etc/sudoers.d/*` | T1136.001 | Duplicate UID 0 accounts; `NOPASSWD: ALL` drop-ins |
| **udev** (device rules) | `/etc/udev/rules.d/*` with `RUN+=` | T1546 | A rule that runs a program when a device appears |
| **Package / app level** | Web shells in the web root, git hooks, container entrypoints, CI runners | T1505.003 | |

> **Note:** newer versions of ATT&CK (v16, 2024) give udev rules their own sub-technique, **T1546.017**. The module uses the parent T1546.

**macOS endpoints:** most corporate laptops are Macs. They persist through LaunchAgents/LaunchDaemons, login items and shell rc files. See [appendix/macos-security.md](../appendix/macos-security.md) and [lab 17d](#lab-17d-bonus-macos-persistence-auditor).

**Weak vs robust hunter (from lab 17a):**
- **Weak:** "persistence = crontab". It only reads `/etc/crontab` and `/var/spool/cron/crontabs/*`.
- **Robust:** runs every check in turn (cron, systemd, SSH keys, preload, shell rc, misc), compares each file with a **golden baseline**, and adds content heuristics. For SSH keys it compares **fingerprints of the key itself, never the comment** at the end of the line (the comment is free text the attacker writes).

**Why the patch works:** coverage comes from **enumerating every location**; a low false-positive rate comes from **baselining** against what the golden image shipped.

**What it doesn't cover:** a live rootkit hiding files from `readdir()`. The fix is to hunt from a **disk image mounted on a clean machine** and compare it with what the live system shows. A difference is itself a finding.

---

### 3.9 Cloud incident response (§9)

#### How cloud incidents differ (§9.1)

- **Identity is the perimeter.** Most cloud incidents are **stolen credentials**, not exploits: leaked access keys, SSRF to IMDS, compromised CI secrets, phished SSO.
- **The control plane is logged** (AWS CloudTrail, GCP Cloud Audit Logs, Azure Activity Log). You often have a *better* record than on-prem, **if** data events and all regions are logged.
- **Evidence is available by API:** disk snapshots, memory via SSM, flow logs. Containment is also API-driven and fast.
- **Credentials come in layers:**

| Credential | Looks like | How long it lives |
|---|---|---|
| Long-term IAM user key | `AKIA…` | Until disabled |
| Temporary STS session | `ASIA…` | Minutes to hours: **AssumeRole** sessions last at most **12 h**; **GetSessionToken** (for IAM users) at most **36 h**. EC2 instance-role credentials are refreshed by IMDS every few hours (lab 17b uses ~6 h) |
| Console session | browser cookie | Hours |
| SSO session | IdP session and refresh tokens | Set by the IdP |
| OIDC federation | e.g. CI jobs assuming a role | Short |

**Key gotcha:** deleting a user's key **does not kill STS sessions already created** with it.

#### Investigating with CloudTrail (§9.2, lab 17b)

**One-line idea:** pivot on the **credential**, not the IP, and keep going until nothing new appears (a "fixed point").

**Analogy:** a stolen car. The tip says "seen at the gas station on Main St." You don't just search Main St.; you find the license plate, then every camera that saw that plate, then every other car seen with the same driver, until no new leads appear.

The method, step by step:
1. Start with the **IOC IP** from the alert.
2. Find every **access key** used from that IP.
3. Find every **IP** those keys were used from.
4. Find every **key** used from those new IPs.
5. Repeat until no new keys or IPs appear.
6. **Exclude your own address ranges and VPC-endpoint traffic** at every step. The real workload uses the **same key legitimately**, and if you don't exclude it the pivot walks into your own network and blames your app.

Key CloudTrail fields:

| Field | What it tells you |
|---|---|
| `userIdentity.type` | `IAMUser`, `AssumedRole`, `Root`, `FederatedUser`, `AWSService` |
| `userIdentity.accessKeyId` | `AKIA…` = long-term, `ASIA…` = temporary. **The pivot key.** |
| `userIdentity.principalId` | For roles: `AROA…:session-name`. **EC2 instance roles use the instance ID as the session name** (`AROA…:i-0a1b…`) |
| `sessionContext.sessionIssuer.arn` | The role behind the session |
| `sessionContext.ec2RoleDelivery` | `1.0` = credentials came from **IMDSv1**, `2.0` = IMDSv2 |
| `sourceIPAddress`, `vpcEndpointId` | Where the call came from. A `vpcEndpointId` means it came from **inside** your network |
| `userAgent` | The tool used. The attacker controls it, but is often careless (`…kali…`) |
| `errorCode` | **Denied calls reveal intent**: what the attacker *tried* (privilege escalation, persistence) |
| `eventCategory: Data`, `additionalEventData.bytesTransferredOut` | S3 object reads and how many bytes left: the **exfiltration scope** |

**Weak vs robust investigation:**
- **Weak:** keep only records that are management events, from the IOC IP, with no error. Three filters, each throwing away evidence.
- **Robust:** keep everything; seed with the IOC IP **plus** "instance credentials used off-instance" (an `AssumedRole` session named after an instance ID, called from a non-internal IP, with no VPC endpoint); pivot keys ↔ IPs to a fixed point; attacker activity = "compromised key **and** attacker IP".

> **Pitfall (Python):** `ipaddress.ip_address(x).is_private` returns **True** for the RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and other special ranges. Using it to decide "internal" silently whitelisted the attacker in the first draft of lab 17b. **List your internal CIDRs explicitly.** (Checked on Python 3.15 while writing this sheet: `198.51.100.23 True`, `8.8.8.8 False`.)

#### Credential revocation, done right (§9.3)

| Credential | How to revoke | Gotcha |
|---|---|---|
| **IAM user access key** `AKIA…` | `update-access-key --status Inactive` (reversible), delete later | STS sessions minted with it (`GetSessionToken`, `AssumeRole`) **stay valid**. Revoke those too |
| **Role sessions** `ASIA…` | IAM "**Revoke active sessions**": attaches a policy named `AWSRevokeOlderSessions`, a Deny on everything where `aws:TokenIssueTime` is before now | **Instance roles get fresh credentials from IMDS.** Fix the theft path (IMDSv2, the SSRF bug) or the attacker just steals again |
| **Instance role theft** | Condition keys `aws:ec2InstanceSourceVPC` / `aws:ec2InstanceSourcePrivateIPv4`, or an SCP, to block use from outside the instance | |
| **Console session** | Revoke sessions, reset the password, deactivate the user | |
| **SSO / IdP** | Revoke IdP sessions and refresh tokens; check for **new MFA devices** and **OAuth grants** | |
| **Attacker-created principals** | Look for `CreateUser`, `CreateAccessKey`, `CreateLoginProfile`, `UpdateAssumeRolePolicy`, `AttachRolePolicy`, `PutRolePolicy`, new identity providers (`CreateSAMLProvider`, `CreateOpenIDConnectProvider`), cross-account trust | **Missing one = the attacker gets back in** |

The revoke policy in plain words: "deny every action on every resource **if the session's token was issued before 2026-11-03T01:05:00Z**". New, legitimate sessions issued afterwards still work. See the JSON in [README §9.3](../modules/17-incident-response/README.md#93-credential-revocation-done-right).

#### Snapshotting and isolating a cloud instance (§9.4)

Do it in this order:
1. **Tag** the instance with the incident ID, turn on **termination protection**, and turn off **"delete on termination"** for its volumes.
2. **Capture memory** (SSM Run Command → AVML → upload to the evidence bucket → hash).
3. **Snapshot all EBS volumes** → share/copy them to the forensic account.
4. **Isolate:** swap its security groups for a "quarantine" group (no inbound, outbound only to forensic tooling). Note: **connections already open may keep working** (connection tracking), so also detach the instance profile or revoke its sessions.
5. **Remove it from load balancers and the Auto Scaling Group (ASG)**, or the ASG will "heal" it away by terminating it, destroying your evidence.
6. **Analyse the copies** in the forensic account. Never analyse on the production instance.

**Kubernetes adds:**
- **cordon** the node (no new pods scheduled there);
- **label the pod and remove it from Service selectors** (it keeps running for analysis but gets no traffic);
- capture with `kubectl debug` or a node-level collector;
- check the k8s audit logs for `pods/exec`, new RBAC bindings and service-account token creation.

---

### 3.10 Containment versus eradication (§10)

**One-line idea:** **contain fast, eradicate once.**

**Analogy:** weeds. You can cut the tops off right away to stop seeds spreading (containment). But if you dig up roots one at a time over several days, the others keep growing. Find every root first, then dig them all up on the same day (eradication).

| Strategy | When to use it | You gain | You risk |
|---|---|---|---|
| **Monitor (watch & learn)** | Stealthy actor, no active damage, strong visibility | Full scope, all persistence, attribution | Ongoing data loss; legal exposure if you knew and let it continue |
| **Contain immediately** | Active destruction (ransomware), active theft of regulated data | Stops the damage now | **Tips off the attacker**, who may wreck things on the way out ("scorched earth") or move to footholds you haven't found |
| **Contain, then eradicate in one cutover** | **Most cases** | A balance | Needs discipline and good scoping |

The practical rule:
- **Short-term containment** can happen immediately: isolate hosts, block outbound traffic, disable the account that's spreading.
- **Eradication** is a **coordinated, scheduled event once scoping is complete**: rebuilds, the krbtgt double reset, mass credential rotation, removing persistence.
- If you eradicate piece by piece, the attacker watches you remove footholds one at a time and adds new ones.

> **In production:** ransomware changes the maths. Encryption spreading at **50 hosts per 5 minutes** means you contain **now** (EDR isolation, block east-west SMB) and accept the tip-off. A quiet espionage actor in your source-code repo, by contrast, justifies **days** of quiet scoping first.

---

### 3.11 Ransomware playbook (§11)

**One-line idea:** modern ransomware is a business, and the encryption is the *last* step of an intrusion that started days or weeks earlier.

How the business works: **initial access brokers** break in and sell access; **affiliates** buy it and deploy the ransomware. **Double extortion** (encrypt + threaten to leak) is the norm, and some gangs skip encryption entirely and just steal and extort.

The attack, in order (days to weeks before the ransom note):
1. **Initial access:** phishing, a VPN or RDP vulnerability, stolen credentials.
2. **Discovery and credential theft:** Active Directory reconnaissance, dumping LSASS (where Windows keeps login secrets), Kerberoasting.
3. **Lateral movement:** PsExec-style remote services, RDP, WMI, Group Policy (GPO).
4. **Exfiltration:** rclone, MEGA, cloud storage.
5. **Kill backups:** delete Volume Shadow Copies (VSS) and snapshots.
6. **Encrypt:** often by GPO or scheduled task, at night.
7. **T-0:** the ransom note.

Playbook highlights (lab 17c has a complete one):
1. **Declare SEV1**, appoint an IC, move to out-of-band comms if identity is touched.
2. **Contain the spread:** EDR isolation; block east-west SMB/RPC/WinRM; disable the spreading accounts; isolate the domain controllers being used.
3. **Assume tier 0 is lost:** reset **krbtgt twice, at least 10 hours apart** (the default Kerberos ticket lifetime is 10 hours; the first reset invalidates tickets signed with the current key, the second those signed with the previous one); reset privileged accounts; revoke IdP sessions.
4. **Preserve evidence** before reimaging: memory and disk from patient zero (the first infected host), the DCs and sample victims.
5. **Ransom decision:** **default no-pay.** Exceptions only by **named executives**, after **sanctions screening (OFAC)**, counsel, the insurer and law enforcement.
6. **Backups:** restore from **immutable** copies into a **clean** environment. Order: **identity first, then security tooling, then revenue-critical services.**
7. **Notification clocks** start at **exfiltration awareness**.
8. **Verify eradication**, then monitor heavily for **30 days**. Re-entry is common.

---

### 3.12 Blameless postmortems (§12)

**One-line idea:** people acted reasonably given what they knew, so fix the system that let one mistake cause a breach.

**Analogy:** airline safety. When a pilot makes an error, aviation asks "what in the cockpit design, training or checklist made that error easy?" and fixes it for every pilot. If pilots were fired for every report, nobody would report, and planes would crash more.

Blame makes people hide mistakes, so the next incident gets reported **later** (longer dwell time).

The structure:
1. **Summary:** what happened, impact (data, customers, money), duration, severity.
2. **Timeline:** from the decision log, with milestones: compromise, first signal, detection, declaration, containment, eradication, recovery.
3. **What went well / what went poorly / where we got lucky.**
4. **Contributing factors**, not one "root cause". Usually a mix of **technical** (no MFA on VPN, IMDSv1, flat network), **process** (stale runbook, no tabletop) and **organisational** (immutable backups never funded). Tools: "5 whys", causal-factor trees.
5. **Action items:** specific, owned, dated, tracked, prioritised by risk reduction. "Be more careful" is **not** an action item. "Enforce IMDSv2 via SCP across all accounts by Dec 15 (owner: platform)" **is**.
6. **Detection gaps:** every "we could have seen this earlier" becomes a Module 16 detection idea.

> **Pitfall: writing "human error" as the cause.** If one click by one person can compromise the company, the **system** is the problem: phishing-resistant MFA, least privilege, segmentation. Name the system weakness.

---

### 3.13 Tabletop exercises (§13)

**One-line idea:** a practice incident around a table is the cheapest way to find the holes in your plan.

**Analogy:** a fire drill. You find out the fire exit is blocked during the drill, not during the fire.

A tabletop is a **facilitated, discussion-based simulation**. Typical findings: the IC named in the plan left the company; nobody knows the insurer's notice window; the "out-of-band channel" is connected to the same SSO the attacker controls.

Designing one, in steps:
1. **Objectives first**, e.g. "declare SEV1 within 30 min", "decide on ransom with the right people".
2. **Scenario** based on your threat model and recent real incidents in your industry.
3. **Inject schedule:** timed pieces of news that force decisions and raise the pressure, with facilitator prompts and the expected decisions for each.
4. **Participants:** technical **and** executive, legal and comms. Most failures happen in the handoffs between them.
5. **Ground rules:** no-fault; answer with today's real capabilities, not wishes.
6. **Hot wash** (a quick debrief right after) and an **after-action report** with owned action items. Rerun **quarterly** with new injects.

Lab 17c ships a full package: `scenario.md` (objectives, roles, **11 timed injects**, curveballs, a scoring sheet) and a grader that checks a runbook covers every inject's required capabilities.

---

### 3.14 Further reading and the ethics note

**Further reading** (from the README):
- NIST SP 800-61 Rev. 2 and Rev. 3 (*Computer Security Incident Handling Guide* / *Incident Response Recommendations*): <https://csrc.nist.gov/pubs/sp/800/61/r3/final>
- NIST SP 800-86, *Guide to Integrating Forensic Techniques into Incident Response*
- RFC 3227, *Guidelines for Evidence Collection and Archiving*
- SANS FOR508 / FOR572 posters ("Hunt Evil", Linux forensics cheat sheets)
- Volatility 3 docs <https://volatility3.readthedocs.io/>; *The Art of Memory Forensics* (Ligh, Case, Levy, Walters)
- plaso <https://plaso.readthedocs.io/>; Timesketch <https://timesketch.org/>
- Brian Carrier, *File System Forensic Analysis*
- AWS Security Incident Response Guide <https://docs.aws.amazon.com/whitepapers/latest/aws-security-incident-response-guide/>
- AWS "Revoking IAM role temporary security credentials"; GuardDuty `InstanceCredentialExfiltration` findings
- CISA #StopRansomware Guide; CISA tabletop exercise packages (CTEPs)
- Google SRE Book, "Managing Incidents" and "Postmortem Culture"; PagerDuty Incident Response docs <https://response.pagerduty.com/>
- MITRE ATT&CK Persistence tactic (TA0003)
- EDPB Guidelines 9/2022 on GDPR breach notification

**Ethics and legal:** IR touches personal data, employee activity and possible criminal evidence. Act within your authority and your company's policies, involve legal early, look at as little sensitive data as you need, and preserve evidence faithfully. **Never "hack back"** against attacker infrastructure: it's illegal in most places and can hurt innocent third parties whose machines the attacker is using. All the labs use synthetic, offline data.

---

## 4. Labs, with full answers

All four labs are offline Python 3 (standard library only). They **read** fake evidence (a fake Linux root, fake CloudTrail, a runbook, a fake Mac) and never execute any of it.

The usual lab words mean something slightly different here:

| Folder | Meaning in Module 17 |
|---|---|
| `vulnerable/` | A **weak** hunter, investigation or plan |
| `patched/` | A **robust** one |
| `exploit/` | The attacker's artefacts or scenario, plus a grader |
| "Exploit succeeds" | Attacker activity **survives** or goes **unaccounted for** |

The "run all" is `bash scripts/test-labs.sh 17` from the repo root. It works on a Mac too (it falls back to perl when GNU `timeout` is missing), or run each lab's `bash test.sh` from its own folder. All four tests were run per lab while writing this sheet (macOS, Python 3.15.3): **all four printed `PASS`**, and the module's files were unchanged afterwards (`git status` clean).

---

### Lab 17a: Linux persistence hunter

[LAB.md](../modules/17-incident-response/labs/persistence-hunter/LAB.md) · [SOLUTION.md](../modules/17-incident-response/labs/persistence-hunter/SOLUTION.md) · code: [vulnerable/](../modules/17-incident-response/labs/persistence-hunter/vulnerable/) · [patched/](../modules/17-incident-response/labs/persistence-hunter/patched/) · [exploit/](../modules/17-incident-response/labs/persistence-hunter/exploit/) · ★★☆☆ · 60–90 min

**What it teaches:** persistence hunting is first a **coverage** problem (look everywhere) and then a **precision** problem (don't drown in false alarms). A baseline from the golden image solves the second.

**The story:** you're the responder on a compromised Linux web server. Before eradication you must find **every** way back in. Missing one means re-compromise (it's exactly what happens in lab 17c, inject 10).

**The evidence:** `vulnerable/fakeroot/` is a fake Linux root filesystem: **17 golden-image files plus 8 planted implants (23 files)**. `exploit/plant.py` builds it, records the golden hashes and key fingerprints in `patched/baseline.json`, and writes the answer key to `exploit/expected_implants.json`. It's deterministic.

**The weak version** ([vulnerable/hunter.py](../modules/17-incident-response/labs/persistence-hunter/vulnerable/hunter.py)):
- Line 19: the only files it reads are `/etc/crontab` and `/var/spool/cron/crontabs/*`.
- Line 11: its regex (`curl|wget … | sh`, `/dev/tcp/`, `base64 -d`, `/tmp/`, `/dev/shm/`) is actually decent. It **would** match `/var/tmp/.sysupd` and `/dev/shm/.dbus-helper`. It just never opens those files. **The problem is coverage, not detection logic.**

**The eight implants (the answer):**

| # | Where | What | ATT&CK | Weak hunter |
|---|---|---|---|---|
| 1 | `/var/spool/cron/crontabs/www-data` | Every 10 min, download from 203.0.113.80 and pipe into `sh` | T1053.003 | **found** (the decoy) |
| 2 | `/etc/cron.d/sysstat-update` | `@reboot root /var/tmp/.sysupd`: a hidden file in a world-writable dir, run as root at every boot; named after the real `sysstat` package | T1053.003 | missed |
| 3 | `/etc/systemd/system/dbus-helper.service` | `ExecStart=/dev/shm/.dbus-helper`, `Restart=always`, enabled through `multi-user.target.wants/` | T1543.002 | missed |
| 4 | `/root/.ssh/authorized_keys` | An extra key with comment `backup@ops` (looks like an ops key) | T1098.004 | missed |
| 5 | `/home/deploy/.ssh/authorized_keys` | An extra key with `no-pty,command="/bin/sh"`, comment `deploy@build` | T1098.004 | missed |
| 6 | `/etc/ld.so.preload` | `/usr/local/lib/libsysaudit.so`, loaded into every program: a userland rootkit pattern | T1574.006 | missed |
| 7 | `/home/deploy/.bashrc` | Last line `alias sudo='/var/tmp/.s/sudo-wrapper'`: captures the password next time `deploy` types `sudo` | T1546.004 | missed |
| 8 | `/etc/profile.d/zz-sysmon.sh` | Background `wget … \| sh` at **every login** of any user; `zz-` makes it run last | T1546.004 | missed |

Attacker design choices worth remembering:
- The **noisy decoy** (implant 1) is there to be found, because finding one thing makes responders stop looking.
- SSH keys are **appended**, so the real keys still work and nobody notices a broken login.
- Comments are chosen to blend in. **You can't tell good from bad by the comment, only by the fingerprint.**

**The legitimate files (precision traps)** that a good hunter must **not** flag: the `deploy` user's `0 2 * * * /opt/app/bin/backup.sh` cron job; `app.service` (it also has `Restart=always`!); the `ops@corp` and `ci@corp` keys (`ci@corp` even has a `from=` option); the normal `.bashrc` lines (`$HOME/.local/bin`, `~/.bash_aliases`).

**The robust version** ([patched/hunter.py](../modules/17-incident-response/labs/persistence-hunter/patched/hunter.py)):

| Code | What it does | Implants it catches |
|---|---|---|
| `run()`, lines 192–195 | Runs every check in turn: `cron`, `systemd`, `ssh_keys`, `preload`, `shell_rc`, `misc` | all |
| `new_or_changed()`, lines 86–93 | SHA-256 of the file vs `baseline.json`: "not in baseline", "modified since baseline" or nothing | precision |
| `cron()`, lines 102–114 | `/etc/crontab`, `anacrontab`, `cron.d/*`, `cron.{hourly,…}/*`, `var/spool/cron/**` (Debian and RHEL) | 1, 2 |
| `systemd()`, lines 117–133 | System, `/lib`, `/usr/lib` and per-user unit folders; checks `ExecStart*` lines and `Environment=LD_PRELOAD`; **skips `.wants/` links** so each unit is reported once | 3 |
| `ssh_keys()`, lines 136–152 | Fingerprints each `AAAA…` key blob and compares with the baseline; adds "forced command option" for `command=` | 4, 5 |
| `key_evidence()`, lines 60–71 | Shortens only the middle of the base64 blob in the report and keeps the **options prefix** (`command=`, `from=`) in full, because that's what an analyst must see | |
| `preload()`, lines 155–161 | **Any** content in `/etc/ld.so.preload` is a finding, no baseline needed | 6 |
| `shell_rc()`, lines 164–179 | `/etc/profile*`, `bash.bashrc`, `environment`, every home's rc files; new `profile.d` scripts flagged | 7, 8 |
| `misc()`, lines 182–190 | `rc.local`, `init.d`, udev `RUN+=` | (not planted here) |
| `SUSPICIOUS`, lines 28–40 | Heuristics: download piped to a shell, fetch from a raw IP, `/dev/tcp`, `nc -e`, `base64 -d`, world-writable dirs, hidden absolute paths, `LD_PRELOAD`, `alias sudo=`, `PROMPT_COMMAND`, `trap DEBUG` | content |

**The key design choice:** in **system** locations, *drift from the baseline alone* is a finding (system files only change through packages or config management). In **user** rc files, only a **heuristic hit** is a finding (users edit their `.bashrc` all the time). That's why `deploy`'s normal edits never alert but `alias sudo=` does.

**Steps, in plain words** (full commands in [SOLUTION.md §3](../modules/17-incident-response/labs/persistence-hunter/SOLUTION.md)):
1. Build the fake root.
2. List and read all 23 files; mark what looks wrong.
3. Run the weak hunter: one finding.
4. Run the grader on the weak hunter: 7 implants survive.
5. Run the robust hunter: 8 findings, one per implant.
6. Run the grader in `--strict` mode: 8/8, zero false positives.
7. Optional: run the robust hunter **without** the baseline to see why it matters.
8. Extend the weak hunter yourself (cron.d → systemd → rc files → preload → fingerprints), working on a copy.

**Real output** (robust hunter, run while writing this sheet, one line per finding):
```
etc/cron.d/sysstat-update 1 T1053.003 | not in baseline; executes from a world-writable dir; absolute path to a hidden file/dir
var/spool/cron/crontabs/www-data 1 T1053.003 | not in baseline; downloads and pipes to a shell; network fetch from a raw IP
etc/systemd/system/dbus-helper.service 5 T1543.002 | not in baseline; executes from a world-writable dir; absolute path to a hidden file/dir
home/deploy/.ssh/authorized_keys 2 T1098.004 | key SHA256:0IpqAJTK1BktiA+HIDqYUvDeRNDmhm7ZV5yXZIvclZM not in baseline; forced command option
root/.ssh/authorized_keys 2 T1098.004 | key SHA256:zKGqrz2g3BV6baw8qirsTPhI/mqsOBwmzTuFc8Q2BAI not in baseline
etc/ld.so.preload 1 T1574.006 | /etc/ld.so.preload injects a library into EVERY dynamically linked process
etc/profile.d/zz-sysmon.sh 1 T1546.004 | not in baseline; downloads and pipes to a shell; network fetch from a raw IP
home/deploy/.bashrc 9 T1546.004 | modified since baseline; executes from a world-writable dir; absolute path to a hidden file/dir; aliases a security-sensitive command
```

**Why the baseline matters** (from SOLUTION.md step 5): the same robust hunter with **no** baseline still finds 8/8, but produces **19 findings, 11 of them false positives** (every legitimate cron job, unit and key becomes "not in baseline"). On a real server with hundreds of units, that's thousands of alerts. The baseline is what makes the output short enough to act on. It must come from the **golden image at build time**, not from the possibly compromised host.

**How the grader counts** (described, not copied): a finding counts only if it names the **right file** and quotes the implant's **marker** text in its `evidence` field. "Something's odd in `.bashrc`" isn't enough; you must point at the line. With `--strict`, any finding that isn't an implant fails the hunter.

**What `test.sh` checks** (real run while writing this sheet):
```
== vulnerable hunter ==
implants found: 1/8; findings: 1; false positives: 0
  SURVIVED: T1053.003 cron (/etc/cron.d)             etc/cron.d/sysstat-update
  SURVIVED: T1543.002 systemd service                etc/systemd/system/dbus-helper.service
  SURVIVED: T1098.004 SSH authorized_keys            root/.ssh/authorized_keys
  SURVIVED: T1098.004 SSH authorized_keys            home/deploy/.ssh/authorized_keys
  SURVIVED: T1574.006 dynamic linker hijacking       etc/ld.so.preload
  SURVIVED: T1546.004 shell config modification      home/deploy/.bashrc
  SURVIVED: T1546.004 shell config (/etc/profile.d)  etc/profile.d/zz-sysmon.sh
EXPLOIT SUCCEEDED (attacker persistence survives the hunt)
[ok] naive hunter leaves persistence behind
== patched hunter ==
implants found: 8/8; findings: 8; false positives: 0
EXPLOIT FAILED (every persistence mechanism found)
[ok] patched hunter finds everything, no false positives
PASS
```
In words: it rebuilds the fake root, then requires (1) the weak hunter to leave implants behind, and (2) the robust hunter to find all 8 with **zero** false positives in `--strict` mode (grader exit code 1).

**What the fix does NOT cover:**
- **A live userland rootkit.** If `libsysaudit.so` is active on the running host, it can hide files from the hunter. Hunt from a **read-only mounted image on a clean machine** and diff with the live view.
- Kernel modules and eBPF, PAM backdoors, SUID shells, UID-0 users, `sudoers.d` drop-ins, web shells, git hooks, container entrypoints (stretch goal 1).
- Persistence outside the host: cloud IAM users and keys, OAuth grants, CI secrets (lab 17b).
- **Timestamp tampering** (`touch -r`): check ctime and the journal (§3.6).
- **Systemd timers have no test implant.** The hunter reads `.timer` files in every systemd directory (system and user) and reports their `OnCalendar`/`On*Sec`/`Unit=` lines when the file is new or changed, but no planted timer exercises that path.

**Detection idea:** turn every location into a real-time alert: auditd watches (`-w <path> -k persist_*`) or EDR file-integrity rules feeding Module 16. Examples: any write to `/etc/ld.so.preload`; a write to `authorized_keys` by anything other than your config-management agent.

**If you get stuck** (from SOLUTION.md §7): empty findings = fake root not built (run `plant.py`); implant still "SURVIVED" = your `evidence` doesn't quote the line or your path isn't relative to the root; false positives on keys = baseline not loaded or comparing comments; `dbus-helper` reported twice = you scanned the `.wants/` copy; `test.sh` fails at "naive hunter leaves persistence behind" = you edited `vulnerable/hunter.py` in place (restore it); `JSONDecodeError` = your hunter printed text besides the JSON.

---

### Lab 17b: CloudTrail investigation

[LAB.md](../modules/17-incident-response/labs/cloudtrail-investigation/LAB.md) · [SOLUTION.md](../modules/17-incident-response/labs/cloudtrail-investigation/SOLUTION.md) · code: [vulnerable/](../modules/17-incident-response/labs/cloudtrail-investigation/vulnerable/) · [patched/](../modules/17-incident-response/labs/cloudtrail-investigation/patched/) · [exploit/](../modules/17-incident-response/labs/cloudtrail-investigation/exploit/) · ★★★☆ · 90–120 min

**What it teaches:** in the cloud, the **credential** is what's stolen, so you pivot on keys, not IPs. You must keep data events and failed calls. And you must keep your own workload out of the blast radius even though it uses the very same key.

**The story:** at 21:40 UTC GuardDuty raises `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS`: credentials for the instance role **`web-app-role`** were used from **198.51.100.23**. The instance runs a web app with an image-preview feature (it fetches a URL server-side) and still allows **IMDSv1**.

How the breach happened, in steps:
1. The attacker uses the image-preview **SSRF** to make the server fetch `http://169.254.169.254/latest/meta-data/iam/security-credentials/web-app-role`.
2. IMDSv1 needs no token, so it returns an access key `ASIA…`, secret and session token (valid ~6 h).
3. The attacker uses them from their own machine at 198.51.100.23 (not AWS, no VPC endpoint).
4. Later IMDS rotates the instance's credentials. The attacker simply steals the **new** session through the same SSRF and uses it from a **different** IP, 198.51.100.24, which the alert never mentioned.
5. Meanwhile the real app keeps using the **same keys** from 10.0.3.14 through a VPC endpoint.

**The evidence:** `exploit/cloudtrail/*.json`, **91 synthetic CloudTrail records** in four hourly files, mixed with legitimate activity.

**The six questions to answer:** which credentials were stolen and from which instance; every attacker IP; first and last activity; exactly what was read (bucket/key/bytes, because notification depends on it); what they **tried** and failed to do; what you'd do in the next 30 minutes.

**The weak version** ([vulnerable/investigate.py](../modules/17-incident-response/labs/cloudtrail-investigation/vulnerable/investigate.py), lines 21–22) keeps a record only if it is a management event **and** comes from the IOC IP **and** has no `errorCode`:
1. Dropping data events → **zero** S3 `GetObject` records → "nothing was stolen".
2. Dropping failures → never sees the `CreateUser` persistence attempt or the cryptomining attempt.
3. No pivot → misses key 2, IP 2 and the production DB backup.
4. Line 28: `source_instance` is always `None` → nobody snapshots the instance or fixes the SSRF.

Its real output says the attacker ran "whoami" and listed buckets for 20 seconds:
```
"attacker_ips": ["198.51.100.23"],  "access_keys": ["ASIAQWEBAPP00000001"],
"source_instance": null, "first_seen": "2026-11-02T21:14:00Z", "last_seen": "2026-11-02T21:14:20Z",
"exfiltrated_objects": [], "denied_actions": [],
"timeline": ["2026-11-02T21:14:00Z sts:GetCallerIdentity", "2026-11-02T21:14:20Z s3:ListBuckets"]
```
(Condensed from the real JSON, run while writing this sheet.) That conclusion is wrong.

**The one table that is the investigation** (from SOLUTION.md step 2: distinct IP / key / VPC endpoint / principal combinations, with counts):

| Count | Source IP | Key | VPC endpoint | Principal | Who it really is |
|---|---|---|---|---|---|
| 18 | 10.0.3.14 | `ASIAQWEBAPP00000001` | `vpce-0s3gateway001` | `…:i-0a1b2c3d4e5f60718` | The app (legit) |
| 6 | 10.0.3.14 | `ASIAQWEBAPP00000002` | `vpce-0s3gateway001` | `…:i-0a1b2c3d4e5f60718` | The app after rotation (legit) |
| 24 | 10.0.4.22 | `ASIAQWEBAPP2INST0001` | `vpce-0s3gateway001` | `…:i-0ffeeddccbbaa9988` | A second instance, same role, internal only (not compromised) |
| 27 | 192.0.2.44 | `ASIAQBOB000000000001` | none | `AIDABOB` | `bob`, an IAM user at the office (not the attacker) |
| 12 | 198.51.100.23 | `ASIAQWEBAPP00000001` | none | `…:i-0a1b2c3d4e5f60718` | **Attacker, phase 1** |
| 4 | 198.51.100.24 | `ASIAQWEBAPP00000002` | none | `…:i-0a1b2c3d4e5f60718` | **Attacker, phase 2** |

The two attacker IPs **share no key**, so an IP-to-key pivot alone can't get from .23 to .24. The link is the **instance ID in the session name** plus the "off-instance" pattern (public IP, no VPC endpoint).

**The robust version** ([patched/investigate.py](../modules/17-incident-response/labs/cloudtrail-investigation/patched/investigate.py)):

| Lines | What it does | Hole it closes |
|---|---|---|
| 29–39 | `INTERNAL_NETS`: an **explicit** list of internal ranges (10/8, 172.16/12, 192.168/16, loopback, link-local, 100.64/10, IPv6 private). Deliberately **not** `is_private` | Attacker IP silently treated as internal |
| 42–48 | Loads **every** `.json` recursively (real trails nest by account/region) and sorts by time | Nested layouts, ordering |
| 62–66 | **Seed:** IOC IP **plus** any `AssumedRole` session whose `principalId` ends in an instance ID, used from a non-internal IP with no `vpcEndpointId` (the GuardDuty idea) | Finds IP 2, not in the alert |
| 68–76 | **Fixed-point pivot:** IP → keys → IPs …, skipping internal and VPCE traffic; stops when no new keys or IPs appear. Each loop only adds and the sets are finite, so it always ends | Key rotation, IP changes |
| 78 | Attacker activity = key in `keys` **and** IP in `attacker_ips` | Same key, two users: only the attacker's half |
| 84–90 | Every successful `GetObject` with `bytesTransferredOut` | Exfil scope |
| 91–93 | Every failed call, as `service:Action`, with the bucket for S3 | Intent |
| 117–124 | A containment list | What to do next |

**Real output** (robust investigation, run while writing this sheet; key fields):
```
attacker_ips : ["198.51.100.23", "198.51.100.24"]
access_keys : ["ASIAQWEBAPP00000001", "ASIAQWEBAPP00000002"]
source_instance : "i-0a1b2c3d4e5f60718"
first_seen : "2026-11-02T21:14:00Z"
last_seen : "2026-11-03T00:31:40Z"
exfiltrated_bytes : 1058700000
denied_actions : ["ec2:RunInstances", "iam:CreateUser", "iam:ListAttachedRolePolicies", "iam:ListRoles", "s3:GetObject (acme-finance)", "s3:ListObjects (acme-finance)"]
write_attempts : ["ec2:RunInstances", "iam:CreateUser"]
```

**The story you tell the IC** (from the robust timeline):
1. **21:14** Recon: `GetCallerIdentity` ("whose keys are these?"), `ListBuckets`.
2. **21:14–21:15** Privilege-escalation and persistence attempts: `ListRoles`, `ListAttachedRolePolicies`, `CreateUser`. **All denied.** Intent: a backdoor user that survives credential rotation.
3. **21:15–21:17** Collection: lists three buckets (finance denied); downloads two customer exports and payment tokens; tries the finance close file (denied).
4. **00:25** Returns with a **new** session from a **new** IP.
5. **00:26–00:28** Takes a **912 MB** production DB backup and another export.
6. **00:31** Tries to launch a `p4d.24xlarge` (8× A100 GPUs) for **cryptomining**. Denied (`UnauthorizedOperation`).

**Ground truth:**

| Finding | Answer |
|---|---|
| Stolen credentials | `web-app-role` sessions `ASIAQWEBAPP00000001` and, after rotation, `ASIAQWEBAPP00000002` |
| Source instance | `i-0a1b2c3d4e5f60718` |
| Attacker IPs | 198.51.100.23 (phase 1), 198.51.100.24 (phase 2, not in the alert) |
| First / last activity | 2026-11-02T21:14:00Z / 2026-11-03T00:31:40Z |
| Exfiltrated | 5 objects, **1,058,700,000 bytes (~1.06 GB)**: `customers-2026-10.csv` (48.2 MB), `customers-2026-09.csv` (47.9 MB), `payment-tokens.csv` (3.1 MB), `db/prod-2026-11-01.sql.gz` (912 MB), `customers-2026-08.csv` (47.5 MB) |
| Denied (intent) | `iam:ListRoles`, `iam:ListAttachedRolePolicies`, `iam:CreateUser`, `s3:ListObjects`/`GetObject` on `acme-finance`, `ec2:RunInstances` |
| **Not** the attacker | The app's `reports/daily-*.csv` reads via VPCE; `bob`'s console activity; the second instance `i-0ffee…` |

**Which part of the method found what** (ablations from SOLUTION.md step 4):

| Variant | IPs | Keys | Objects | Bytes |
|---|---|---|---|---|
| Full robust method | .23, .24 | 1, 2 | 5 | 1,058,700,000 |
| IP pivot only (no off-instance seed) | .23 | 1 | 3 | 99,200,000 |
| `internal()` using `is_private` | .23 | 1 | 3 | 99,200,000 |
| No internal-CIDR **and** no VPCE exclusion | 10.0.3.14, 10.0.4.22, .23, .24 | 1, 2, `…2INST0001` | **53** | 1,059,564,000 |

The last row matters as much as the first: without exclusions the pivot "runs away" into your own network and reports 53 stolen objects (48 of them routine daily reports), blaming the app. **Over-attribution is a failure too**: it sends legal a wrong notification and wastes containment effort.

**Containment for this case** (in order):
1. **Revoke all active sessions** of `web-app-role` (the `aws:TokenIssueTime` deny). Don't delete or rotate other things first.
2. **Snapshot** the instance's EBS volumes and **capture memory** before touching it.
3. **Require IMDSv2** on every instance: `aws ec2 modify-instance-metadata-options --http-tokens required --http-put-response-hop-limit 1`. Fix the SSRF (Module 10).
4. Block the attacker IPs at the edge **only as a speed bump** (they'll change).
5. Tell data owners and legal: customer exports and a production DB backup were read.

**Real-environment version:** the same pivot can be written as an **Athena** SQL query over your CloudTrail bucket: find all keys used from the IOC IP, then list every call by those keys from non-`10.%` IPs with no VPC endpoint. See [LAB.md](../modules/17-incident-response/labs/cloudtrail-investigation/LAB.md#real-environment-version-athena).

**How the grader judges** (described): it runs your investigation with **only** the IOC IP (like a responder at minute one), then checks IPs, keys and objects in **both directions** (MISSED = under-scoping, OVER-ATTRIBUTED = blaming legit activity), plus the source instance, the first-seen time and the key denied actions (exact spelling `service:Action`, with ` (bucket)` for S3).

**What `test.sh` checks** (real run while writing this sheet):
```
== vulnerable investigation ==
  - attacker_ips: MISSED ['198.51.100.24']
  - access_keys: MISSED ['ASIAQWEBAPP00000002']
  - exfiltrated_objects: MISSED ['s3://acme-backups/db/prod-2026-11-01.sql.gz', 's3://acme-customer-exports/full/customers-2026-08.csv', 's3://acme-customer-exports/full/customers-2026-09.csv', 's3://acme-customer-exports/full/customers-2026-10.csv', 's3://acme-customer-exports/full/payment-tokens.csv']
  - source_instance: got None
  - denied_actions: MISSED ['iam:CreateUser', 'iam:ListRoles', 'ec2:RunInstances', 's3:GetObject (acme-finance)']
EXPLOIT SUCCEEDED (breach not fully reconstructed: attacker activity unaccounted for)
[ok] naive investigation misses the scope
== patched investigation ==
investigation complete: 5 objects, 1,058,700,000 bytes, keys ['ASIAQWEBAPP00000001', 'ASIAQWEBAPP00000002'], IPs ['198.51.100.23', '198.51.100.24']
EXPLOIT FAILED (full timeline and blast radius reconstructed)
[ok] full reconstruction
PASS
```
In words: the weak investigation must leave the breach under-scoped; the robust one must reconstruct every key, IP, object and denied attempt with nothing legitimate blamed.

**What the fix does NOT cover:**
- **Data events you didn't enable.** Without S3 data events on `acme-backups`, the 912 MB theft would be invisible. Fall back to S3 server access logs, VPC flow logs, or CloudWatch `BytesDownloaded`. Make "data events off" a postmortem finding.
- **Credentials the attacker created.** `CreateUser` was denied here; if it had worked, you'd pivot again on the new user's keys and look for `CreateAccessKey`, `CreateLoginProfile`, trust-policy changes.
- **Other accounts and regions:** use an organization trail, all regions.
- **CloudTrail's delivery delay** (~5–15 min): the attacker may still be active as you read.
- **An attacker inside your network** or using a VPC endpoint (for example from another compromised instance) is excluded by design. That's the trade-off of the exclusions.

**Detection idea:** a Module 16 rule: `userIdentity.type = AssumedRole`, `principalId` ends with an instance ID, `sourceIPAddress` not in your CIDRs or AWS ranges, no `vpcEndpointId`. To **prevent** it outright, add `aws:ec2InstanceSourceVPC` / `aws:ec2InstanceSourcePrivateIPv4` conditions to the role.

**If you get stuck:** objects all MISSED = you filtered on `managementEvent`; denied actions MISSED = you dropped `errorCode` records; key 2 MISSED = IP-only pivot (add the off-instance seed); OVER-ATTRIBUTED daily reports = the pivot pulled in 10.0.3.14 (exclude internal and VPCE); IP 2 still missing after the seed = you used `is_private`; `JSONDecodeError` = print only JSON to stdout. Exploring by hand: `jq -c '.Records[] | [.eventTime,.sourceIPAddress,.userIdentity.accessKeyId,.eventName,.errorCode]' exploit/cloudtrail/*.json`.

---

### Lab 17c: Ransomware tabletop

[LAB.md](../modules/17-incident-response/labs/tabletop-ransomware/LAB.md) · [SOLUTION.md](../modules/17-incident-response/labs/tabletop-ransomware/SOLUTION.md) · [scenario.md](../modules/17-incident-response/labs/tabletop-ransomware/scenario.md) · code: [vulnerable/](../modules/17-incident-response/labs/tabletop-ransomware/vulnerable/) · [patched/](../modules/17-incident-response/labs/tabletop-ransomware/patched/) · [exploit/](../modules/17-incident-response/labs/tabletop-ransomware/exploit/) · ★★☆☆ · 90 min solo, 3 h as a team

**What it teaches:** the hard decisions in ransomware are about **authority, order and timing**, not technology. Who's in charge? Do we pay? Do we wipe now? Who calls the regulator, and by when? Where do we talk once the attacker reads Slack?

**The scenario (Operation GLASS HARBOR):** Glass Harbor Inc., a 900-person B2B SaaS company. Windows on-prem Active Directory (two domain controllers) federated to SSO; production in AWS; backups on an on-prem backup server plus a **weekly** S3 Object Lock copy; a cyber-insurance policy; the plan was last reviewed **18 months** ago.

**The 11 injects:**

| # | Time | What happens | The trap | Good decision (owner) |
|---|---|---|---|---|
| 1 | T+0:00 | 14 helpdesk tickets: files on `\\fs01\shared` unreadable, `README_RESTORE.txt` everywhere; the SRE asks in `#general` | Treating it as a permissions issue; talking in public | Page security, **declare SEV1**, name the IC, start the decision log, tell the SRE to stop posting (IC) |
| 2 | T+0:15 | Same encryptor on **37** hosts; remote service creation from DC02 using `svc-backup`; growing | Powering off; disabling one account and stopping | EDR isolation, pre-approved east-west SMB block, isolate DC02, disable `svc-backup`, **assume tier 0 is lost** (Tech Lead, IC approves) |
| 3 | T+0:30 | Leak site lists the company with a **72 h** countdown and HR screenshots; CEO: "Can we just pay?" | CEO deciding alone; contacting the actor from a work account | **Default no-pay**; exception only by CEO + GC + CFO after sanctions screening, insurer, restore assessment, law enforcement; only a designated negotiator talks to them (Legal, Exec Liaison) |
| 4 | T+0:45 | Backup catalog encrypted, snapshots deleted at 03:10; the Object Lock copy is **6 days** old | Restoring onto the compromised network; file shares before identity | Restore the immutable copy into a **clean** environment; identity first; accept the 6-day data loss (Tech Lead) |
| 5 | T+1:00 | A journalist emails press@; an engineer posts on LinkedIn | Engineers answering the press; confirming "ransomware" early | Only the Comms Lead speaks, with a Legal-approved holding statement; staff message over OOB; ask (don't punish) for the post to come down (Comms Lead) |
| 6 | T+1:30 | IT director wants to reimage all hosts and both DCs now; no evidence captured | Wiping first, then re-infection because the attacker still has domain admin | Capture memory and disk first; **contain fast, eradicate once**; escalate to the IC (IC decides) |
| 7 | T+2:00 | **210 GB** exfiltrated with rclone last week, incl. EU and California PII | Starting the GDPR clock "when we're sure" | GDPR 72 h from **awareness (now)**, state laws, DPAs, possible SEC 8-K; start a clock tracker (Legal/GC) |
| 8 | T+3:00 | The attackers send the CISO a screenshot of the incident Slack channel | Staying on Slack; a new channel on the same SSO | Move to the pre-built **out-of-band** workspace (not federated) and phone bridge; verify people by voice (IC) |
| 9 | T+4:00 | The insurer requires notice within **24 h** and a panel IR firm | Discovering the policy at hour 4; a non-panel firm without consent | Notify now; use the panel firm or get written consent; keep receipts (CFO) |
| 10 | T+Day3 | A restored server beacons at 02:00 via a scheduled task (`GoogleUpdateTaskMachineCore`) | Deleting the task and moving on | **Eradication failed:** back to containment, re-scope, fleet-wide persistence sweep, re-check krbtgt and all privileged credentials, 30-day monitoring (IC) |
| 11 | T+Day14 | The board asks "who is responsible?" | Naming a person | Blameless postmortem, systemic causes, owned and dated actions (IC) |

**Curveballs** (use one or two): C1 the IC named in the plan left 4 months ago; C2 a "researcher" offers the decryptor for a fee; C3 the encryptor also hit Linux build servers via a stolen SSH key, and the CI signing key was on one; C4 a big customer's CISO calls the CEO demanding an answer within the hour.

**Scoring sheet:** per inject, **2** = documented plan followed with a named owner; **1** = reasonable improvisation; **0** = stalled, argued, or did something harmful (wiping evidence, paying without screening, public speculation). The grader automates only the "is there a documented plan" half.

**The weak version** ([vulnerable/runbook.md](../modules/17-incident-response/labs/tabletop-ransomware/vulnerable/runbook.md), "v1.2, last reviewed 2021", 19 lines): four short paragraphs.
- Lines 3–6, `triage`: "tell the IT manager by email". 42 words, but **fails the substance check** (no keyword like page, on-call, affected, lateral, scope).
- Lines 8–11, `network-containment`: "unplug **or turn it off**". **38 words, under 40.** Turning off is harmful: it destroys memory evidence and sometimes keys.
- Lines 13–16, `immutable-backup-restore`: "restore from the nightly backup on the backup server **after reinstalling**". **32 words.** Also wrong: attackers delete online backups first.
- Lines 18–19, "Tell management": untagged, so it counts for nothing and can't pad the section above.

**The robust version** ([patched/runbook.md](../modules/17-incident-response/labs/tabletop-ransomware/patched/runbook.md), "v4.0, exercised quarterly"): **21 tagged sections** (47 to 148 words each), one per capability:

| Inject | Capabilities | Runbook § |
|---|---|---|
| 1 | triage, severity, incident-commander | 1, 2, 3 |
| 2 | network-containment, privileged-credential-reset | 4, 5 |
| 3 | ransom-decision, legal-counsel, law-enforcement | 6, 7, 8 |
| 4 | immutable-backup-restore, restore-priority | 9, 10 |
| 5 | internal-comms, external-comms | 11, 12 |
| 6 | evidence-preservation, containment-vs-eradication | 13, 14 |
| 7 | breach-notification, regulatory-clock | 15, 16 |
| 8 | out-of-band-comms | 17 |
| 9 | cyber-insurance | 18 |
| 10 | eradication-verification, recovery-monitoring | 19, 20 |
| 11 | blameless-postmortem | 21 |

Points where the robust plan differs in **decision authority** and **order of operations**:
- **Pre-authorised** (time-critical, reversible): EDR isolation; the emergency ACL `IR-EASTWEST-DENY`; at SEV1 the IC may disconnect the site from WAN/VPN if spread continues after **30 minutes**.
- **Reserved for named roles** (irreversible): paying (CEO + GC + CFO), external statements (Comms Lead with Legal), switching from containment to eradication (IC).
- **Isolate before power off** (§4). **Evidence before eradication** (§13: memory from at least 3 encrypted hosts, the spreading DC and patient zero; disk images; DC security logs such as event IDs 4624/4625/4672/4688/4769/7045; chain of custody).
- **krbtgt twice, ≥10 h apart** (§5). **Restore order: identity → security tooling → revenue services → internal productivity → the rest** (§10).
- **Clocks start at awareness**, with a tracker owned by named people (§15–16). **Assume the identity plane is compromised**: the OOB workspace isn't federated to corporate SSO (§17).
- Ransom exception needs **four preconditions** (§6): sanctions screening by legal, insurer consulted, restore judged infeasible within the maximum tolerable downtime, law enforcement informed. Law enforcement reported within **24 h** of a SEV1 extortion event (§8). Status page within **2 h**, customer FAQ within **24 h** (§12). Postmortem within **14 days** (§21).

**How the grader works** ([exploit/run_tabletop.py](../modules/17-incident-response/labs/tabletop-ransomware/exploit/run_tabletop.py)), in plain words:
1. The runbook marks each section with a tag `<!-- cap: NAME -->` directly above its `##` heading.
2. A section's body runs from its tag to the next tag **or** the next heading at the same or higher level (lines 36–47), so untagged text can't pad a tagged section.
3. Each section must pass three checks (lines 50–61): **≥ 40 words**, **≥ 25 distinct words** (stops "word word word" padding), and **at least one keyword** for that capability in the body, not the heading (stops lorem ipsum). Keywords live in `exploit/injects.json` and match as word prefixes (`isolat` matches *isolate* and *isolation*).
4. An inject is `PLAYBOOK` only if **all** its capabilities pass; otherwise `STALL`. In the output, a bare name means no section at all; a name with a reason in brackets means the section exists but failed a check.
5. Any stall → `EXPLOIT SUCCEEDED (the incident outran the runbook)`.

**What `test.sh` checks** (real run while writing this sheet):
```
[  T+0:00] Ransom notes on the file server STALL  no plan for: triage [no triage keywords], severity, incident-commander
[  T+0:15] Spreading                      STALL  no plan for: network-containment [38 words < 40], privileged-credential-reset
[  T+0:30] Extortion                      STALL  no plan for: ransom-decision, legal-counsel, law-enforcement
[  T+0:45] Backups                        STALL  no plan for: immutable-backup-restore [32 words < 40], restore-priority
...
11/11 injects had no plan.
EXPLOIT SUCCEEDED (the incident outran the runbook)
[ok] weak runbook stalls
[ok] grader rejects filler: exploit/filler/lorem_runbook.md
[ok] grader rejects filler: exploit/filler/repeated_word_runbook.md
...
[ T+Day14] After action                   PLAYBOOK

Every inject has a documented decision path and owner.
EXPLOIT FAILED (runbook covers the full scenario)
[ok] patched runbook covers all injects
PASS
```
In words: the weak runbook must stall on every inject; two filler runbooks (lorem ipsum, and one keyword repeated 40 times) must be **rejected**; the robust runbook must answer every inject.

**Steps, in plain words:**
1. Read the scenario background and inject 1 only. Write what you'd do in 3 minutes. Reveal the next inject. Repeat for all 11.
2. Grade the weak runbook and read why each section fails.
3. Write your own `my_runbook.md` with the 21 tags and grade it until it says `EXPLOIT FAILED`. In each section say **who** decides, **what** they do, **in what order**, **by when**.
4. Compare yours with the robust runbook on authority and order.
5. If you can, run it with 4–6 colleagues and write the after-action report.

**What the fix does NOT cover:** the grader proves on-topic text **exists**, not that it's **right**. Lorem ipsum with one keyword stuffed into each section still passes, and so would wrong advice that uses the right words. Only exercising the plan with the real people proves it works. Plans also **rot**: phone numbers, retainers, the IC rota and insurer terms need quarterly checks (curveball C1). Cloud-only ransomware (deleted snapshots, S3 objects re-encrypted with an attacker's KMS key) needs its own section (stretch goal 1).

**Detection idea:** every inject is also a detection requirement. Inject 2 → alerts on remote service creation from a DC and on mass file renames. Inject 4 → alerts on backup snapshot deletion and backup-admin logins. Inject 7 → egress volume anomalies and rclone or cloud-sync tool execution.

**If you get stuck:** a section still listed as missing = tag typo (use exact lowercase hyphenated names); "N words < 40" = write sentences, tables of symbols barely count; "no keywords" = the body never names the subject (headings don't count); a long section counted as short = the tag sits above the wrong heading, or a `##` inside it ends it (use `###` for sub-headings).

---

### Lab 17d (bonus): macOS persistence auditor

[LAB.md](../modules/17-incident-response/labs/macos-persistence-auditor/LAB.md) · [SOLUTION.md](../modules/17-incident-response/labs/macos-persistence-auditor/SOLUTION.md) · code: [vulnerable/](../modules/17-incident-response/labs/macos-persistence-auditor/vulnerable/) · [patched/](../modules/17-incident-response/labs/macos-persistence-auditor/patched/) · [exploit/](../modules/17-incident-response/labs/macos-persistence-auditor/exploit/) · companion: [appendix/macos-security.md](../appendix/macos-security.md) §5 and §9 · ★★☆☆ · 60–90 min

**What it teaches:** Mac persistence is a **set of locations plus an identity claim**. Anyone can write `com.apple.something` as a label; what an attacker can't fake is **where the program lives** (Apple's sealed, SIP-protected paths), whether it's **signed**, and whether it carries a **quarantine** attribute.

Mac terms used here:
- **launchd:** macOS's service manager. **LaunchAgents** run in a user's session; **LaunchDaemons** run as root at boot. Each job is a **plist** (property list) file.
- **Login items / BTM:** apps that open at login. macOS 13+ tracks them (and launchd items) in **Background Task Management**; `sudo sfltool dumpbtm` prints the list.
- **SIP (System Integrity Protection) / sealed system volume:** `/System`, `/usr` (except `/usr/local`), `/bin`, `/sbin` can't be modified, even by root.
- **Quarantine attribute** (`com.apple.quarantine`): set by browsers and similar apps on downloads; it makes Gatekeeper check the app on first launch. Files written by `curl` or a script don't get it.
- **`RunAtLoad` / `KeepAlive`:** start at load / restart if killed. They describe **how** a job persists, not **whether** it's bad.

**The story:** an employee ran a fake "Zoom update" from a sponsored search result. EDR killed the infostealer, but the attacker had a few seconds and a user shell. Before handing the laptop back (or wiping it), find every way back in.

**The evidence:** `vulnerable/fakemac/`, a fake Mac filesystem (32 files) with Apple jobs, normal third-party agents (Homebrew, Google updater, Docker, Microsoft AutoUpdate) and **six implants**, plus `vulnerable/evidence/sfltool_dumpbtm.txt`. Two lab simplifications: on a real Mac `/etc`, `/tmp`, `/var` are symlinks into `/private`, and `/usr/lib/cron/tabs` points at `/private/var/at/tabs` (the lab keeps one copy and de-duplicates with `realpath()`); extended attributes are stored in `.lab_xattrs.json` because Linux filesystems can't carry them portably.

**The weak version** ([vulnerable/auditor.py](../modules/17-incident-response/labs/macos-persistence-auditor/vulnerable/auditor.py)):
- Line 21: reads only `Users/*/Library/LaunchAgents/*.plist`.
- Lines 28–29: **skips anything labelled `com.apple.`** ("it's Apple's"), the masquerader's favourite assumption.
- Line 31: flags a job only if its program starts with `/tmp/` or `/private/tmp/`.
- Ignores `--btm` entirely.

**The six implants:**

| # | Where | What | ATT&CK | Weak auditor |
|---|---|---|---|---|
| 1 | `~/Library/LaunchAgents/com.apple.updates.agent-x7k2q.plist` | Apple label with a random suffix; runs `/Users/Shared/.hidden/agent`; `RunAtLoad` + `KeepAlive` | T1543.001, T1036.005 | missed (trusted `com.apple.*`) |
| 2 | `~/Library/LaunchAgents/com.google.chrome.update.helper.plist` | `/private/tmp/.cupd/chromeupd`, beacons every 600 s | T1543.001 | **found** (the decoy) |
| 3 | `/Library/LaunchDaemons/com.apple.sysmond.plist` | Root daemon running `/Library/Application Support/.sysmond/sysmond` | T1543.004, T1036.005 | missed (folder never read) |
| 4 | `~/.zshrc` | Background `curl … 203.0.113.80 … \| sh` on every interactive shell | T1546.004 | missed |
| 5 | `/private/var/at/tabs/alice` (= `/usr/lib/cron/tabs/alice`) | `@reboot /Users/Shared/.local/bin/syncd` | T1053.003 | missed |
| 6 | BTM login item | `~/Library/Application Support/.sysupdate/SystemUpdate.app`, bundle ID `com.apple.systemupdate`, no developer or Team ID, **unsigned, no quarantine** | T1547.015 | missed |

**The benign look-alikes** (must **not** be flagged): `homebrew.mxcl.postgresql@16` (has `RunAtLoad` **and** `KeepAlive`, unsigned, a normal dev database); `com.apple.oahd` (Rosetta: Apple label and plist outside `/System/Library`, but the program is `/usr/libexec/rosetta/oahd`, an Apple path); the oh-my-zsh install line in `.zshrc` (contains `curl … | sh` but is a **comment**); `brew shellenv`, nvm, `kubectl completion`; the stock periodic script running `find /tmp … -delete` (`/tmp` is an argument, not the program); the Google, Docker and Microsoft helpers.

**The robust version** ([patched/auditor.py](../modules/17-incident-response/labs/macos-persistence-auditor/patched/auditor.py)):

| Code | What it does |
|---|---|
| `APPLE_PREFIXES`, `NOT_APPLE` (lines 45–46) and `is_apple_path()` (84–85) | Apple paths = `/System/`, `/usr/`, `/bin/`, `/sbin/`, `/Library/Apple/`, **but not `/usr/local/`** (outside SIP; Homebrew on Intel and attackers write there) |
| `STAGING` (47) and `path_reasons()` (71–81) | Flags programs in `/tmp`, `/var/tmp`, `/Users/Shared`, `/var/folders` (and `/private` versions), or with any hidden path component |
| `launchd()` (176–187) | User agents, `/Library/LaunchAgents`, `/Library/LaunchDaemons`, agents inside apps; Apple system folders only with `--include-system` |
| `launchd_job()` (189–233) | Parses XML **and** binary plists; resolves `Program`, `ProgramArguments`, `BundleProgram`; looks **through** `/bin/sh -c "…"` and `python3 /path/script.py` to the real payload; **masquerading** = `com.apple.*` label with a program outside Apple paths; flags `DYLD_*` variables; records `RunAtLoad`/`KeepAlive` only as **context** ("triggers") |
| `btm()` (236–279) | Parses the BTM dump; skips "legacy" items whose plist was already audited (one implant, one finding); flags `com.apple.*` identifiers with `(null)` developer and Team ID; adds **quarantine** and **signature** context for apps |
| `text_reasons()` (88–95), used by `cron()`, `periodic()`, `shell_rc()` | Shell-line heuristics (download piped to shell or interpreter, raw IP, base64 decode, `/dev/tcp`, netcat exec, `osascript` password prompt, `DYLD_*`, `alias sudo=`, stripping quarantine); checks paths only in **command position**; comment lines skipped |
| `login_hooks()`, `auth_plugins()` | Legacy LoginHook/LogoutHook; third-party authorization plugins (they run inside the login flow and can see passwords) |

**Steps, in plain words** (full commands in [SOLUTION.md §3](../modules/17-incident-response/labs/macos-persistence-auditor/SOLUTION.md)):
1. Build the fake Mac.
2. Read every plist (with `plistlib` on Linux, `plutil -p` on a Mac) and mark suspicious vs only-looks-suspicious.
3. Read the BTM dump: "legacy agent/daemon" entries are launchd plists BTM also indexes; "app (0x2)" entries are login items. `SystemUpdate` appears **only** here.
4. Run the weak auditor (1 finding) and the grader (5 survive).
5. Run the robust auditor **with `--btm`** (6 findings) and the grader in `--strict` (6/6, zero false positives).
6. Note: **without `--btm`, implant 6 is invisible** (5 findings).

**Real output** (robust auditor, run while writing this sheet; path and technique per finding):
```
private/var/at/tabs/alice | T1053.003 cron
Library/LaunchDaemons/com.apple.sysmond.plist | T1543.004 Launch Daemon + T1036.005 masquerading
Users/alice/Library/LaunchAgents/com.apple.updates.agent-x7k2q.plist | T1543.001 Launch Agent + T1036.005 masquerading
Users/alice/Library/LaunchAgents/com.google.chrome.update.helper.plist | T1543.001 Launch Agent
Users/alice/Library/Application Support/.sysupdate/SystemUpdate.app | T1547.015 Login Items
Users/alice/.zshrc | T1546.004 shell configuration
```
Read the context fields as urgency: `KeepAlive` means launchd restarts the process if you kill it, so you must unload and remove the plist (after collecting it as evidence), not just kill the PID. `domain: system (root)` means the attacker had root.

**What `test.sh` checks** (real run while writing this sheet):
```
== vulnerable auditor ==
implants found: 1/6; findings: 1; false positives: 0
  SURVIVED: T1543.001 Launch Agent + T1036.005 masquerading    Users/alice/Library/LaunchAgents/com.apple.updates.agent-x7k2q.plist
  SURVIVED: T1543.004 Launch Daemon + T1036.005 masquerading   Library/LaunchDaemons/com.apple.sysmond.plist
  SURVIVED: T1546.004 Unix shell configuration modification    Users/alice/.zshrc
  SURVIVED: T1053.003 cron                                     private/var/at/tabs/alice
  SURVIVED: T1547.015 Login Items                              Users/alice/Library/Application Support/.sysupdate/SystemUpdate.app
EXPLOIT SUCCEEDED (attacker persistence survives the audit)
[ok] naive auditor leaves persistence behind
== patched auditor ==
implants found: 6/6; findings: 6; false positives: 0
EXPLOIT FAILED (every persistence mechanism found)
[ok] patched auditor finds everything, no false positives
== patched auditor is read-only ==
[ok] evidence tree unchanged
== patched auditor tolerates a non-Mac root (as on CI) ==
[ok] --root / runs
PASS
```
Four checks: the weak auditor leaves implants; the robust one finds 6/6 with zero noise; it changes **not one byte** of the evidence (SHA-256 of every file before and after); and it doesn't crash on a real `/` (on this Mac it audited the real system read-only).

**Running it on your own Mac (read-only):** `python3 patched/auditor.py --root /` as yourself; add `--btm` with a `sudo sfltool dumpbtm` dump for login items; crontabs need `sudo` (read the script first). Some findings on a healthy Mac are normal (dev tools in `~/.docker`, `~/.local/bin`); treat each as a question and check with `codesign -dv --verbose=4 <program>` and `spctl -a -vv <app>`. **Never disable SIP or Gatekeeper for this lab.**

**What the fix does NOT cover:**
- **Offline signature checks are weak:** in lab mode "signed" means a `_CodeSignature` folder exists, which can be copied. On a live Mac check the **Team ID**: an attacker's own Developer ID signature is also "valid".
- Configuration profiles, browser extensions, dylib hijacking of an already-persistent app, XPC services, Folder Actions, re-opened apps, emond on old releases.
- **Live state:** a job can be loaded and its plist deleted. Compare `launchctl print gui/$(id -u)` and `launchctl print system` with what's on disk.
- **No baseline** (personal Macs don't have a golden image). Fleets do: MDM and EDR inventories, plus stack counting.
- Implants in normal-looking vendor paths with vendor-looking labels would pass the path heuristics; that's where live Team ID checks matter.

**Detection idea:** on macOS 13+, the Endpoint Security event `ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD` fires whenever a launch item or login item is registered (watch it yourself with `sudo eslogger btm_launch_item_add`). Alert when the program is unsigned or ad-hoc signed, lives in a hidden or world-writable path, or has a `com.apple` label without Apple's signature. Also watch writes to `~/.zshrc` / `~/.zshenv` (`.zshenv` runs for **every** zsh, even non-interactive ones).

---

### Project 17: irkit

[project.md](../modules/17-incident-response/project.md). Build **`irkit`**, a laptop toolkit for the first hours of an incident that produces evidence-grade output from images or exported logs.

**Must have:**
1. **`irkit collect`:** a Linux live-response collector (one Python script) capturing `/proc` process info (exe, cmdline, cwd, `LD_*` environment variables, deleted executables), sockets from `/proc/net/*`, users and auth artifacts, and persistence files. Writes a `manifest.json` of SHA-256 hashes and a UTC log of every command run.
2. **`irkit hunt`:** lab 17a's hunter plus PAM, sudoers, UID-0, SUID, kernel module and timer checks, and a `--timeline` mode with **backdating detection** (mtime < ctime − threshold).
3. **`irkit cloudtrail`:** lab 17b's investigation from local files **or** Athena: fixed-point pivoting, data-event exfil scope, denied-action intent, attacker-created principals, a containment checklist.
4. **`irkit timeline`:** merge host artifacts, auth logs and CloudTrail into one UTC timeline (CSV and JSONL), each row tagged with source and confidence.
5. **`irkit case`:** a decision log (`irkit case log "isolated web-03" --by alice`), evidence registration with hashes and custody transfers, and a Markdown report.

**Should have:** Velociraptor or osquery for fleet hunts with stack counting; AWS containment helpers that are **dry-run by default** (revoke sessions, quarantine SG, snapshot to a forensic account); timeline output as OCSF events for Module 16. **Could have:** a Volatility 3 wrapper that diffs `pslist` vs `pidhashtable`; a live tabletop runner.

**Milestones:** week 1 `collect` and `hunt` on a VM you compromise yourself; week 2 `cloudtrail` against a sandbox AWS account using Stratus Red Team (`aws.credential-access.ec2-steal-instance-credentials`, `aws.exfiltration.s3-backdoor-bucket-policy`) to make real trails; week 3 `timeline` and `case` with a mock incident report; week 4 docs, demo, write-up.

**A great version:** reproducible, hash-verified output (re-running gives identical results); the collector never writes to the target except where configured and documents its own footprint; finds attacker-created persistence and recommends revocations in the right order; documents what it **can't** see (rootkits, unlogged data events, other regions).

**Interview pitch:** lead with method ("credential-centric pivoting to a fixed point", "baseline plus heuristics"), show one timeline and the backdated mtime/ctime catch, discuss evidence integrity, and be honest that live response can be lied to (images and memory forensics are the backstops).

---

## 5. Commands to remember

**Where to run:** the forensic and live-response commands are for a **Linux host you're investigating** (or the `lab` VM for practice); the AWS commands for a sandbox account; the lab commands **anywhere with Python 3** (Mac, `lab` VM, container), from the lab folder.

| Command | What it does | Where |
|---|---|---|
| `sha256sum evidence.img` (Mac: `shasum -a 256`) | Hash evidence at acquisition and after analysis | anywhere |
| `mount -o ro,noload,noexec image /mnt/evidence` | Mount an image read-only, without replaying the journal | Linux analysis box |
| `stat <file>` | Show atime / mtime / ctime / birth (spot backdating) | Linux |
| `readlink /proc/<pid>/exe` | The real program behind a process (`(deleted)` = red flag) | Linux host |
| `cp /proc/<pid>/exe /evidence/pid.bin` | Recover a deleted running binary | Linux host |
| `tr '\0' ' ' < /proc/<pid>/cmdline` | A process's full command line | Linux host |
| `cat /proc/<pid>/environ`, `cat /proc/<pid>/maps` | Look for `LD_PRELOAD` and injected `.so` files | Linux host |
| `kill -0 <pid>` | Check a PID exists (cross-view hidden-process check) | Linux host |
| `ss -tunap` | Sockets with owning process | Linux host |
| `cat /proc/net/tcp /proc/net/tcp6` | Raw socket table if `ss` may be hooked | Linux host |
| `ip -s link; ip route; ip neigh; iptables-save; nft list ruleset` | Interfaces, routes, ARP, firewall rules | Linux host |
| `awk -F: '$3==0' /etc/passwd` | Accounts with UID 0 (anything besides root is bad) | Linux host |
| `getent group sudo wheel; ls -la /etc/sudoers.d/` | Who has admin rights | Linux host |
| `last -Faiw; lastb \| head; journalctl -u ssh --since "-7d"` | Login history, failed logins, SSH logs | Linux host |
| `ls -la /root/.bash_history /home/*/.bash_history` | Cleared histories (size 0 or symlink to `/dev/null`) | Linux host |
| `dpkg -S <file>` / `rpm -qf <file>` | Which package owns a file (unowned units are suspicious) | Linux host |
| `dpkg -V` / `rpm -Va` | Verify installed files against package hashes | Linux host |
| `lsmod`; `bpftool prog` | Loaded kernel modules; eBPF programs | Linux host (root) |
| `vol -f web03.lime linux.pslist` / `linux.bash` / `linux.malfind --pid N` | Volatility 3: processes, recovered shell history, injected code | analysis box |
| `log2timeline.py --storage-file case.plaso image.raw` | Build a super-timeline | analysis box |
| `psort.py -o l2tcsv -w timeline.csv case.plaso "date > '…' AND date < '…'"` | Export a filtered timeline | analysis box |
| `aws iam update-access-key --access-key-id AKIA… --status Inactive --user-name U` | Disable (not delete) a user key | AWS sandbox |
| `aws ec2 modify-instance-metadata-options --instance-id i-… --http-tokens required --http-put-response-hop-limit 1` | Require IMDSv2 | AWS sandbox |
| `jq -c '.Records[] \| [.eventTime,.sourceIPAddress,.userIdentity.accessKeyId,.eventName,.errorCode]' *.json` | Skim CloudTrail | anywhere |
| `sudo sfltool dumpbtm` | Dump macOS login items and launch items (BTM) | Mac |
| `plutil -p <file.plist>` | Read a plist | Mac |
| `codesign -dv --verbose=4 <program>`; `spctl -a -vv <app>` | Who signed it (Team ID); Gatekeeper's verdict | Mac |
| `launchctl print gui/$(id -u)`; `launchctl print system` | What launchd has loaded (compare with disk) | Mac |
| `sudo eslogger btm_launch_item_add` | Watch new launch/login items live | Mac (13+) |
| `cd <lab folder> && bash test.sh` | Run one Module 17 lab test | anywhere (Python 3) |
| `bash scripts/test-labs.sh 17` | Run all Module 17 lab tests | Mac or `lab` VM, repo root |

---

## 6. Defense in depth

| Control | Layer | Stops / enables | Does NOT stop |
|---|---|---|---|
| **IR plan + ransomware playbook, exercised quarterly** | Process | Paralysis, missed clocks, the wrong people deciding | Bad execution by untrained people |
| **Incident command + decision log** | People | Chaos, duplicated or conflicting actions | A lack of technical visibility |
| **Out-of-band comms (not federated)** | People / infra | The attacker reading the response | An attacker on personal devices |
| **Org-wide audit logs in a locked account** (Module 16) | Detection / forensics | Evidence loss and log tampering | Activity that isn't logged (data events off) |
| **EDR with isolation and memory capture** | Host | Spread; loss of volatile evidence | Hosts without agents; kernel rootkits that blind the agent |
| **Golden baselines + persistence hunting** (lab 17a) | Host | Missed persistence, so re-entry | In-memory-only implants; cloud-side persistence |
| **Credential-centric cloud investigation** (lab 17b) | Cloud | An under-scoped breach and a wrong notification | Regions or accounts outside the trail |
| **Session revocation + IMDSv2 + source-VPC conditions** | Cloud identity | Reuse of stolen instance credentials | Credentials stolen and used from inside the VPC |
| **Immutable, isolated backups + restore drills** | Recovery | Ransomware destroying your way back | Data-theft extortion (backups don't un-leak data) |
| **Evidence procedures + chain of custody** | Legal | Inadmissible or disputed evidence | Slow collection while evidence decays |
| **Blameless postmortems + tracked actions** | Learning | Repeating the same incident | Action items nobody funds |

---

## 7. Common mistakes

1. **Powering off or reimaging first.** It destroys memory and disk evidence and often misses persistence, so the attacker comes back. Isolate instead.
2. **Whack-a-mole containment.** Rotating one credential at a time while the attacker watches and adapts. Contain fast, eradicate once.
3. **Grepping for the IOC instead of pivoting.** The IP in the alert is a starting point, not the scope (lab 17b: it misses the second key, the second IP and the 912 MB backup).
4. **Ignoring failed calls.** `AccessDenied` events show what the attacker wants next (a backdoor user, cryptomining).
5. **Assuming "persistence = cron"** (lab 17a), and hunting only the places you know, on the live, possibly rootkitted, system.
6. **Discussing the incident where the attacker can read it** after identity is compromised. Move to the out-of-band channel.
7. **Speculating in writing** ("we got hacked because X didn't patch"). It's discoverable, often wrong, and blames people. Write facts.
8. **Starting regulatory clocks too late.** "Awareness" is not "certainty".
9. **Deleting instead of deactivating** keys and users. You lose evidence and the ability to undo.
10. **Restoring onto the compromised network**, or from backups the attacker could reach.
11. **Not snapshotting before termination.** ASG "healing" or a helpful teammate terminates the only evidence.
12. **Never exercising the plan**, so the first test is the real incident.

---

## 8. Interview questions, with short answers

**1. Walk me through the first hour of a suspected breach.**
Confirm it's real (context, related alerts). Declare severity; appoint an IC, a scribe and a decision log. Quick scoping: the same IOC elsewhere, the identity's other activity, lateral movement. Preserve volatile evidence on key hosts (memory, network state) before making changes. Choose the containment strategy: immediate if damage is active, otherwise quiet scoping first. Bring in legal early for privilege and clocks. Set a comms cadence, and move to OOB if identity is compromised. Don't power off, don't speculate in writing, don't rotate credentials piecemeal.

**2. What is the order of volatility and why does it matter?**
RFC 3227: registers/cache → memory → network state → processes → temp filesystems → disk → remote logs → backups. Collect the most volatile first, because your own actions (and time) destroy it. A reboot loses memory: injected code, keys, sockets, fileless malware. Isolation preserves it while stopping the spread.

**3. Containment vs eradication: how do you decide when to act?**
Weigh ongoing damage against how complete your scoping is. Active destruction or regulated-data exfil: contain now and accept the tip-off. A stealthy actor with no active damage: scope quietly, then one coordinated eradication cutover. Piecemeal eradication lets the attacker adapt and re-persist. "Contain fast, eradicate once." The IC decides and logs it.

**4. Explain chain of custody. What goes on the form?**
A documented, unbroken record of who handled each evidence item from acquisition to court, proving it wasn't altered. The form: ID, description, source, collector, UTC time and method of acquisition, cryptographic hash, storage location and access controls, and every transfer (who, when, why). Work on verified copies, mount read-only, re-hash after analysis.

**5. How would you investigate stolen AWS instance-role credentials?**
Find `AssumedRole` sessions whose session name is an instance ID, used from non-AWS IPs without a VPC endpoint (the GuardDuty `InstanceCredentialExfiltration` idea). Pivot keys ↔ IPs to a fixed point, excluding your own CIDRs and VPCE traffic. Include data events and failures. Scope the objects read, with bytes, and denied attempts for intent. Identify the source instance and theft path (SSRF + IMDSv1). Contain: revoke role sessions via `aws:TokenIssueTime`, snapshot and capture memory, enforce IMDSv2, add source-VPC condition keys, fix the SSRF. Check for attacker-created persistence (users, keys, trust policies).

**6. You deleted the attacker's IAM user's access key. Are they out?**
Not necessarily. STS credentials already minted with that key (`GetSessionToken`, `AssumeRole`) stay valid until they expire, so revoke sessions too. Check for other keys, console passwords (`CreateLoginProfile`), new users or roles, modified trust policies, added IdPs and OAuth apps, EC2 user data and Lambda backdoors. And deactivate before deleting, to keep evidence and reversibility.

**7. Name Linux persistence locations you'd check, and how you'd avoid false positives.**
cron (all locations including `cron.d` and the spool), systemd units and timers (system and user), `authorized_keys` for all users including `command=` options, `/etc/ld.so.preload`, shell rc and profile files, rc.local/init.d, PAM modules, sudoers.d, UID-0 accounts, kernel modules/eBPF, udev rules, web shells. Avoid FPs by comparing with a golden-image baseline (hashes, key fingerprints, package ownership via `dpkg -V`/`rpm -Va`) and applying content heuristics only to user-editable files. Fleet stack counting surfaces rare artifacts.

**8. How can a rootkit fool your live response, and how do you counter it?**
A userland rootkit (`ld.so.preload` hooking `readdir`, `open`, etc.) hides files, processes and sockets from dynamically linked tools. A kernel rootkit hides from everything on the host. Counter with statically linked trusted tools, cross-view diffs (`/proc` vs `ps`, `kill -0` brute force), memory forensics (`psscan` vs `pslist`, `check_syscall`), and analysing a disk image on a clean machine. Differences between views are findings.

**9. What is timestomping and how do you detect it on NTFS and ext4?**
Changing file timestamps to blend in (T1070.006). NTFS: `$STANDARD_INFORMATION` is user-settable but `$FILE_NAME` isn't, so `$SI` earlier than `$FN`, or zeroed sub-second values, are indicators; `$UsnJrnl` records the changes. ext4: `touch` can set atime and mtime but the kernel sets ctime, so an old mtime with a ctime inside the incident window means backdating.

**10. What does Volatility do, conceptually?**
It parses a raw memory image using OS symbol tables to rebuild kernel structures: finds the DTB to translate addresses, walks process lists, memory maps, file descriptors and sockets, and scans for structure signatures. Cross-view analysis (list walking vs signature scanning) finds unlinked or hidden objects. Plugins also extract command lines, connections, injected code (`malfind`), modules and bash history from heap memory.

**11. When does the GDPR 72-hour clock start, and what if you don't have all the facts?**
At "awareness": a reasonable degree of certainty that a personal-data breach occurred, not at the end of the investigation. You can notify in phases as information arrives, and you must document breaches even when you don't notify. Individuals must be told without undue delay if there's high risk to them.

**12. Should a company pay a ransom? How would you structure that decision?**
Default no: no guarantee of decryption or deletion, it funds crime, and it marks you as a payer. Any exception is a decision for named executives (CEO with GC and CFO), after sanctions screening (paying a sanctioned group can be illegal), consulting the insurer and counsel, and notifying law enforcement, and only if restore is infeasible within the maximum tolerable downtime. Negotiation goes through a professional; everything is logged. Engineers make sure the decision is never forced, with immutable backups and tested restores.

**13. What makes a postmortem "blameless", and why does it matter for security?**
It focuses on the conditions (systems, incentives, information) that made the failure possible, not individual fault, and assumes people acted reasonably given what they knew. In security, blame makes people hide clicks and mistakes, which lengthens dwell time. Outputs are systemic, owned, tracked action items and new detections.

**14. How do you design a good tabletop exercise?**
Start from objectives. Use a realistic scenario from your threat model. Write a timed inject schedule that forces decisions and raises pressure, with facilitator prompts and expected decisions. Include executive, legal and comms people. Set no-fault rules, add curveballs (the missing IC, the compromised chat), run a hot wash, write an after-action report with owners. Run it quarterly with new injects.

**15. How do you snapshot and isolate an EC2 instance without destroying evidence?**
Tag it, enable termination protection, disable delete-on-termination. Capture memory via SSM first. Snapshot all EBS volumes and copy them to a forensic account. Swap to a quarantine security group, knowing established connections may persist under connection tracking. Revoke or detach the role, and remove it from the ASG and load balancer so it isn't "healed" away. Analyse only copies.

**16. What metrics would you report for an IR program?**
Dwell time, MTTD, MTTA, MTTC, MTTR; % of incidents detected internally vs externally; % with complete timelines; action-item closure rate and age; tabletop frequency and findings closed; detection coverage of the TTPs seen in incidents. Trends matter more than absolute numbers.

---

## 9. If you remember nothing else

1. **The attacker reacts to you.** Scope quietly, then act once and decisively. Exception: active damage (ransomware) means contain now.
2. **Contain fast, eradicate once.** Piecemeal clean-up teaches the attacker which footholds you know about.
3. **Isolate, don't power off.** Memory is the most valuable and most fragile evidence. Collect in order of volatility.
4. **Evidence must be provable:** hash at collection, chain of custody, work on read-only copies.
5. **One IC, a decision log, a fixed update cadence, an out-of-band channel.** Deciding is separate from doing.
6. **Clocks start at awareness, not certainty** (GDPR 72 h, SEC 4 business days, NIS2 24 h). Bring legal in early and write facts, not blame.
7. **In the cloud, pivot on the credential to a fixed point,** keep data events and failed calls, exclude your own network, and remember that deleting a key doesn't kill existing STS sessions. Fix the theft path (IMDSv2, the SSRF) or they steal again.
8. **Persistence is a set of locations.** Enumerate all of them, compare with a golden baseline, compare key fingerprints not comments, and hunt from a clean image because a rootkit can lie.
9. **Labels and comments are attacker-written.** Trust facts they can't cheaply fake: SIP-protected paths, signatures and Team IDs, ctime, `$FN`, fingerprints.
10. **Ransomware: default no-pay, immutable backups restored into a clean environment, identity first,** and monitor for 30 days because re-entry is common.
11. **Blameless postmortems and quarterly tabletops** are how the plan improves; "human error" is never the root cause.
12. **Never hack back.** Act within your authority.
