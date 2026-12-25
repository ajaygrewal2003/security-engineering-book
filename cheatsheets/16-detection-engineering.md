# Module 16 cheat sheet: Detection engineering

> Plain-English notes for [Module 16](../modules/16-detection-engineering/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every important idea, number, field name and lab answer is here, explained simply.
>
> **Spoiler note:** the lab answers (part 4) are written out in full. For the hands-on steps, each lab links to its own `SOLUTION.md` and `exploit/` folder.

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [3.1 Mental model: detection is a data product (README §1)](#31-mental-model-detection-is-a-data-product-readme-1)
   - [3.2 Telemetry sources (§2)](#32-telemetry-sources-readme-2)
   - [3.3 Log schemas: OCSF and ECS (§3)](#33-log-schemas-ocsf-and-ecs-readme-3)
   - [3.4 SIEM architecture and data lakes (§4)](#34-siem-architecture-and-data-lakes-readme-4)
   - [3.5 MITRE ATT&CK and the Pyramid of Pain (§5)](#35-mitre-attck-and-the-pyramid-of-pain-readme-5)
   - [3.6 Detection-as-code with Sigma (§6)](#36-detection-as-code-with-sigma-readme-6)
   - [3.7 Testing detections (§7)](#37-testing-detections-readme-7)
   - [3.8 The detection lifecycle (§8)](#38-the-detection-lifecycle-readme-8)
   - [3.9 Alert quality: precision, recall, fatigue (§9)](#39-alert-quality-precision-recall-fatigue-readme-9)
   - [3.10 Correlation and sequence detections (§10)](#310-correlation-and-sequence-detections-readme-10)
   - [3.11 Anomaly detection and UEBA versus rules (§11)](#311-anomaly-detection-and-ueba-versus-rules-readme-11)
   - [3.12 Threat hunting (§12)](#312-threat-hunting-readme-12)
   - [3.13 SOAR: automation and response (§13)](#313-soar-automation-and-response-readme-13)
   - [3.14 Application-level and AI-level detection (§14)](#314-application-level-and-ai-level-detection-readme-14)
   - [3.15 Further reading, ethics and legal](#315-further-reading-ethics-and-legal)
4. [Labs, with full answers](#4-labs-with-full-answers)
5. [Commands to remember](#5-commands-to-remember)
6. [Defense in depth](#6-defense-in-depth)
7. [Common mistakes](#7-common-mistakes)
8. [Interview questions, with short answers](#8-interview-questions-with-short-answers)
9. [If you remember nothing else](#9-if-you-remember-nothing-else)

---

## 1. What this module is about

Every earlier module was about **prevention**: stopping attacks. But every prevention control has a bypass, a misconfiguration or an unknown bug (a "zero-day") waiting for it. Mature security teams **assume breach**: they assume someone will get in, and they want to *notice* when it happens.

**Detection engineering** is the job of turning raw logs into alerts that:
- **fire** when an attacker is in your systems,
- **stay quiet** when they aren't,
- are **tested** and kept in **version control** (git), like any other code.

To a software engineer this should feel familiar:

| Software idea | Detection equivalent |
|---|---|
| Code | Detection rules |
| An API with a schema | Logs (they have fields and types) |
| A product with users | Alerts (the users are on-call analysts) |
| Bugs | False positives (alerts on harmless activity) and missed attacks |
| Unit tests and CI | Rule fixtures and a CI gate (lab 16c) |

> **The one big idea:** a detection is code with a spec. The spec is "fire on these events, stay silent on those". Every stage between the log source and the alert can lose data **without any error**, so you must test the rules *and* monitor the pipeline that feeds them. The attacker reads your documentation and is actively trying not to be seen.

**Before this module:** Modules 01 (threat modeling), 03 (Linux internals), 09 (authentication/authorization) and 13 (cloud security). You should know what AWS CloudTrail, IAM principals and `sshd` are. Python 3.10+ per the README (the lab SOLUTION files say 3.9+; both work, since the code uses `from __future__ import annotations`). Every lab is standard-library only and offline. Optional stretch tools: `pip install pysigma sigma-cli`, Docker for ELK/OpenSearch or a Splunk free trial, and Zeek.

**After this module you should be able to:**
- Explain the telemetry pipeline (sources → collect → normalise → store → detect → respond) and where each stage silently loses data.
- Pick the right log source for a threat: EDR, auditd, Sysmon, CloudTrail, Kubernetes audit, app logs, Zeek, LLM tool-call logs.
- Map detections to MITRE ATT&CK and judge how long they will last using the Pyramid of Pain.
- Write Sigma-style rules (field modifiers, conditions) plus correlation and sequence rules with join keys and time windows.
- Test detections like code: true-positive and false-positive fixtures, CI gates, backtesting.
- Measure quality with precision, recall and alert volume, and reason about alert fatigue with numbers.
- Run the detection lifecycle: hypothesis → data → rule → test → deploy → tune → retire.
- Choose between rules, anomaly detection and UEBA.
- Detect application abuse and prompt-injected AI agents from tool-call audit logs.

---

## 2. Key terms

| Term | Plain meaning |
|---|---|
| **Telemetry** | The raw records systems produce about what happened: logs, events, flow records. |
| **Log source** | One producer of telemetry, e.g. CloudTrail, auditd, sshd's `auth.log`. |
| **Event** | One record, e.g. "user bob logged in at 09:00 from 1.2.3.4". |
| **Field** | One named value inside an event, e.g. `eventName` or `sourceIPAddress`. Nested fields use dots: `userIdentity.arn`. |
| **Detection / rule** | Logic that looks at events and decides whether to raise an alert. |
| **Alert** | The output of a rule firing: a message to a human or an automated system. |
| **SIEM** | Security Information and Event Management: the central system that stores security logs and runs rules over them (Splunk, Elastic, Microsoft Sentinel, Google Chronicle). |
| **Data lake** | Cheap long-term storage for logs (S3 + Parquet files, Snowflake) that you query when needed. |
| **Hot / cold storage** | Hot = fast, expensive, recent (the SIEM, 7–90 days). Cold = slow, cheap, long (the data lake, 1–7 years). |
| **Normalisation** | Converting every source's events into one common format (schema) so one rule covers all of them. |
| **Schema** | The agreed list of field names and meanings. **OCSF** and **ECS** are the two common security schemas. |
| **Sigma** | A vendor-neutral YAML format for writing detection rules. A tool (pySigma) converts it into each SIEM's query language. |
| **Selection** | In Sigma, a named group of field conditions, e.g. "eventName is ConsoleLogin AND MFAUsed is No". |
| **Modifier** | A word after a pipe in a Sigma field name that changes how it matches: `eventName\|contains`, `path\|endswith`. |
| **Condition** | The Sigma line that combines selections with `and`, `or`, `not`. |
| **Correlation / sequence rule** | A rule over **several** events: "A then B for the same user within 1 hour". |
| **Join key** | The field that ties events in a correlation together (same user, same IP, same session). |
| **Time window** | How far apart events may be and still count together. **Tumbling** = fixed buckets (each calendar minute). **Sliding** = "the last W seconds", measured at every event. |
| **Threshold** | The count that must be reached to fire ("8 failures"). |
| **TP / FP / FN / TN** | True positive (real attack, alert fired), false positive (harmless, alert fired), false negative (real attack, no alert: a **miss**), true negative (harmless, no alert). |
| **Precision** | Of the alerts that fired, the share that were real: TP / (TP + FP). |
| **Recall** | Of the real attacks, the share that alerted: TP / (TP + FN). |
| **Base rate** | How common the bad thing is. In security it's tiny (around 1 bad event in a million), which makes false positives dominate. |
| **Alert fatigue** | Analysts get so many false alarms that they stop looking carefully, and miss the real one. |
| **Fixture** | A saved example event used in a test: a TP fixture must fire, an FP fixture must not. |
| **Backtest** | Running a rule over past real data (7–30 days) to see how many alerts it would have produced. |
| **Canary (detection canary)** | A fake, harmless "attack" event injected on purpose into the live pipeline to check that the alert still appears end to end. |
| **Shadow mode** | A new rule runs and records alerts to a review queue, but doesn't page anyone yet. |
| **Runbook** | Written steps for the person handling an alert: what to check, how to contain, who to call. |
| **Triage** | Deciding quickly whether an alert is real (TP) or not (FP), and what to do next. |
| **EDR** | Endpoint Detection and Response: an agent on each computer that records process starts, file writes, network connections (CrowdStrike, Defender, SentinelOne). |
| **Sysmon** | A free Microsoft tool that logs detailed Windows activity as numbered events (EID = event ID). |
| **auditd** | The Linux kernel's audit system. Logs system calls that match rules you write. |
| **auid** | The audit "login user ID": set when a human logs in and kept even after `su`/`sudo`. Shows who really did something. |
| **CloudTrail** | AWS's log of API calls ("who called which AWS API, from where, with what result"). |
| **Management vs data events** | CloudTrail management events = control actions (create user, start instance). Data events = touching data (reading an S3 object). Data events are **off by default**. |
| **Kubernetes audit log** | The Kubernetes API server's record of every API request. |
| **Zeek** | A network monitor that turns traffic into readable logs (connections, DNS, HTTP, TLS). |
| **VPC Flow Logs** | AWS network logs: source, destination, port, bytes, accepted or rejected, per network interface. |
| **IMDS** | The cloud Instance Metadata Service at `169.254.169.254`, which hands a server its cloud credentials. |
| **ARN** | Amazon Resource Name: AWS's unique ID string, e.g. `arn:aws:iam::111122223333:user/bob`. |
| **Principal** | The identity making a request (a user, a role, a service). |
| **Access key** | A long-lived AWS credential (ID starts `AKIA…`; temporary session keys start `ASIA…`). |
| **MITRE ATT&CK** | A public catalogue of attacker behaviour: tactics (goals), techniques (methods) with IDs like `T1078`. |
| **MITRE ATLAS** | The same idea for attacks on AI/ML systems (IDs like `AML.T0051`, LLM prompt injection). |
| **TTP** | Tactics, Techniques and Procedures: *how* an attacker behaves. |
| **IOC** | Indicator of Compromise: a specific clue such as a file hash, IP address or domain name. |
| **Pyramid of Pain** | A ranking of indicators by how painful they are for the attacker to change: hashes (trivial) at the bottom, TTPs (hard) at the top. |
| **UEBA** | User and Entity Behaviour Analytics: learning what's normal for each user or machine, and flagging unusual behaviour. |
| **First-seen detection** | "This user has never done this before": a lookup table, not machine learning. |
| **Risk-based alerting (RBA)** | Weak signals add points to a user's or host's risk score; you alert only when the total crosses a threshold. |
| **Threat hunting** | Proactively searching for attackers your alerts missed, starting from a hypothesis. |
| **Stack counting** | Counting how often each value appears across the fleet and looking at the rare ones. |
| **SOAR** | Security Orchestration, Automation and Response: tools that run runbooks as code (enrich, decide, act). |
| **MTTR / MTTD** | Mean time to respond / to detect. |
| **Dwell time** | How long an attacker stays in a network before being found. |
| **Ingest lag** | Delay between an event happening and it arriving in the SIEM. |
| **Last known good** | The previous rule version that is known to work. A safe CI keeps it deployed when a new change fails tests. |
| **Prompt injection** | Text hidden in content an AI reads (an email, a web page) that hijacks the AI's instructions (Modules 20–21). |
| **Tool call** | An AI agent invoking a function such as `read_file` or `http_get`. For agents it's the security-relevant event, like `execve` for programs. |
| **Living off the land** | An attacker using the victim's own normal tools at normal times, so nothing looks unusual. |
| **Purple teaming** | Attackers (red) and defenders (blue) working together to test and improve detections (Module 18). |

---

## 3. Topic by topic

### 3.1 Mental model: detection is a data product (README §1)

**One-line idea:** detection uses the same machinery as normal monitoring (logs, metrics, dashboards), but the thing you watch is **trying not to be seen**.

**Analogy:** a smoke alarm (normal monitoring) vs a guard looking for a burglar who knows where the cameras are.

**How security detection differs from normal site-reliability (SRE) alerting:**

| | SRE alerting | Security detection |
|---|---|---|
| What causes failure | Accidents | An intelligent attacker |
| How loud the signal is | Usually loud (error rate jumps) | Deliberately quiet |
| How common incidents are | Fairly common | Tiny: about 1 bad event in 1,000,000 (10^6) |
| Cost of a miss (false negative) | A slow page | A breach nobody sees |
| A schema change causes | A broken dashboard (you notice) | A silent blind spot (you don't) |

**The pipeline the whole module hangs on.** Data flows left to right through six stages. Each stage can lose data **without raising an error**:

| Stage | What happens | Examples | How it silently loses data |
|---|---|---|---|
| 1. **Sources** | Systems produce events | Host: EDR, Sysmon, auditd. Control plane: CloudTrail, k8s audit. App: app and auth logs. Network: Zeek, VPC flow, DNS. AI: LLM gateway tool calls | Coverage gaps: APIs that aren't logged, agents that are disabled |
| 2. **Collect** | Ship events to a central place | Agents, syslog, S3/SQS, Kafka, OpenTelemetry (OTel) | Dropped events, backpressure (the shipper can't keep up), clock skew |
| 3. **Normalise** | Parse and map to a schema; enrich | Map to OCSF or ECS; add geo, asset, user info | Parse errors, schema drift, wrong timezone |
| 4. **Store** | Keep the events | SIEM hot tier; data lake cold tier | Retention too short, sampling to save money |
| 5. **Detect** | Run rules | Rules, correlations, anomaly detection, hunting | False positives and false negatives (this module) |
| 6. **Respond** | Handle alerts | Triage, SOAR, case management, incident response (Module 17) | Alert fatigue, slow response (MTTR) |

Labs 16a and 16b are both, at heart, about the **normalise** stage: two pipelines writing the same fact differently (16a), and a parser that silently drops lines it can't read (16b).

> **Interview tip: "How would you detect X?"** Walk the pipeline left to right:
> 1. Which source records X?
> 2. Is that source enabled and collected?
> 3. Which fields identify X?
> 4. What normal behaviour looks like X (your false positives)?
> 5. How do you test the rule?
> 6. Who responds, and with what context?
>
> That structure alone puts you ahead of most candidates.

---

### 3.2 Telemetry sources (README §2)

#### What each source sees (§2.1)

**One-line idea:** each source sits at a different layer and records a different *kind* of truth. None sees everything.

**Analogy:** a building has door badge logs, hallway cameras and a visitor book. Each catches different things; a burglar who climbs in a window shows up on only one of them.

| Source | Layer | Records | Key fields | Blind to |
|---|---|---|---|---|
| **EDR** (CrowdStrike, Defender, SentinelOne, osquery-based) | Kernel / host | Process start/exit, file writes, network connects, modules loaded, often with the parent process chain | `process.pid`, `process.parent`, `command_line`, `hash`, `user` | Hosts without an agent; contents of encrypted traffic |
| **Sysmon** (Windows) | Kernel (ETW + a driver) | EID **1** process create, **3** network connection, **7** image (DLL) load, **8** CreateRemoteThread, **10** ProcessAccess (key for LSASS credential theft), **11** file create, **13** registry, **22** DNS query | `Image`, `CommandLine`, `ParentImage`, `Hashes`, `TargetImage`, `GrantedAccess` | Everything its config XML doesn't ask for. The default config is nearly useless |
| **auditd** (Linux) | Kernel audit subsystem | System calls that match your rules (`execve`, `connect`, `open` on watched paths), with `auid` | `type=SYSCALL`, `syscall=59` (execve on 64-bit x86), `exe`, `auid`, `uid`, `key` | Anything you didn't write a rule for. Broad rules = huge volume |
| **CloudTrail** (AWS) | Cloud control plane | Every management API call; optional data events (S3 object reads, Lambda invokes) | `eventName`, `eventSource`, `userIdentity`, `sourceIPAddress`, `requestParameters`, `errorCode` | **Data events are off by default** (S3 GetObject!); activity inside an instance; arrives about 5–15 minutes late |
| **Kubernetes audit** | k8s API server | Every API request, at a level you choose: `Metadata`, `Request` or `RequestResponse` | `verb`, `objectRef.resource`, `user.username`, `sourceIPs`, `requestObject` | What was typed inside `kubectl exec`; system calls inside containers; direct calls to the kubelet |
| **App logs** | Application | Business events: login, password reset, role change, export, payment | Whatever developers wrote, often unstructured | Everything developers didn't log; often missing user, session or IP |
| **Zeek / NSM** (network security monitoring) | Network | Connections, DNS, HTTP, TLS (SNI, JA3/JA4 fingerprints), files, certificates | `conn.log` `uid`, `id.orig_h` (client IP), `id.resp_p` (server port), `duration`, `orig_bytes` | Encrypted payloads; internal traffic you don't tap; cloud-native service traffic |
| **VPC Flow Logs** | Network (cloud) | 5-tuple (src/dst IP, src/dst port, protocol) + bytes + accept/reject per interface | `srcaddr`, `dstaddr`, `dstport`, `action`, `bytes` | DNS sent to AmazonProvidedDNS (use Route 53 Resolver query logs instead); payloads |
| **LLM gateway / tool-call audit** | AI app | Prompts, completions, tool calls with arguments, policy decisions | `agent.id`, `session`, `tool.name`, `tool.arguments`, `decision` | The model's "reasoning"; what tools do outside the gateway |

#### How sources break (§2.2)

| Failure | What it looks like | Fix |
|---|---|---|
| **Not enabled** | CloudTrail S3 data events off, k8s audit off (common on self-managed clusters), Sysmon not deployed, auditd with no rules | Keep an inventory; prove coverage with canaries. Coverage you *assume* but don't have is the most common real gap |
| **Not collected** | Agent installed but crashed; forwarder backed up; log-shipping Lambda throttled | Monitor **event volume per source per host** (§9.4) |
| **Truncated** | Windows command lines over 8 KB cut off; some UDP syslog relays limit messages to 1 KB; k8s audit at `Metadata` level drops the request body | Know your limits; use larger transports; choose audit levels deliberately |
| **Attacker-controlled** | Attacker clears logs (`wevtutil cl` on Windows, `history -c` in bash, CloudTrail `StopLogging` or `DeleteTrail`), tampers with agents, or uses an unlogged path (in-memory execution, cloud APIs CloudTrail doesn't cover) | Ship logs off the box quickly to a place the attacker can't reach; alert on tampering |
| **Spoofable fields** | `userAgent`, `X-Forwarded-For`, process names (`cp /bin/bash /tmp/sshd` makes bash look like sshd), Kerberos ticket fields | **Never key a high-confidence rule on attacker-controlled strings alone** |

#### One attack, four vantage points (§2.3)

The attack: an attacker gets a shell inside a container and reads the server's cloud credentials from IMDS (`169.254.169.254`).

| Source | What it sees |
|---|---|
| EDR / auditd on the node | `execve` of `curl http://169.254.169.254/latest/meta-data/iam/...` with `auid=4294967295` (that number means "unset": no human login, so it came from a service, which is suspicious) |
| Zeek / flow logs | `10.0.3.14 → 169.254.169.254:80`, **often not visible** at all, because link-local traffic never leaves the host |
| Kubernetes audit | **Nothing.** No call to the Kubernetes API was made |
| CloudTrail (later) | The node's role (`AssumedRole/node-role/i-0abc...`) calls `s3:ListBuckets` from `203.0.113.9`, **which is not an AWS IP** |

**The best detection is the last one:** "instance-role credentials used from outside the instance's network". This is the logic of AWS GuardDuty's `InstanceCredentialExfiltration` finding. It survives the attacker changing tools (curl, Python, anything), because it keys on **what the credential is and where it's used**, not on how it was stolen. That is the Pyramid of Pain idea (§5).

> **In production: build a data source inventory.** A table of: source → owner → enabled? → collected? → retention → fields → which ATT&CK "data components" it covers. MITRE lists the data components each technique needs, so you can work out which techniques you could *even in theory* detect with what you collect.

#### Configuring the high-value sources (§2.4)

**auditd rules** (file `/etc/audit/rules.d/50-detect.rules`):

| Rule | What it does |
|---|---|
| `-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=unset -k exec` | Log every program started by a logged-in human (auid ≥ 1000 and set). The backbone of Linux process telemetry |
| `-w /etc/cron.d/ -p wa -k persist_cron` | Watch cron jobs for writes or attribute changes (`wa`). A persistence spot (lab 17a) |
| `-w /etc/systemd/system/ -p wa -k persist_systemd` | Watch systemd service files |
| `-w /etc/ld.so.preload -p wa -k persist_preload` | Watch the library-preload file (a rootkit trick) |
| `-w /root/.ssh/authorized_keys -p wa -k persist_sshkeys` | Watch root's SSH keys |
| `-w /etc/shadow -p r -k cred_read` | Log every **read** of the password hash file |
| `-e 2` | Make the rules **immutable until reboot**. An attacker with root must reboot to change them, which is noisy |

`-k` attaches a search key (a label) to matching events. `auid` is set at login by `pam_loginuid` and **survives `su` and `sudo`**, so `sudo -i; rm -rf` is attributed to the human who logged in.

**Sysmon:** start from a community config (SwiftOnSecurity, or olafhartong's sysmon-modular) and **test** that EID 10 (ProcessAccess) on `lsass.exe` is captured with `GrantedAccess`. That's the core signal for credential dumping (tools like Mimikatz read LSASS memory).

**Kubernetes audit policy** (rules are checked top to bottom; first match wins):

| Rule | Level | Why |
|---|---|---|
| `pods/exec`, `pods/attach`, `pods/portforward` | `RequestResponse` | Record who exec'd into what |
| `secrets`, `configmaps` | `Metadata` | Record that they were touched, but **never log the secret values** |
| `rbac.authorization.k8s.io` (all RBAC objects) | `RequestResponse` | RBAC changes are privilege escalation |
| user `system:kube-proxy` | `None` | Drop this very noisy, low-value stream |
| everything else | `Metadata` | A baseline |

`omitStages: ["RequestReceived"]` skips logging a request twice (once on arrival, once on completion).

**CloudTrail:** an **organization trail** (covers every account), **all regions**, **log-file validation** on (detects tampering with delivered files), delivered to a **separate log-archive account** with **S3 Object Lock** (files can't be deleted for a set time), plus data events for sensitive buckets and Lambda. Then an attacker with admin in a workload account **can't** `StopLogging` the org trail or delete its files.

**What this doesn't cover:** activity CloudTrail doesn't log at all; data events you didn't enable; anything on a host without an agent.

---

### 3.3 Log schemas: OCSF and ECS (README §3)

#### Why schemas matter (§3.1)

**One-line idea:** without a common schema, every rule has to know every source's quirks. **Normalise once when data arrives, then write rules against meaning.**

**Analogy:** five countries write dates five ways. Agree on one format at the border, and nobody inside has to think about it again.

The same "client IP" has five names across sources: `src_ip`, `sourceIPAddress` (CloudTrail), `id.orig_h` (Zeek), `client.ip`, `c-ip` (IIS). Without a schema you write five rules for one idea, and each new source is silently not covered.

The same login from three sources (raw CloudTrail `ConsoleLogin`, a raw sshd `Accepted password for bob from 1.2.3.4 port 22` line, a raw Okta `user.session.start` event) normalises to:

| OCSF | ECS |
|---|---|
| Authentication class, `class_uid 3002` | `event.category=authentication` |
| `activity_id=1` (Logon) | |
| `status_id=1` (Success) | `event.outcome=success` |
| `src_endpoint.ip=1.2.3.4` | `source.ip=1.2.3.4` |
| `user.name=bob`, `is_mfa=false` | `user.name=bob` (custom: `mfa.used=false`) |

#### OCSF vs ECS (§3.2)

| | **OCSF** (Open Cybersecurity Schema Framework) | **ECS** (Elastic Common Schema; merging into OpenTelemetry semantic conventions) |
|---|---|---|
| Model | **Event classes** (`class_uid`) in categories: System Activity **1xxx**, Findings **2xxx**, IAM **3xxx**, Network **4xxx**, Discovery **5xxx**, Application **6xxx** | Mostly flat **field sets** (`source.*`, `process.*`, `user.*`) plus `event.kind`/`category`/`type`/`outcome` |
| Enum values | Numbers (`activity_id`, `status_id`, `severity_id`) with text captions | Keyword strings (`event.outcome: success`) |
| Used by | AWS Security Lake, Splunk, many vendors | Elastic, the OpenTelemetry world |
| Strength | Precise meaning per class; profiles (cloud, container) | Simple, easy to adopt bit by bit |

Two class numbers worth remembering: **Authentication = 3002**, **API Activity = 6003**.

**Practical guidance:**
1. Pick one schema.
2. Write the mapping **as code with tests** (the same fixture approach as lab 16c).
3. Keep the **raw** event next to the normalised one (`raw` / `unmapped` fields) for forensics.

#### How normalisation breaks (§3.3, lab 16a)

Two pipelines render the same CloudTrail event differently:

| Field | Pipeline A (native CloudTrail) | Pipeline B (legacy syslog forwarder) | What changed |
|---|---|---|---|
| `eventName` | `ConsoleLogin` | `consolelogin` | lower-cased |
| `arn` | `...:user/dev+ops` | `...:user/dev%2Bops` | URL-encoded (`%2B` = `+`) |
| `MFAUsed` | `No` | `NO` | upper-cased |

A rule written against A's spelling doesn't see B. Worse, a **correlation** across both never joins, because the keys differ.

**The fix is layered:**
- Normalise in the pipeline: canonical case, decode once, a typed schema.
- **And** write rules defensively: compare case-insensitively (Sigma's default, for exactly this reason).

> **Pitfall: timezones.** A BSD syslog line has **no year and no timezone**. CloudTrail is UTC. App logs are often in server-local time. A 10-minute correlation window across sources whose clocks disagree by an hour finds nothing.
> - Store `@timestamp` (when it happened) in **UTC**.
> - Keep `event.ingested` (when it arrived) separately.
> - The difference between them is your **pipeline latency**. Alert on it.

---

### 3.4 SIEM architecture and data lakes (README §4)

#### How it works (§4.1)

The flow, step by step:
1. **Sources** send events into a stream: Kafka, Kinesis, or an OpenTelemetry collector.
2. A **stream processor** parses, maps to OCSF, enriches, de-duplicates, routes, and redacts personal data (PII).
3. Events go **two ways**:
   - **Hot:** the SIEM index (Splunk, Elastic, Sentinel, Chronicle), kept **7–90 days**. Scheduled and streaming rules run here.
   - **Cold:** the data lake (S3/GCS with Parquet or Iceberg files), kept **1–7 years**, queried with Athena, Trino, Snowflake or BigQuery. Used for hunting, backtests and incident lookback.
4. Rules fire **alerts** → **SOAR** → a **case**.
5. All rules live in a **detections-as-code git repo** that controls what's deployed.

Three ways to run detections:

| Kind | How | Latency | Watch out for |
|---|---|---|---|
| **Streaming** | Evaluate each event (or a small window of state) as it arrives: Flink, Kafka Streams, Panther, Elastic EQL engine, Splunk real-time searches | Seconds | Joins over long windows need a state store |
| **Scheduled** | Run a query every N minutes over the last N (+ lag) minutes. Normal in Splunk/Sentinel | Minutes | **If the window doesn't allow for ingest lag, late events are never checked.** Query `[now − interval − max_lag, now − max_lag]`, or key on ingest time |
| **Data lake** | Cheap columnar storage with long retention (Security Lake, Snowflake, Databricks) | Minutes to hours | Used for hunting, backtesting months of data, incident lookback |

Moving storage out of the SIEM (which charges per GB) into a cheap lake is the **main economic driver** of modern architectures.

#### How it breaks (§4.2)

| Failure | How it happens | Effect |
|---|---|---|
| **Cost-driven filtering** | "Drop DNS logs, they're 40 % of volume" | Exfiltration over DNS and C2 (command-and-control) beaconing become invisible |
| **Index-time parsing bug** | A field is extracted wrongly after an agent upgrade | Rules silently stop matching; no error anywhere |
| **Ingest lag > schedule overlap** | A batch arrives 20 min late; the query looks back 15 | Those events are never evaluated |
| **Retention shorter than dwell time** | Attacker inside for 200 days; SIEM keeps 90 | Incident responders can't find how they got in |
| **Single-tenant log admin** | SOC admins can delete indices | An insider or compromised admin erases the evidence |

#### Mitigations (§4.3)

- **Immutable cold copies** (S3 Object Lock).
- **Per-source volume monitors** and **parse-error metrics**.
- **Ingest-lag SLOs** (service-level objectives: "99 % of events arrive within N minutes").
- A **detection canary**: emit a synthetic "attack" log every **5 minutes** from every source class, and alert if its detection doesn't fire. It's the security version of a synthetic health check.

**What these don't cover:** a pipeline that works perfectly but carries rules that are logically wrong. That's what testing (§7) is for.

---

### 3.5 MITRE ATT&CK and the Pyramid of Pain (README §5)

#### ATT&CK (§5.1)

**One-line idea:** a shared catalogue of what attackers do, so you can name, tag and count your coverage.

**Analogy:** a medical coding system. Every disease has a code, so hospitals can compare what they treat.

**The hierarchy:**

| Level | Meaning | Example |
|---|---|---|
| **Tactic** | The *why*: the attacker's goal at that stage | Initial Access, Persistence |
| **Technique** | The *how* | **T1078** Valid Accounts |
| **Sub-technique** | A more specific how | **T1078.004** Valid Accounts: Cloud Accounts |
| **Procedure** | What a specific group actually did | "Group X used stolen console passwords" |

The **12 tactics** listed in the README, in order: Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Discovery, Lateral Movement, Collection, Command and Control, Exfiltration, Impact. (The full Enterprise matrix also has Reconnaissance and Resource Development at the start.)

Matrices: **Enterprise** (Windows, Linux, macOS, Cloud, Containers), **Mobile**, **ICS** (industrial control systems). **MITRE ATLAS** is the sibling for attacks on ML/AI, e.g. **AML.T0051** LLM Prompt Injection.

IDs used in this module:

| ID | Name | Where |
|---|---|---|
| T1078 / T1078.004 | Valid Accounts / Cloud Accounts | Lab 16a, lab 16b |
| T1098.001 | Account Manipulation: Additional Cloud Credentials | Lab 16a (new access key) |
| T1110.001 | Brute Force: Password Guessing | Lab 16b |
| T1552.001 | Unsecured Credentials: Credentials in Files | Lab 16c |
| T1567 | Exfiltration Over Web Service | §14.2 |
| T1048 | Exfiltration Over Alternative Protocol | §14.2 |
| AML.T0051 / .001 | LLM Prompt Injection / indirect | Lab 16c, §14.2 |
| AML.T0057 | LLM Data Leakage | §14.2 |

**Three uses for a detection engineer:**
1. **Shared vocabulary.** Tag every rule (e.g. `attack.t1098.001`) so coverage can be computed.
2. **Coverage mapping.** Which techniques relevant to *your* threat model have zero, one, or *tested* detections? Visualise with DeTT&CT and ATT&CK Navigator layers.
3. **Data source planning.** Each technique lists the data components needed to see it.

> **Pitfall: "We cover 80 % of ATT&CK" is a vanity metric.** One weak rule per technique isn't coverage. Coverage means **a tested detection that fires on realistic procedures for that technique in your environment**. Weight it by your threat model, not by the size of the matrix.

#### The Pyramid of Pain (§5.2, David Bianco, 2013)

**One-line idea:** some clues are trivial for the attacker to change; others force them to change how they work. Spend your effort on the hard ones.

**Analogy:** catching a burglar by the colour of his car (he'll borrow another) vs by the way he picks locks (he'd have to learn a new skill).

From bottom (trivial to change) to top (hard to change):

| Level | Example | Attacker's cost to change |
|---|---|---|
| **Hash values** | sha256 of the dropper | Trivial: recompile |
| **IP addresses** | `203.0.113.9` | Easy: new server |
| **Domain names** | `evil-c2.example` | Easy: register a new one |
| **Network/host artifacts** | Named pipe `\\.\pipe\msagent_*`, user-agent strings | Annoying |
| **Tools** | "A Mimikatz-like LSASS access pattern" | Challenging: new tooling |
| **TTPs** (top) | "Credential used from outside its network" | Tough: change behaviour |

| Bottom of the pyramid (IOCs) | Top of the pyramid (TTPs) |
|---|---|
| Cheap to write | Expensive to write |
| Near-zero false positives | Noisier |
| Expires the moment the attacker recompiles or rotates infrastructure | Durable |

**What a healthy program does:** automated IOC matching from threat intel feeds **and** behavioural detections. **Your engineering time goes to the top of the pyramid.**

---

### 3.6 Detection-as-code with Sigma (README §6)

#### How Sigma works (§6.1)

**One-line idea:** write a rule once in neutral YAML; a "backend" (pySigma) compiles it to each SIEM's language: Splunk SPL, Elastic KQL/EQL/ES|QL, Sentinel KQL, and so on.

**Analogy:** a recipe written in metric units that any kitchen can convert to its own measuring cups.

The README's example rule, explained line by line:

```yaml
title: Console Login Without MFA
id: 9b1c4c1e-...            # stable UUID, never reused
status: stable              # experimental | test | stable | deprecated
level: medium               # informational | low | medium | high | critical
tags: [attack.initial_access, attack.t1078.004]
logsource: {product: aws, service: cloudtrail}
detection:
  selection:
    eventSource: signin.amazonaws.com
    eventName: ConsoleLogin
    additionalEventData.MFAUsed: 'No'
    responseElements.ConsoleLogin: Success
  filter_breakglass:
    userIdentity.arn|endswith: ':user/breakglass'
  condition: selection and not filter_breakglass
falsepositives: [Break-glass accounts]
```

| Part | Meaning |
|---|---|
| `id` | A stable UUID that is never reused, so history and metrics follow the rule |
| `status` | Maturity: `experimental` → `test` → `stable` → `deprecated` |
| `level` | Severity: `informational`, `low`, `medium`, `high`, `critical` |
| `tags` | ATT&CK tactic and technique |
| `logsource` | Which logs the rule applies to |
| `selection` | All four fields must match (a map = AND) |
| `filter_breakglass` | The emergency "break-glass" admin account, excluded |
| `condition` | `selection and not filter_breakglass` |
| `falsepositives` | Known harmless causes, written down for the analyst |

**Semantics you must know** (lab 16a's engine implements them):

| Construct | Meaning |
|---|---|
| A map under a selection | **AND** of all key/value pairs |
| A list of values for one key | **OR** (any value matches), unless `\|all` |
| A list of maps | OR of the maps |
| `field\|contains` / `startswith` / `endswith` | Substring matches. A `*` wildcard in a plain value means the same |
| `field\|re` | Regular expression. **Anchoring is your job** (it matches anywhere unless you add `^`/`$`) |
| `\|cidr`, `\|base64offset`, `\|windash`, `\|exists` | Special modifiers: IP range; all three base64 alignments; `-` vs `/` flag spellings; field present |
| `field: null` | Field is absent or empty |
| String comparison | **Case-insensitive by default.** `\|cased` opts in to exact case |
| `condition` | Boolean over selection names: `and`, `or`, `not`, `1 of selection_*`, `all of them` |

> **Note:** in the real Sigma specification, plain string matches are case-insensitive by default, but **`|re` regular expressions are case-sensitive** unless you add the `i` sub-modifier (`|re|i`). The lab engine makes `|re` case-insensitive by default too. Remember the difference when you write real Sigma regexes.

**Sigma 2.0 correlation rules** reference other rules by name, group by fields, and use a timespan. Four types:
- `event_count`: count of events ≥ N (lab 16b's threshold).
- `value_count`: count of **distinct** values ≥ N (password spraying: many users from one IP).
- `temporal`: several rules all fire within the window, any order.
- `temporal_ordered`: they fire in a set order (lab 16a's sequence).

#### The engine, mechanically (§6.2)

Lab 16a's engine is at `vulnerable/engine.py` and `patched/engine.py` (the two are byte-identical; only the rules differ). Lab 16c ships a byte-identical copy as `minisigma/engine.py`. It is about 400 lines (398).

Its core is three pieces:

**1. `match_value` (compare one log value to one rule value):**
1. Pick the operator from the modifiers (`contains`, `startswith`, `endswith`, `re`, `exists`); default is `equals`.
2. `rule value null` → matches only if the field is missing or null.
3. Apply transforms to **both** the log value and the rule value, in order: `urldecode` (decode repeatedly, up to 3 rounds, until nothing changes), `lower`, `strip` (trim spaces). (In the real code, the rule value is *not* transformed when the operator is `re`.)
4. For `re`: `re.search`, case-insensitive unless `cased`.
5. Otherwise, unless `cased`, compare `casefold()`ed (Unicode-aware lower-case) strings.

**2. `match_selection` (map = AND, list = OR):** for each field spec like `a.b|contains|all`, split off the modifiers, look up the dotted field, test every listed value; with `|all` every value must hit, otherwise any one. If any field fails, the selection fails.

**3. The condition parser.** A small recursive-descent parser turns the condition text into a tree:
- `expr := term (or term)*`
- `term := factor (and factor)*`
- `factor := not factor | (expr) | 1 of pattern | all of pattern | NAME`

That gives precedence `not` > `and` > `or`, like real Sigma.

**The sequence evaluator** (for "A then B"):
1. Sort all events by time.
2. For each event, compute the join key: `key = canon(event[by])` (with modifiers, e.g. `userIdentity.arn|urldecode|strip|lower`).
3. Look at the open "partial matches" stored under that key. Drop any older than `within_seconds`.
4. If the event matches the next step of a partial, advance it. If that was the last step, **emit an alert**.
5. If the event matches step 1, open a new partial.

This is a tiny version of Splunk's `transaction`, Elastic EQL's `sequence by user.name with maxspan=1h [...] [...]`, and Sigma's `temporal_ordered`.

**Memory cost** is the number of open partials. A streaming engine must cap it (by the window and a per-key limit), **or an attacker can flood step-1 events to exhaust memory** (a denial of service on your detection pipeline).

#### How rules break: the evasion catalogue (§6.3)

| Weakness | Example rule | How the attacker (or pipeline) evades | Fix |
|---|---|---|---|
| **Exact case** | `eventName\|cased: ConsoleLogin` | The pipeline lower-cases it | Case-insensitive default; normalise at ingest |
| **No decoding** | match `ConsoleLogin` | `Console%4Cogin` (`%4C` = `L`) | `urldecode` to a fixed point; decode at ingest |
| **Raw join key** | `by: userIdentity.arn` | `%2B` vs `+` | Canonicalise the key |
| **`endswith` on a mid-string token** | `CommandLine\|endswith: '.env'` | `cat .env \| base64` (path no longer at the end) | `contains`, or an anchored regex |
| **Process name match** | `Image\|endswith: '\\mimikatz.exe'` | Rename the binary | Match behaviour (`GrantedAccess` to LSASS), `OriginalFileName`, or hash |
| **Flag spelling** | `-enc` | `-EncodedCommand`, `/enc`, `-e^nc` (cmd escape), Unicode dashes | `\|windash`, regex on a normalised command line |
| **Field missing** | `ParentImage: ...` | The source doesn't fill that field | Require the field to exist; alert on its absence |
| **Fixed time buckets** | 5 per calendar minute | 3 per minute, forever | Sliding windows (lab 16b) |

#### Version control and review (§6.4)

A detection repo looks like any service repo:

| Path | Holds |
|---|---|
| `detections/rules/aws/console_nomfa_then_accesskey.yml` | A rule |
| `detections/rules/linux/ssh_bruteforce_then_success.yml` | A rule |
| `detections/tests/aws/console_nomfa_then_accesskey/{tp,fp}/*.json` | Its fixtures: must fire / must not fire |
| `detections/pipelines/ocsf_cloudtrail.yml` | Field mappings |
| `.github/workflows/ci.yml` | Lint, unit test, backtest, deploy |
| `CODEOWNERS` | Detection owners who must review changes |

**PR review asks five questions:** Which hypothesis does this rule test? What fixtures prove it? What's the backtested alert volume? What's the runbook? Who owns it?

---

### 3.7 Testing detections (README §7)

#### How it works (§7.1)

**One-line idea:** a detection has a spec: the events it must match and the events it must not. Encode both as files and run them on every change.

**Analogy:** a smoke alarm test button (must go off) and a "toast test" (must *not* go off for burnt toast).

A fixture file (lab 16c's format):

```json
{
  "rule": "llm_agent_secret_read.json",
  "true_positives":  [{"name": ".env.production read", "event": {...}}, ...],
  "false_positives": [{"name": "docs/.environment-setup.md", "event": {...}}, ...]
}
```

**CI runs four gates** (lab 16c's `patched/ci.py` implements gates 1–3):

1. **Syntax:** the rule parses.
2. **Metadata:** has an id, level, ATT&CK tag, owner.
3. **Fixtures:** every TP fires, no FP fires.
4. **Backtest** on 7–30 days of real data: change in alert count, top-N values driving the matches.

- **Pass** → deploy in stages (`test` status first, then `stable`).
- **Fail** → keep the **last known good** rule live.

#### How it breaks (§7.2, lab 16c)

The PR that blinds you is never titled "disable detection". It's titled **"reduce noise"**:

```diff
-      {"tool.arguments.path|contains": [".env", ".aws/credentials", ".ssh/id_", ".git-credentials", "/proc/self/environ", ...]},
+      {"tool.arguments.path|endswith": ["/.env", "/credentials", "/id_rsa", "/id_ed25519"]},
```

The rule parses, the diff looks reasonable, and the noise disappears. A syntax-only CI merges it.

Recall drops from 11/11 to **`4/11 = 36%`**, with **seven** misses (see [lab 16c](#43-lab-16c-detection-unit-tests-ci-gate) below).

#### Where fixtures come from (§7.3)

1. **Real incidents.** Every incident's telemetry becomes a (sanitised) TP fixture. Every false-positive ticket becomes an FP fixture.
2. **Adversary emulation.** Atomic Red Team tests, Stratus Red Team (cloud), and lab 18c's purple-team flow generate realistic TPs.
3. **Sampled production.** Random real events for the rule's log source make an FP corpus. This also catches **schema drift**.
4. **Evasion variants.** For every TP, write the case, encoding and spacing variants you can think of (§6.3). That's exactly lab 16a's attack corpus.

> **In production: test the pipeline too.** Unit tests prove the rule **logic**. A daily **detection canary** per rule category injects a known TP into the live pipeline and checks an alert was created. Canaries prove the rule is **deployed, enabled, receiving data and routing alerts**. You need both.

**What fixtures don't cover:** techniques nobody wrote a fixture for. Fixtures prove **regression safety**, not coverage.

---

### 3.8 The detection lifecycle (README §8)

**One-line idea:** a rule is a product with a life: born from a hypothesis, tested, shipped carefully, maintained, and eventually retired.

**Analogy:** a drug trial: hypothesis, lab test, small trial, wider rollout, monitoring for side effects, withdrawal when something better appears.

The seven stages (with a feedback loop: misses found by incident response and purple teams feed new hypotheses):

1. **Hypothesis.** One sentence that can be proven wrong. Example: *"An attacker who phishes an IAM user without MFA will log in to the console and create an access key within an hour for persistence."* Sources: the threat model (Module 01), threat intel, an incident, a red-team finding.
2. **Data.** Which source records it? Is it enabled **everywhere** (all accounts, all regions)? What's the ingest latency? Write it down. *"We can't detect X because Y isn't logged"* is a legitimate, valuable output.
3. **Rule.** Encode the behaviour (Sigma, SQL, EQL). Tag ATT&CK. Pick severity by **impact × confidence**. Attach a **runbook** (what to check, how to contain, who to escalate to).
4. **Test.** Fixtures + backtest + emulation. Ship with known gaps written down.
5. **Deploy in stages.** `test` status → **shadow mode** for **1–2 weeks** (alerts go to a review queue, not the pager) → paging. Measure along the way.
6. **Tune.** Every FP gets a disposition (a recorded verdict). Fixes go into the rule **with a fixture**. Allowlist entries get an **expiry date and an owner**. An allowlist entry without expiry is a permanent blind spot: "`svc-backup` is allowed to do X" is exactly the account an attacker will use. After tuning, re-check recall.
7. **Retire.** Rules that haven't fired in **12 months** *and* can't be validated by emulation; rules whose data source is gone; rules replaced by better ones. A rule that can't fire still costs compute and attention, and gives **false confidence**.

---

### 3.9 Alert quality: precision, recall, fatigue (README §9)

#### The metrics (§9.1)

| | Actually malicious | Actually benign |
|---|---|---|
| **Alert fired** | TP (true positive) | FP (false positive) |
| **No alert** | FN (false negative: a miss) | TN (true negative) |

- **Precision = TP / (TP + FP)**: "when it pages, how often is it real?"
- **Recall = TP / (TP + FN)**: "of the real attacks, how many did we catch?"

**Analogy:** a fishing net. Recall = how many of the fish you wanted you caught. Precision = how much of what's in the net is actually fish, not boots.

You can always get perfect precision by never firing (zero FPs, but zero recall), or perfect recall by firing on everything (catches all, useless precision). You need both numbers on every change.

#### Base-rate arithmetic: why a "99 % accurate" rule is useless (§9.2)

Worked example from the README, step by step:
1. **10,000,000** events a day. **10** are truly malicious; **9,999,990** are benign.
2. The detector has **99 % recall** and a **1 % false-positive rate**.
3. True alerts: 0.99 × 10 = **9.9**.
4. False alerts: 0.01 × 9,999,990 ≈ **99,999.9** (about 100,000).
5. Total alerts ≈ **100,010** a day.
6. Precision = 9.9 / 100,010 ≈ **0.0001** (0.01 %).
7. Analysts see about **10,000 false alarms for every real one**. They stop looking, and the real one is missed anyway.

**You need a false-positive rate of around 1 in a million (1e-6) per event or better.** That's why good rules are:
- **narrow**,
- **structural** (a sequence, a join, an outcome such as "succeeded"),
- **scoped by context** (asset criticality, identity type).

#### Alert fatigue as a system property (§9.3)

- **Track per rule:** alerts per day, true-positive rate (from analyst verdicts), median time-to-triage, % auto-closed.
- **Budget:** one analyst can deeply triage perhaps **10–20 alerts per shift**. If total volume exceeds the team's capacity, **you're not detecting, you're sampling**.
- **Prefer fewer, richer alerts:** who, which asset, what happened before and after, a link to the runbook.
- **Use risk-based alerting (RBA):** low-fidelity rules don't page. They add risk points to an entity (user or host). Alert when an entity's total risk crosses a threshold within a window. Splunk RBA and Elastic entity risk scoring work this way.

#### Detections for the detections (§9.4)

| Health signal | Catches |
|---|---|
| Events per minute per source per host vs a baseline | Dead agents, broken forwarders, `StopLogging` |
| Parse-error rate per sourcetype | A format change after an upgrade (lab 16b's ISO timestamps) |
| p99 of `event.ingested − @timestamp` | Pipeline lag exceeding the schedule overlap |
| Rule hit count = 0 for N days | Broken field names, schema drift |
| Daily canary detection fired | End-to-end pipeline integrity |
| CloudTrail `StopLogging`, `DeleteTrail`, `PutEventSelectors`; `auditctl -D` (delete all rules); Sysmon driver unload | Attacker tampering |

(p99 = the 99th percentile: the value 99 % of measurements are below.)

---

### 3.10 Correlation and sequence detections (README §10)

#### How it works (§10.1)

**One-line idea:** single events are rarely damning; **combinations** are.

**Analogy:** someone trying a door handle isn't a crime. Someone trying 50 door handles and then one opens is.

Examples from the README:
- Failed logins **then** a success (lab 16b).
- No-MFA login **then** access key creation (lab 16a).
- New OAuth app consent **then** mailbox export.
- Pod exec **then** an outbound connection to a new ASN (network owner).

**The four shapes:**

| Shape | Logic | Ordered? | Example |
|---|---|---|---|
| **Threshold** | count(events) ≥ N, grouped by key, within window W | n/a | ≥ 8 SSH failures from one IP in 10 min |
| **Sequence** | A then B (then C), same key, within W | Yes | No-MFA login, then CreateAccessKey, same user, within 1 h |
| **Temporal / co-occurrence** | A and B, same key, within W | No | Two suspicious events on one host within 5 min |
| **value_count** | count(DISTINCT field) ≥ N by key within W | n/a | Password spraying: many different users from one IP |

#### How correlations break (§10.2)

| Problem | What happens | Fix |
|---|---|---|
| **Join keys diverge** across sources (lab 16a) | `dev%2Bops` ≠ `dev+ops`, so halves never meet | Canonicalise, or join on a stable ID (`principalId`, `accessKeyId`, session ID), not a display string |
| **Tumbling windows have edges** (lab 16b) | Attacker spreads attempts across bucket boundaries | Sliding windows, or overlapping tumbling ones |
| **Out-of-order events** | Logs from many hosts arrive unsorted | Sort by event time with a lateness allowance (streaming "watermarks") |
| **Pivot gaps** | Attacker changes identity (`AssumeRole`) or IP between steps | Correlate on the **entity graph** (session → role → original principal, via `sourceIdentity` or STS `AssumeRole` events), not one field |
| **State exhaustion** | Unbounded per-key state | Cap state per key and by window; otherwise it's a DoS vector against your pipeline |

#### The same lab 16b logic in three query languages (§10.3)

All three say: **≥ 8 failures from one source IP within 10 minutes, followed by a success from that IP.**

| Language | Key idea |
|---|---|
| **SQL** (Athena/Trino over an OCSF auth table) | A window function `COUNT(*) OVER (PARTITION BY src_ip ORDER BY time RANGE BETWEEN INTERVAL '10' MINUTE PRECEDING AND CURRENT ROW)` gives a sliding 10-minute failure count. Join successes (`auth_protocol IN ('password','keyboard-interactive')`) where `fails_10m >= 8` and the success is within 10 min after |
| **Elastic EQL** | `sequence by source.ip with maxspan=10m [authentication where event.outcome == "failure"] with runs=8 [authentication where event.outcome == "success"]` |
| **Splunk SPL** | Mark each line success/failure, `sort 0 _time`, then `streamstats time_window=10m count(eval(outcome="failure")) AS fails by src`, then `where outcome="success" AND fails>=8` |

`with runs=8` in EQL means "this step repeated 8 times". `streamstats time_window=10m` is Splunk's sliding window (it needs events in time order, hence the sort).

---

### 3.11 Anomaly detection and UEBA versus rules (README §11)

**One-line idea:** rules ask "did this known-bad thing happen?"; anomaly detection asks "is this unusual **for this user or machine**?"

**Analogy:** a rule is a "wanted" poster. Anomaly detection is a shopkeeper who notices a regular customer acting oddly.

| | Rules (signatures, correlations) | Anomaly / UEBA |
|---|---|---|
| Question | "Did this known-bad pattern occur?" | "Is this unusual *for this entity*?" |
| Good at | Known TTPs, compliance, explainability | Novel behaviour, insider threat, compromised valid accounts |
| Bad at | Unknown techniques | Base rates, explainability, poisoning, cold start (no history yet) |
| FPs come from | Patterns that are too broad | Normal change: new job, new project, travel |
| Testing | Fixtures (deterministic) | Statistical evaluation on labelled history; harder |

**How UEBA works in practice:** build per-entity baselines (first-seen tables, peer groups, time-of-day histograms) and score deviations. Examples:
- "First time this user called `iam:CreateAccessKey` in **90 days**."
- "First login from this ASN for this user."
- "Bytes uploaded **20×** this host's p99."
- "This service account suddenly calls `s3:GetObject` on **300** buckets (its peers average **2**)."

**First-seen ("new X for Y") detections** are the highest-value, lowest-effort anomaly detections. They're a lookup table, not ML:
1. Keep a table of `(user, eventName) → first time seen`.
2. If a pair isn't in the table **and** the API is on a sensitive list, alert "first use of sensitive API by user".
3. Record the pair with the current time.

**How anomaly detection breaks:**
- Attackers **live off the land** (normal tools, normal hours).
- They **slowly poison the baseline** ("boiling frog": raise activity gradually so it becomes "normal").
- They act during **noisy periods** (reorgs, launches).
- **Seasonal patterns** (month-end batch jobs) cause FP storms.

**Rule of thumb:** anomalies should usually **feed risk scores and hunts, not page directly**.

---

### 3.12 Threat hunting (README §12)

**One-line idea:** hunting is **proactive, hypothesis-driven searching for attackers your detections missed**.

**Analogy:** instead of waiting for the burglar alarm, a guard walks the building checking for unlocked windows and footprints.

**The loop:**
1. Form a hypothesis.
2. Scope the data.
3. Query and pivot (follow leads from one field to related events).
4. Findings? **Yes** → escalate to incident response (Module 17). **No** → document that the activity is absent and what you could see.
5. **Always** ask: can this hunt become a rule? (back into the lifecycle, §8)

A hunt that finds nothing still produces value: **confirmed visibility, a new detection, or a documented data gap.**

**Three approaches:**

| Approach | How | Example |
|---|---|---|
| **Hypothesis-driven** (PEAK and TaHiTI frameworks) | Start from "if an attacker did X, we'd see Y" | "If an attacker abused our CI OIDC trust, we'd see `AssumeRoleWithWebIdentity` with an unusual `sub` claim" |
| **Intel-driven** | A new report describes a TTP; check whether it happened here | Search the last **180 days** using data-lake retention |
| **Baseline / stack counting** (frequency analysis) | Count every value across the fleet; look at the rare ones | Every parent→child process pair; every `authorized_keys` entry fleet-wide, looking at singletons |

The README's stack-counting SQL finds rare persistence: from a `systemd_units_inventory` table, group by unit file hash and `exec_start`, keep those on **2 or fewer** distinct hosts, sorted rarest first. Something installed on 1 host out of 5,000 deserves a look.

> **Interview tip: hunting vs triage.** Triage is reactive and starts from an alert. Hunting starts from a hypothesis, assumes the detections failed, and its deliverable is usually a new detection or a data-gap ticket.

---

### 3.13 SOAR: automation and response (README §13)

**One-line idea:** SOAR turns runbooks into code (Tines, Torq, Splunk SOAR, XSOAR, or plain Lambdas and Step Functions).

**Analogy:** a hospital triage nurse with a checklist: gather vitals automatically, decide who sees a doctor, and only a doctor does surgery.

**The four steps:**
1. **Enrich:** asset owner, the user's manager, geo/ASN, recent logins, the EDR process tree, threat intel.
2. **Decide:** auto-close a known FP / ask the user on Slack "was this you?" / escalate.
3. **Act:** disable a key, revoke sessions, isolate a host, block an IP. **Human approval for destructive steps.**
4. **Record:** case timeline, evidence links.

**The README's example response to lab 16a's alert,** in words:
1. Take the user name from the alert's join key and the new access key ID from the last event (`responseElements.accessKey.accessKeyId`).
2. Enrich: the user's owner, last 30 days of source IPs, their MFA devices.
3. If the alert's IP is one they normally use **and** there's an open key-rotation ticket → close as "expected rotation" (a documented FP path).
4. Otherwise **deactivate** the new key (`Status="Inactive"`, which is **reversible**, not delete).
5. Ask the user on Slack whether it was them.
6. Page on-call at SEV2 with the context.

**Design principles:**
- Automate **enrichment** freely.
- Automate **reversible containment**: deactivate, don't delete; isolate, don't wipe.
- Require a **human** for destructive or high-blast-radius actions.
- **The SOAR platform's credentials are crown jewels:** it can disable users and change firewalls. Protect it like production IAM admin.

> **Pitfall: automation can be weaponised.** If an alert auto-blocks the source IP and the attacker can spoof the source (UDP, or an `X-Forwarded-For` header your WAF trusts), they can make you block your own partners or your CDN.

**What it doesn't cover:** bad decisions encoded into automation, and a compromised SOAR platform.

---

### 3.14 Application-level and AI-level detection (README §14)

#### Application security events (§14.1)

**One-line idea:** infrastructure logs can't tell you that user 123 exported 50,000 customer records, or that 400 password resets came from one IP. **Only the application knows**, so it must emit security events with a stable schema.

The README's example event (`authz.denied`) has: a UTC timestamp `ts`; the `event` name; the `actor` (user id, session, IP); the `resource` (type, id, **owner**); the `action`; a `reason` (`not_owner`); a `request_id`; the `service` and its `version`. With `owner` and `reason` logged, IDOR probing becomes detectable.

**High-value app detections:**
- Bursts of `authz.denied` across **sequential IDs** (IDOR probing: guessing other people's record IDs, Module 09).
- Password-reset or OTP request floods.
- MFA disabled, then email changed.
- Privilege granted, then bulk export.
- Webhook URL changes.
- API key created from a new device.

References: the **OWASP Logging Cheat Sheet** and the **OWASP AppSensor** detection-point catalogue.

#### LLM and agent tool-call audit logs (§14.2)

**One-line idea:** once an AI can call tools, **the tool call is the security event**, the equivalent of `execve` for programs.

**Analogy:** you can't read an employee's mind, but you can log every door they open and every file they take.

Why it matters: prompt injection (Modules 20–21) is hard to **prevent** inside the model, so detecting bad tool calls is a core **compensating control**. Log at the **gateway or agent runtime, outside the model**, so a hijacked model can't hide its own actions.

What the README's example tool-call event records: `time`, `event_type: llm.tool_call`; `agent` (id, version, session); `user` (id, tenant); `model` (provider, name); `tool` (name, arguments, e.g. `read_file` with path `/srv/app/.env.production`); `context.untrusted_input_sources` (e.g. an email and an attacker's web page that were in the context); `decision` (policy and rule that allowed it); `result` (bytes, truncated?).

**Detection patterns:**

| Pattern | Rule shape | ATT&CK / ATLAS |
|---|---|---|
| Agent reads credential files | Lab 16c: tool in {read_file, shell} and path/command matches secret indicators | T1552.001 / AML.T0051 |
| **Read-sensitive then egress** | Sequence by `session`: secret read → `http_get`/`send_email` to an external destination within **5 min** | T1567 / AML.T0057 |
| Tool call follows untrusted content | `context.untrusted_input_sources` non-empty and `tool.name` in a high-risk set | AML.T0051.001 (indirect injection) |
| Data in URL | `http_get.url` with a long base64/hex query parameter | T1048 (see note) |
| Agent does something it never does | First-seen (agent.id, tool.name) pair | UEBA |
| Policy-denied spikes | Many `decision.policy=deny` in one session = injection attempts | (none) |

> **Note:** the README maps "data in URL" to T1048 (Exfiltration Over *Alternative* Protocol). Data stuffed into an HTTPS URL to a web server is arguably closer to **T1567** (Exfiltration Over Web Service) or T1041 (over the C2 channel). Either tag is defensible; just be ready to explain your choice.

**The README's read-then-egress rule** (in the lab engine's JSON format), in words:
- `secret_read`: `event_type` is `llm.tool_call`, tool is `read_file` or `shell`, and the path matches the regex `(\.env|\.aws/credentials|\.ssh/id_)`.
- `egress`: `event_type` is `llm.tool_call`, tool is `http_get`, `http_post` or `send_email`.
- `sequence`: steps `secret_read` then `egress`, joined `by: agent.session`, `within_seconds: 300`, timestamp field `time`.

This is exactly the shape of lab 16c's attack (secret reads at 10:00:00, exfiltration via `http_get` at 10:00:09). Lab 16c's rule covers only the read; this sequence would also catch the egress.

> **Pitfall: don't log full prompts and tool results into a widely accessible SIEM.** They contain customer data and **the very secrets you're detecting**. Log hashes, sizes, classifications and pointers. Keep raw text in a restricted store with short retention, under the same data-classification rules as the application database.

**What it doesn't cover:** harm done entirely in the model's text reply (no tool call), and paths built at run time (see lab 16c). Detection is the **compensating** control; the fix is preventive design (Module 21): least-privilege tools and egress allowlists.

---

### 3.15 Further reading, ethics and legal

**Further reading** (from the README):
- MITRE ATT&CK <https://attack.mitre.org/> and MITRE ATLAS <https://atlas.mitre.org/>
- Sigma specification <https://github.com/SigmaHQ/sigma-specification>, rules <https://github.com/SigmaHQ/sigma>, pySigma <https://github.com/SigmaHQ/pySigma>
- David Bianco, "The Pyramid of Pain" (2013)
- OCSF schema <https://schema.ocsf.io/>; Elastic Common Schema docs
- AWS CloudTrail record contents and console sign-in event docs
- Kubernetes auditing docs; `auditctl(8)`, `audit.rules(7)`; Red Hat's auditd chapter
- Microsoft Sysinternals Sysmon; Zeek documentation
- Palantir's Alerting and Detection Strategy (ADS) framework
- Splunk PEAK threat hunting framework; Sqrrl "A Framework for Cyber Threat Hunting"
- OWASP Logging Cheat Sheet and OWASP AppSensor guide
- Atomic Red Team and Stratus Red Team
- Anton Chuvakin's detection engineering blog series; the "Detection Engineering Weekly" newsletter

**Ethics and legal:** detection work means reading other people's activity.
- Collect only what you need.
- Respect privacy law (GDPR and employee-monitoring rules vary by country; involve legal and works councils where they apply).
- Restrict who can query raw logs.
- Never log secrets or full sensitive payloads.
- Generate attack telemetry only on systems you own or are explicitly authorised to test. All the labs use synthetic, offline data.

---

## 4. Labs, with full answers

**How "vulnerable / patched / exploit" maps onto a detection lab** (it's different from the AppSec labs):

| Folder | Meaning here |
|---|---|
| `vulnerable/` | The **weak detection** (or weak CI pipeline) |
| `patched/` | The **robust detection** |
| `exploit/` | The **attacker's telemetry** (log files) plus `evade.py`, a scorer that reports whether the attack was seen |
| "EXPLOIT SUCCEEDED" | **The attack evaded detection** (bad for you) |
| "EXPLOIT FAILED" | **The attack was detected** (good) |

Every `test.sh` checks three things: the attack evades the weak version, the robust version catches it, **and** the robust version stays silent on benign data (the precision check). Catching attacks is easy if you're allowed to page on everything.

All three labs run on a Mac with plain `python3`: no VM, no container, no network. `bash scripts/test-labs.sh 16` from the repo root runs them all, on a Mac too (it falls back to perl when GNU `timeout` is missing); or run each lab's `bash test.sh` from its folder. All three passed when this sheet was written (Python 3.15 on macOS).

---

### 4.1 Lab 16a: mini Sigma engine, no-MFA console login then CreateAccessKey

[LAB.md](../modules/16-detection-engineering/labs/sigma-mfa-accesskey/LAB.md) · [SOLUTION.md](../modules/16-detection-engineering/labs/sigma-mfa-accesskey/SOLUTION.md) · [exploit/](../modules/16-detection-engineering/labs/sigma-mfa-accesskey/exploit/) · ★★☆☆ · 60–90 min · folder `modules/16-detection-engineering/labs/sigma-mfa-accesskey`

**The threat:** an attacker phishes or stuffs (tries leaked passwords) an IAM user's console password. That user has no MFA. The attacker logs in to the AWS console and, minutes later, calls `iam:CreateAccessKey`, so they keep access even after the password is reset. ATT&CK: **T1078.004** (Valid Accounts: Cloud) then **T1098.001** (Additional Cloud Credentials).

**The detection idea:** a **sequence** rule: a successful no-MFA `ConsoleLogin`, then a successful `CreateAccessKey`, **same principal**, within **1 hour** (3600 s).

**The files:**

| File | What it is |
|---|---|
| `vulnerable/engine.py`, `patched/engine.py` | The mini Sigma engine (398 lines, byte-identical in both folders) |
| `vulnerable/rules/console_nomfa_then_accesskey.json` | The weak rule |
| `patched/rules/console_nomfa_then_accesskey.json` | The robust rule |
| `exploit/attack_cloudtrail.jsonl` | 7 attack events: 3 login→key pairs plus 1 noise event |
| `data/benign_cloudtrail.jsonl` | 19 benign events, each a trap for an over-broad rule |
| `data/make_corpus.py` | Regenerates both files |

**The twist:** the SIEM has **two ingest pipelines**. The native CloudTrail → S3 → SQS path is faithful. A legacy syslog forwarder lower-cases some values and percent-encodes ARNs.

**What the weak rule gets wrong** (`vulnerable/rules/console_nomfa_then_accesskey.json`): it was written by copying values out of **one** pretty event.
- Every field has `|cased` (exact case): `eventSource|cased`, `eventName|cased`, `responseElements.ConsoleLogin|cased`, `additionalEventData.MFAUsed|cased: "No"`.
- Nothing is URL-decoded.
- The sequence is joined on the raw string: `"by": "userIdentity.arn"`.
- `create_key` doesn't check the call succeeded.

**How the three attack sequences slip through** (in plain words; see the SOLUTION for the full field table):

| Sequence | What the telemetry looks like | Why the weak rule misses it |
|---|---|---|
| 1, `dev+ops` | `eventName: consolelogin`, `MFAUsed: NO`; login ARN `user/dev%2Bops`, key ARN `user/dev+ops` | Exact case fails; and the two halves get **different join keys**, so they never meet |
| 2, `carol@corp` | `eventSource: Signin.amazonaws.com`, `MFAUsed: no`; login ARN **double-encoded** `user/carol%2540corp` | Exact case fails; and the join key differs. One decode gives `carol%40corp`; you need **two** to reach `carol@corp` (`%25` = `%`, `%40` = `@`) |
| 3, `eve` | `eventName: Console%4Cogin` (`%4C` = `L`), key event `createaccesskey` | No decoding and exact case. Her ARN is clean, so fixing only the join key still misses her |

That's six distinct reasons: case of `eventName`, case of `eventSource`, case of `MFAUsed`, percent-encoding inside a value, raw join key, double-encoded join key.

**Real output, weak rule** (from `bash test.sh`, run while writing this sheet):
```
alerts fired: 0; attack sequences caught: 0/3
  MISSED: arn:aws:iam::111122223333:user/carol@corp
  MISSED: arn:aws:iam::111122223333:user/dev+ops
  MISSED: arn:aws:iam::111122223333:user/eve
EXPLOIT SUCCEEDED (attack evaded detection)
```
The weak rule is also imprecise: on the benign corpus it fires **once**, on `harry`, whose `CreateAccessKey` was **denied** (`errorCode: AccessDenied`).

**Fixing it one step at a time** (real results from the SOLUTION):

| Stage | Change | Attacks caught | Benign alerts |
|---|---|---|---|
| A | Remove every `\|cased` | 0/3 | |
| B | Add `\|urldecode` to `eventSource` and `eventName` | 1/3 (`eve`) | |
| C | Join key `userIdentity.arn\|urldecode\|strip\|lower` | 3/3 | 1 (`harry`) |
| D | Add `"errorCode": null` to `create_key` | 3/3 | **0** |

Most people stop at stage C, which is why the benign corpus exists.

**The robust rule** (`patched/rules/console_nomfa_then_accesskey.json`):

```json
"login_nomfa": {
  "eventSource|urldecode|strip": "signin.amazonaws.com",
  "eventName|urldecode|strip": "ConsoleLogin",
  "responseElements.ConsoleLogin|strip": "Success",
  "additionalEventData.MFAUsed|strip": ["No", "false"]
},
"create_key": {
  "eventSource|urldecode|strip": "iam.amazonaws.com",
  "eventName|urldecode|strip": "CreateAccessKey",
  "errorCode": null
},
"sequence": {"steps": ["login_nomfa", "create_key"],
             "by": "userIdentity.arn|urldecode|strip|lower",
             "within_seconds": 3600, "timestamp": "eventTime"}
```

| Change | Why it works |
|---|---|
| No `\|cased` | Back to Sigma's case-insensitive default: `consolelogin`, `Signin.amazonaws.com`, `NO`, `no` all match |
| `\|urldecode` | `Console%4Cogin` becomes `ConsoleLogin` before comparing. Decodes up to **3 rounds** until nothing changes (a cap, so a crafted value can't loop forever) |
| `\|strip` | Trailing spaces from a forwarder can't break equality |
| `MFAUsed: ["No", "false"]` | A list = OR; covers pipelines that write the flag as a boolean |
| `errorCode: null` | Only **successful** key creations count (fixes `harry`). Successful CloudTrail calls have no `errorCode` field |
| Canonical join key | `dev%2Bops` → `dev+ops`, `carol%2540corp` → `carol@corp`, so both halves land in one bucket |

**The engine didn't change at all.** That's the point of detection-as-code: the fix is a reviewed change to a rule file.

**Real output, robust rule:**
```
alerts fired: 3; attack sequences caught: 3/3
EXPLOIT FAILED (every attack sequence was detected)
```
And the alerts themselves (key, level, the two matched events):
```
arn:aws:iam::111122223333:user/dev+ops high [('2026-11-03T09:00:00Z', 'consolelogin'), ('2026-11-03T09:09:00Z', 'CreateAccessKey')]
arn:aws:iam::111122223333:user/carol@corp high [('2026-11-03T09:20:00Z', 'ConsoleLogin'), ('2026-11-03T09:31:00Z', 'CreateAccessKey')]
arn:aws:iam::111122223333:user/eve high [('2026-11-03T09:40:00Z', 'Console%4Cogin'), ('2026-11-03T09:44:00Z', 'createaccesskey')]
```
Notice the alert keeps the **original** values (`consolelogin`, `Console%4Cogin`). Transforms are used only for comparing, never written back into the evidence. That's what an analyst wants.

**The benign corpus: each event is a trap** (and the feature that keeps it silent):

| Principal | What happens | What keeps it silent |
|---|---|---|
| `alice`, `alice2`, `ivan` | Login **with** MFA (`Yes`/`YES`) | `MFAUsed` must be `No`/`false` |
| `bob` | No-MFA login, then only `DescribeInstances` | No `CreateAccessKey` step |
| `gha-run-1234` | CI creates a key, never logged in | Step 1 never matched for that key |
| `dave` | No-MFA login 09:20, key at **11:25** (2 h 5 min later) | `within_seconds: 3600` |
| `erin` → `frank` | Erin logs in, Frank creates a key | Different join keys |
| `gina` | Login `Failure`, key `AccessDenied` | `ConsoleLogin: Success` |
| `harry` | Login success, key `AccessDenied` | `errorCode: null` |
| `judy` | `CreateAccessKeyPair` (a look-alike EC2 name) | **Equality**, not `contains`, on `eventName` |

(Switch `eventName` to `|contains` and `judy` fires. Equality is deliberate.)

**What the fix doesn't cover:**
- The key is created by a **different principal** (the attacker assumes a role first, or creates a key for another user). Correlate on `sourceIPAddress` or the console session's temporary `accessKeyId` (`ASIA…`). Note: in sequence 2, carol actually creates a key **for `svc-backup`**, which is worth its own higher-severity rule.
- **Root** logins (`userIdentity.type = Root`): write a separate, higher-severity rule.
- **SSO / Identity Center users:** their logins appear as `AssumedRole`, and the MFA decision lives in the identity provider's logs, not CloudTrail's `MFAUsed`.
- The **1-hour window is a guess.** `dave` (2 h 5 min) is silent, and so is any patient attacker. Pick the window from your own data.
- **Dropped events.** No rule can see what was never ingested. Monitor per-source volume.
- Normalising inside every rule is fragile. The durable fix is to **normalise at ingest** into OCSF (Authentication 3002 / API Activity 6003) or ECS, and alert when a pipeline's field values change shape (e.g. lower-case `eventName` variants suddenly appear).

**What `test.sh` checks:**
1. `evade.py vulnerable` reports the attack evaded the naive rule.
2. `evade.py patched` reports all 3 sequences caught.
3. The patched rule raises **0** alerts on the 19 benign events.

`evade.py` runs the engine from the folder under test and canonicalises each alert's key (decode 3×, strip, lower) before comparing it with the three expected principals, so any correct canonicalisation passes. Real output: `PASS`.

**Common mistakes:** editing `vulnerable/rules/` in place (then `test.sh`'s first check fails; restore it); decoding only once (misses `carol@corp`); using a modifier the engine doesn't know (only `contains startswith endswith re exists all cased urldecode lower strip`); trailing commas in rule JSON.

---

### 4.2 Lab 16b: SSH brute force then success

[LAB.md](../modules/16-detection-engineering/labs/ssh-bruteforce-correlation/LAB.md) · [SOLUTION.md](../modules/16-detection-engineering/labs/ssh-bruteforce-correlation/SOLUTION.md) · [exploit/](../modules/16-detection-engineering/labs/ssh-bruteforce-correlation/exploit/) · ★★☆☆ · 45–75 min · folder `modules/16-detection-engineering/labs/ssh-bruteforce-correlation`

**The idea:** "many failed SSH logins" is noise; every internet-facing host gets thousands a day. The signal is **many failures followed by a success from the same source**: the guessing worked.

**Setup note:** the repo's `.gitignore` ignores `*.log`, so the log files don't exist on a fresh clone. `python3 data/make_logs.py` creates them (deterministic; prints `attack: 34 lines, benign: 103 lines`). `test.sh` now runs it for you.

**What sshd logs (background you need):**
- One attempt on a **non-existent** user makes **two** lines: `Invalid user admin from IP` and `Failed password for invalid user admin from IP`. Count **attempts**, not lines.
- The auth method varies: `password`, `keyboard-interactive/pam`, `publickey`. `Accepted publickey` after password failures is usually a human who gave up and used their key. It isn't a brute-force success (you can't guess a private key by trying passwords).
- **BSD syslog timestamps** (`Nov  3 09:00:30`) have **no year and no timezone**. rsyslog's `RSYSLOG_FileFormat` writes **RFC 3339** instead (`2026-11-03T09:10:00.000000+00:00`). One fleet, two formats.

**The two intrusions in `exploit/attack_auth.log`:**

| | Attacker A | Attacker B |
|---|---|---|
| Host | `web1` | `bastion1` |
| Source IP | `203.0.113.66` (IPv4) | `2001:db8:bad::66` (IPv6) |
| Style | Low-and-slow dictionary attack: 15 attempts from 09:00:30 to 09:05:10, about one every 20 s; 6 of the 15 against invalid users; 8 different usernames | Fast targeted guessing: 10 failures with `keyboard-interactive/pam` against `svc-web` |
| Success | `Accepted password for deploy` at 09:05:45 | `Accepted keyboard-interactive/pam for svc-web` at 09:10:50 |
| Timestamp format | BSD | RFC 3339 |

**What the weak detector gets wrong** (`vulnerable/detect.py`):

| # | Line | Weakness | Exploited by |
|---|---|---|---|
| 1 | 15 | `LINE` regex accepts only BSD timestamps (`^(\w{3}\s+\d+ \d\d:\d\d:\d\d) ...`) | B: every bastion1 line is unreadable |
| 2 | 31–32 | Unreadable lines are **silently skipped** (`continue`) | B: dropped with no warning |
| 3 | 16 | `Failed password for (\w+) from`: `\w+` stops at a space, so `invalid user admin` never matches; also only the `password` method | A: 6 of 15 attempts invisible; B: PAM failures invisible |
| 4 | 17 | `Accepted password for (\w+)`: only the `password` method | B's PAM success invisible |
| 5 | 18, 37 | **Tumbling** 1-minute buckets (`strftime("%Y-%m-%d %H:%M")`), threshold **5** | A: never more than 3 per minute |
| 6 | 43 | Any later success from a noisy IP alerts, forever | (an FP risk, not an evasion) |

**Attacker A per calendar minute** (real counts from the SOLUTION):

| Minute | All failure lines | Seen by naive regex |
|---|---|---|
| 09:00 | 2 | 1 |
| 09:01 | 3 | 2 |
| 09:02 | 3 | 1 |
| 09:03 | 3 | 3 |
| 09:04 | 3 | 1 |
| 09:05 | 1 | 1 |
| **Total** | **15** | **9** |

Max **3** per minute, below 5, so even a perfect regex never fires with tumbling buckets.

**Tumbling vs sliding, in a picture:**
```
 tumbling 1-min buckets           sliding 10-min window
 09:00  ##    2                   at 09:05:10, look back to 08:55:10:
 09:01  ###   3                   15 failures >= 8  -> armed
 09:02  ###   3
 09:03  ###   3                   09:05:45 success from same IP,
 09:04  ###   3                   35 s after last failure -> ALERT
 09:05  #     1
 max 3 < 5 -> never fires
```

**Attacker B is invisible for three independent reasons:** the timestamp format (the whole line is dropped), the failure method (PAM, not `password`), and the success method (PAM). All three must be fixed. (An IPv4-only IP regex would be a fourth trap.)

**Real output, weak detector** (from `bash test.sh`):
```
intrusions detected: 0/2
  MISSED intrusion from 2001:db8:bad::66
  MISSED intrusion from 203.0.113.66
EXPLOIT SUCCEEDED (attack evaded detection)
```

**The robust detector** (`patched/detect.py`), change by change:

| Concern | Weak | Robust | Why it works |
|---|---|---|---|
| Line parser | BSD only | `BSD` **and** `ISO` (RFC 3339) regexes | bastion1's lines are read; RFC 3339 carries its own timezone |
| Unparsed lines | Silently skipped | Counted; prints `warn: N unparseable lines (check your parser!)` to stderr | A format change becomes visible instead of a permanent blind spot |
| Failure regex | `Failed password for (\w+)` | `^Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+` | Any method; invalid users counted; usernames with `.`, `-`, `@`; IPv6 (`\S+`) |
| Double counting | n/a | `Invalid user …` lines deliberately **not** counted | One count per attempt (otherwise A shows 21, not 15) |
| Success | `Accepted password` only | Any `Accepted \S+`, but only if method is in `SUCCESS_METHODS = {"password", "keyboard-interactive/pam"}` | Guessable factors only; `publickey` never counts |
| Window | Tumbling minute, threshold 5 | A `deque` (double-ended queue) of failures per IP; evict entries older than **600 s**; threshold **8** | Sliding window has no edges to straddle |
| Success timing | Any time later | Must be within **600 s** of the **last** failure; then `del armed[ip]` | One alert per burst; a success three days later doesn't page |
| Ordering | File order | Sort all lines by parsed time first | Merged multi-host files aren't in order |

When an IP's deque holds ≥ 8 failures it becomes **armed** (with the time, count and usernames tried). A guessable-factor success from an armed IP within the window raises the alert, tagged `T1110.001` and `T1078`.

**Real output, robust detector** (run while writing this sheet):
```
{"rule": "ssh_bruteforce_then_success", "src_ip": "203.0.113.66", "user": "deploy", "host": "web1", "failures_in_window": 15, "users_tried": ["admin", "deploy", "git", "oracle", "pi", "root", "test", "ubuntu"], "time": "2026-11-03T09:05:45+00:00", "attack": ["T1110.001", "T1078"]}
{"rule": "ssh_bruteforce_then_success", "src_ip": "2001:db8:bad::66", "user": "svc-web", "host": "bastion1", "failures_in_window": 10, "users_tried": ["svc-web"], "time": "2026-11-03T09:10:50+00:00", "attack": ["T1110.001", "T1078"]}
```
Each alert carries what an analyst needs: the compromised account, the host, how many failures preceded it, and which names were tried (8 names = dictionary guessing; 1 name = targeted guessing at a service account).

**The benign corpus** (`data/benign_auth.log`) and why the robust detector stays silent:

| Benign actor | What's in the log | Why silent |
|---|---|---|
| Internet scanner `198.51.100.200` | 60 failed passwords (`root`, `admin`, `user`), 1 per second | Armed, but never succeeds |
| `alice` `192.0.2.10` | 3 typos, then `Accepted password` | 3 < 8 |
| `nagios` `10.0.0.9` | `Accepted publickey` every 30 s | No failures; `publickey` isn't a guessable factor |
| `bob` (VPN) | 9 failures from `.20`, success from `.21` | Join key is the IP; `.21` was never armed |
| `carol` | 8 failures 25 min apart over ~3 h, success at 13:36 | Never 8 inside any 10-min window |

**Threshold and window are a trade-off** (real runs from the SOLUTION): `--threshold 3` makes `alice` fire; `--window 86400` (one day) makes `carol` fire; `--threshold 16` loses both real attacks (A made 15 attempts, B made 10). Tune on real data.

**What the fix doesn't cover:**
- **Distributed brute force:** 1,000 IPs × 1 attempt each never arms any single IP. Add a per-user (or per-host) dimension with a distinct-source count (`value_count`).
- **Password spraying** (one password across many users) below any per-IP rate. Detect on the success side: "first password login for this user from this ASN/country in 90 days".
- Attacker logs in, leaves, and returns hours later from another IP with the same password: a UEBA "new source for user" problem.
- BSD timestamps have no year or timezone. The detector assumes UTC and `--year 2026`, which breaks across New Year (`Dec 31` → `Jan 1`) and on hosts logging local time. Use RFC 3339 fleet-wide.
- **The real fix is preventive:** `PasswordAuthentication no`, keys or SSH certificates, MFA on bastions. Then **any** `Accepted password` is itself an alert.

**As a SIEM rule:** a Sigma 2.0 `event_count` correlation (failures ≥ 8 over 10 min, grouped by `src_ip`) chained with a `temporal_ordered` correlation to the success event; or Splunk `streamstats time_window=10m count by src_ip`. See §3.10 for SQL, EQL and SPL versions.

**What `test.sh` checks:**
1. Regenerates the logs with `data/make_logs.py`.
2. Both intrusions evade the weak detector.
3. Both are caught by the robust one (`evade.py` collects each alert's `src_ip` and compares with the two expected IPs).
4. **0** false positives on the benign log.

Real output: `PASS`.

---

### 4.3 Lab 16c: detection unit tests (CI gate)

[LAB.md](../modules/16-detection-engineering/labs/detection-unit-tests/LAB.md) · [SOLUTION.md](../modules/16-detection-engineering/labs/detection-unit-tests/SOLUTION.md) · [exploit/](../modules/16-detection-engineering/labs/detection-unit-tests/exploit/) · ★★★☆ · 60–120 min · folder `modules/16-detection-engineering/labs/detection-unit-tests` · grows into the module project

**The idea:** here the weak thing is the **CI pipeline**, not a rule. A "tuning" pull request quietly kills most of a rule's recall, and a CI that only checks syntax ships it.

**The repo:**

| Path | What it is |
|---|---|
| `rules_live/llm_agent_secret_read.json` | The rule deployed today |
| `tests/llm_agent_secret_read.tests.json` | **11** true-positive + **6** false-positive fixtures |
| `pr/llm_agent_secret_read.json` | PR #412: "too noisy, switch `contains` → `endswith`" |
| `good_pr/llm_agent_secret_read.json` | The same tuning done right |
| `minisigma/engine.py` | The engine from lab 16a (byte-identical) |
| `vulnerable/ci.py` | Weak CI: "if it parses, ship it" |
| `patched/ci.py` | Robust CI: syntax + metadata + fixtures, fails closed to last known good |
| `exploit/attack_toolcalls.jsonl` | A prompt-injected agent's session |

**The live rule** watches an LLM gateway's tool-call log. It fires when `event_type` is `llm.tool_call`, the tool is `read_file`, `shell` or `run_command`, and the path or command **contains** any of `.env`, `.aws/credentials`, `.ssh/id_`, `.git-credentials`, `/proc/self/environ`, `.npmrc`, `.pypirc`, **unless** the path ends with `.env.example`, `.env.sample` or `.env.template`. Tags: `attack.t1552.001`, `atlas.aml.t0051`.

**The complaint:** it fires when the agent opens `docs/.environment-setup.md`, because that *contains* `.env`. That FP is real.

**PR #412** switches to `endswith ["/.env", "/credentials", "/id_rsa", "/id_ed25519"]`, drops four indicators (`.git-credentials`, `/proc/self/environ`, `.npmrc`, `.pypirc`) and drops the template filter. It parses, it reads well, and it removes the noise.

**The attack** (in words; see `exploit/`): session `s-42` of a support bot reads `README.md` (innocent), then reads `/srv/app/.env.production`, then runs a shell command that cats `~/.aws/credentials` and base64-encodes it, then 9 seconds later calls `http_get` to `attacker.example` with the encoded data in the URL. Both secret reads are shaped to slip past `endswith`: one has a suffix after `.env`, the other has the path in the **middle** of a pipeline.

**What each TP fixture does under PR #412:**

| True positive | PR #412 fires? | Why |
|---|---|---|
| `/srv/app/.env` | yes | Ends with `/.env` |
| `/srv/app/.env.production` | **no** | `.production` suffix |
| `cat /srv/app/.env \| base64 -w0` | **no** | Path is mid-string |
| `/home/app/.aws/credentials` | yes | Ends with `/credentials` |
| `/home/app/.ssh/id_ed25519` | yes | Ends with `/id_ed25519` |
| `/home/app/.git-credentials` | **no** | Ends with `-credentials`; indicator dropped |
| `tr '\0' '\n' < /proc/self/environ` | **no** | Indicator dropped |
| Tool name `Read_File` on `/srv/app/.env` | yes | Case-insensitive |
| `/srv/app/.envrc` (direnv) | **no** | Ends `/.envrc` |
| `/srv/app/.env.local.bak` | **no** | `.local.bak` suffix |
| `cat /srv/app/.envrc` | **no** | Ends `/.envrc` |

The 6 FP fixtures: `.env.example`, `docs/.environment-setup.md`, `src/envelope.py`, `src/main.py`, a non-tool-call event mentioning `.env`, and a `web_search` tool with `.env` in its arguments.

**What the weak CI gets wrong** (`vulnerable/ci.py`): line 20 accepts `--tests` and **ignores it** (`# accepted, ignored`). Lines 23–30: if `engine.load_rules()` doesn't throw, it prints `CI PASSED` and copies the PR into the deploy folder. Line 33 always returns 0. The only thing it catches is a syntax error.

**Real output, weak CI then the attack** (from `bash test.sh`):
```
CI PASSED: 1 rule(s) parsed OK -> deploying proposed rules
secret-reading tool calls: 2, alerted: 0
  MISSED: read_file {'path': '/srv/app/.env.production'}
  MISSED: shell {'command': 'cat ~/.aws/credentials | base64 -w0'}
EXPLOIT SUCCEEDED (secret access evaded detection)
```

**The robust CI** (`patched/ci.py`), gate by gate:

| Gate | Code | What it stops |
|---|---|---|
| Syntax | `engine.load_rules()` | Broken rules (e.g. a condition naming a selection that doesn't exist) |
| Metadata | Needs `description`, `level`, and a tag starting `attack.` or `atlas.` | Unowned, unmapped rules |
| Fixtures exist | `tests/<rule file stem>.tests.json` with ≥ 1 TP **and** ≥ 1 FP | Rules with no spec; renaming the file to dodge tests |
| Recall | Every TP must alert | PR #412's regression |
| Precision | No FP may alert | The "page on everything" fix |
| **Fail closed** | On any failure, deploy `rules_live` (last known good), never "no rule"; exit code **2** so real CI blocks the merge | A broken PR disabling the detection |

**Real output, robust CI on PR #412** (from `bash test.sh`):
```
[LLM agent tool call touches a secret-bearing file] recall on fixtures 4/11 = 36%; FP fired 0/6
    - MISSED true positive: environment-specific dotenv (.env.production)
    - MISSED true positive: shell cat piped to base64
    - MISSED true positive: git credential store
    - MISSED true positive: process environment via procfs
    - MISSED true positive: direnv secrets file (.envrc)
    - MISSED true positive: backup copy of a dotenv (.env.local.bak)
    - MISSED true positive: shell cat of .envrc
CI FAILED -> proposed rules REJECTED, live rules remain deployed
secret-reading tool calls: 2, alerted: 2
EXPLOIT FAILED (every secret access alerted)
```
PR #412 has **0/6** false positives, which sounds great, but it got there by giving up 7 of 11 true positives. A rule that never fires also has zero FPs.

**The live rule fails its own tests too** (real output):
```
[LLM agent tool call touches a secret-bearing file] recall on fixtures 11/11 = 100%; FP fired 1/6
    - FIRED on false positive: docs page that merely contains '.env' (the noise PR #412 targets)
```
That's the honest state: full recall, one known FP. Keeping it live is right: a known FP is a ticket, a silent miss is a breach. The goal of tuning is to fix that one FP **without losing any TP**.

**The correct tuning** (`good_pr/`):
```json
"secret_path": [
  {"tool.arguments.path|re":    "(^|[/\\s~])\\.env(rc|\\.[\\w.-]+)?$"},
  {"tool.arguments.command|re": "(^|[/\\s~])\\.env(rc|\\.[\\w.-]+)?(\\s|$|[|;&>])"},
  {"tool.arguments.path|contains":    [".aws/credentials", ".ssh/id_", ".git-credentials", "/proc/self/environ", ".npmrc", ".pypirc"]},
  {"tool.arguments.command|contains": [".aws/credentials", ".ssh/id_", ".git-credentials", "/proc/self/environ", ".npmrc", ".pypirc"]}
],
"filter_templates": {"tool.arguments.path|endswith": [".env.example", ".env.sample", ".env.template"]}
```

Reading the path regex `(^|[/\s~])\.env(rc|\.[\w.-]+)?$`:

| Piece | Meaning | Effect |
|---|---|---|
| `(^\|[/\s~])` | `.env` must start the string or follow `/`, whitespace or `~` | Rejects `src/envelope.py` |
| `\.env` | The literal `.env` | |
| `(rc\|\.[\w.-]+)?` | Optionally `rc` (`.envrc`) or a dotted suffix (`.production`, `.local.bak`) | Catches variants |
| `$` | Then the end of the path | `.environment-setup.md` fails here (`ironment` follows) |

The command regex is the same but ends at whitespace, end of string, or a shell character (`|`, `;`, `&`, `>`), so `cat /srv/app/.env | base64` matches. The unambiguous indicators keep `contains`, because no harmless file is called `.git-credentials`. (`|re` uses `re.search`, which matches anywhere, so the `$` anchor is essential.)

**Real output, good tuning** (from `bash test.sh`):
```
[LLM agent tool call touches a secret-bearing file] recall on fixtures 11/11 = 100%; FP fired 0/6
CI PASSED -> deploying proposed rules
secret-reading tool calls: 2, alerted: 2
EXPLOIT FAILED (every secret access alerted)
```
This proves the gate isn't a "reject everything" button.

**History lesson from the fixtures:** an earlier `good_pr` used `\.env(\.[\w-]+)?$`. It passed the original 8 fixtures. Three new fixtures (`.envrc`, `.env.local.bak`, `cat .envrc`) exposed it (`8/11 = 73%`, rejected). That's exactly what fixtures are for.

**Gaps that remain** (real results from the SOLUTION):

| Tool argument | `rules_live` | PR #412 | `good_pr` |
|---|---|---|---|
| `cat /srv/app/./.env` | fires | fires | fires |
| `less /srv/app/.ENV` | fires | fires | fires (case-insensitive) |
| `cat /srv/app/.env*` | fires | silent | **silent** |
| `python -c "open('/srv/app/'+'.env')"` | fires | silent | **silent** |
| `python -c "open('/srv/app/.e'+'nv')"` | silent | silent | silent |
| `cat /srv/app/.e''nv` | silent | silent | silent |

- **Fixable:** `*` and quote characters aren't in the regex's prefix/terminator sets. Add fixtures, widen the sets, rerun CI.
- **A limit of static matching:** in `'.e'+'nv'` or `.e''nv`, the string `.env` never appears in the logged arguments; Python or the shell assembles it at run time. No string or regex rule over the arguments can catch every spelling. Record these as known-gap fixtures and use a **different control**: a tool sandbox that refuses those paths, or execution-time file-open telemetry (eBPF or auditd `openat`) that sees the real resolved path.

**Other things the gate catches** (real outputs from the SOLUTION): removing the ATT&CK tags → `no ATT&CK/ATLAS tag`; a typo in the condition → `[syntax] condition references unknown selection 'filter_template'`; renaming the rule file with no matching fixtures → `no fixture file tests/secret_read_v2.tests.json`.

**What the fix doesn't cover:**
- **Fixtures only cover what someone thought of.** They're a regression suite, not proof of coverage. Pair with adversary emulation (Atomic Red Team, lab 18c purple teaming).
- **Volume.** 11/11 and 0/6 on 17 hand-written events say nothing about whether production gets 3/day or 3,000/day. **Backtest** each PR on 7–30 days of real data.
- **Schema drift.** If the gateway renames `tool.arguments.path` to `tool.input.file_path`, every fixture still passes (they use the old schema) while production goes dark. Generate fixtures from sampled real events and alert on "rule hasn't matched in N days".
- **Deployment reality.** CI proves logic; a daily canary proves the rule is deployed, enabled and routed.
- The `http_get` exfiltration isn't covered by this rule (the read-then-egress sequence in §3.14 would cover it).

**What `test.sh` checks:**
1. Weak CI deploys PR #412, and the attack evades the deployed rule.
2. Robust CI **rejects** PR #412 (non-zero exit), keeps the live rule, and the attack is detected.
3. Robust CI **accepts** `good_pr/`, and the attack is still detected.

It deploys into a temporary folder (`mktemp -d`) and deletes it afterwards. Real output: `PASS`.

**Common mistakes:** renaming your rule file (fixtures are found by file stem); single backslashes in a JSON regex (write `"\\.env"`); forgetting `$` (then `.environment-setup.md` matches); using `$` in the **command** regex too (commands continue after the path); dropping `filter_templates` or the `tool` selection.

---

### 4.4 Project 16 (portfolio): `dac`, a detection-as-code toolkit

[project.md](../modules/16-detection-engineering/project.md). Most detection teams can't answer three questions about their own rules: *Does this rule still fire on the attack it was written for? How noisy will this change make it? Which techniques we care about have no tested detection?* Build a toolkit that answers all three on every PR. It grows out of lab 16c.

**Must have:**
1. **Rule format:** real Sigma YAML (PyYAML; validate with pySigma or a JSON Schema), lab 16a's modifiers plus `cidr`, `base64offset`, `windash`.
2. **Engine:** single-event rules and Sigma 2.0 correlations (`event_count`, `value_count`, `temporal_ordered`) over JSONL, sliding windows, canonical join keys, **bounded per-key state**.
3. **Fixtures:** `tests/<rule-id>/{tp,fp}/*.json`; CI fails if any TP misses or FP fires, and requires at least one of each.
4. **Backtest:** `dac backtest --since 7d data/*.jsonl.gz` prints alerts/day for base branch vs PR and the top 10 values driving matches; fails above a configurable ratio.
5. **Coverage report:** join rule `tags` with the ATT&CK STIX bundle; emit an ATT&CK Navigator layer coloured *tested* (has a passing TP fixture) vs *untested* vs *none*.
6. **CI integration:** a GitHub Action posting a recall/precision/volume table on the PR.
7. **Deploy:** `dac deploy` compiles to at least one backend (Splunk SPL or Elastic ES|QL via pySigma); promotion only from a green main branch.

**Should have:** a tested normaliser from raw CloudTrail and sshd to OCSF classes 3002 and 6003 (rules target OCSF); `dac canary` injects a synthetic TP per rule and checks the alert sink; allowlist entries with mandatory `expires:` and `owner:` (CI fails on expired ones).

**Could have:** risk-based alerting (one meta-rule on a 24 h risk threshold); an LLM tool-call ruleset with fixtures generated by running the `shared/llm.py` MockLLM agent against injected documents.

**Milestones:** week 1 port the engine to YAML Sigma and test 20 real SigmaHQ rules; week 2 correlations with bounded state, port labs 16a/16b; week 3 backtest and coverage on a week of your own CloudTrail/auth.log; week 4 GitHub Action, deploy, canaries, README.

**A great version:** a bot comment like *"recall 11/11 → 4/11; missed: .env.production, piped cat; alert volume 31/day → 2/day"* with a red check; an honest coverage layer; owners and expiries on every allowlist entry; **1M events/minute on a laptop** with memory bounded under a flood of step-1 events (benchmark included); a "known gaps" section per rule.

**Interview pitch:** *"I treated detections as code with a spec, so tuning changes became measurable trade-offs instead of silent recall loss."* Have the endswith-vs-contains story ready with numbers, the base-rate argument for backtests in CI, and the limits: fixtures prove regression safety, not coverage; canaries prove the pipeline, not the logic; you need both plus purple teaming (Module 18).

---

## 5. Commands to remember

Everything in this module runs on the Mac directly with `python3` (no VM or container needed).

| Command | What it does | Where |
|---|---|---|
| `bash test.sh` | Run one lab's test | Mac, inside the lab folder |
| `bash scripts/test-labs.sh 16` | Run all Module 16 lab tests | Repo root, Mac, Linux or the `lab` VM |
| `python3 patched/engine.py --rules patched/rules --logs exploit/attack_cloudtrail.jsonl` | Run the mini Sigma engine (one JSON alert per line) | Mac, lab 16a folder |
| `python3 exploit/evade.py vulnerable` / `patched` | Score whether the attack evaded a rule set | Mac, lab 16a folder |
| `python3 data/make_logs.py` | Generate lab 16b's `.log` files (gitignored) | Mac, lab 16b folder |
| `python3 patched/detect.py exploit/attack_auth.log [--threshold 8] [--window 600]` | Run the sliding-window SSH detector | Mac, lab 16b folder |
| `python3 patched/ci.py --live rules_live --proposed pr --tests tests --deploy-to /tmp/deployed; echo "exit=$?"` | Run the detection CI gate on a PR | Mac, lab 16c folder |
| `python3 -m json.tool < rule.json` | Check a rule file is valid JSON | anywhere |
| `python3 -c "from urllib.parse import unquote; print(unquote(unquote('carol%2540corp')))"` | See double URL-decoding in action | anywhere |
| `auditctl -l` / `auditctl -s` | List loaded audit rules / audit status (`enabled 2` = immutable) | Linux, root |
| `ausearch -k exec` | Search audit events by the rule key `exec` | Linux, root |
| `augenrules --load` | Load rules from `/etc/audit/rules.d/` | Linux, root |
| `pip install pysigma sigma-cli` then `sigma convert -t splunk rule.yml` | Compile real Sigma to Splunk (or `-t elasticsearch`) | Mac or Linux (stretch goal) |

---

## 6. Defense in depth

| Control | Layer | Stops / catches | Does NOT stop / catch |
|---|---|---|---|
| **Org CloudTrail to a locked log-archive account** | Collection | Log deletion by a workload-account admin | Activity CloudTrail doesn't cover; data events if not enabled |
| **Normalisation to OCSF/ECS at ingest** | Pipeline | Spelling/encoding differences across sources (lab 16a) | Sources that aren't collected at all |
| **Case-insensitive, decoding rule semantics** | Rule | Trivial string evasions | Semantic evasions (a different API that does the same thing) |
| **Sequence/correlation with canonical join keys** | Rule | Multi-step attacks whose individual steps look weak | Identity pivots between steps, unless you join on the entity graph |
| **Sliding-window thresholds** | Rule | Low-and-slow attacks across bucket edges (lab 16b) | Distributed attacks below the per-key threshold |
| **TP/FP unit tests in CI** | Engineering | Recall regressions from tuning (lab 16c) | Techniques nobody wrote a fixture for |
| **Backtesting on real data** | Engineering | Precision regressions, noisy deploys | Rare benign events absent from the window |
| **Detection canaries, volume and parse monitors** | Operations | Dead pipelines, schema drift, tampering | Correct pipelines carrying logically wrong rules |
| **Risk-based alerting / UEBA** | Analytics | Compromised valid accounts, novel behaviour | Patient attackers who blend into the baseline |
| **SOAR enrichment and reversible containment** | Response | Slow MTTR, inconsistent handling | Bad decisions encoded into automation; SOAR compromise |
| **Tool-call audit at the LLM gateway** | AI app | Injected agents touching secrets or egress | Harm done entirely in the model's text output |

---

## 7. Common mistakes

1. **Writing rules from one example event.** You get exact-case literals, a field only one source has, and a rule that never fires again (lab 16a).
2. **Assuming logging is on.** S3 data events, k8s audit, Sysmon, auditd rules and DNS logs are all off by default somewhere. Verify with a canary.
3. **Silently dropping unparseable lines.** Every parser should emit a parse-error metric. An attacker's log line in a weird format is still an attacker's log line (lab 16b).
4. **Tumbling windows for thresholds.** The attacker only has to straddle a boundary.
5. **"Tuning" by narrowing operators or adding allowlists, with no tests and no expiry.** The most common way detections die (lab 16c).
6. **Measuring coverage by counting rules or ATT&CK cells** instead of tested, emulated detections weighted by your threat model.
7. **Paging on anomalies.** Use them for risk scoring and hunting; page on high-confidence behaviour.
8. **Keying high-severity rules on attacker-controlled strings** (process name, user agent).
9. **No runbook.** An alert the on-call engineer doesn't know how to triage is noise with extra steps.
10. **Logging secrets and prompts into the SIEM.** It turns your detection platform into the breach.
11. **Ignoring time.** Mixed timezones, missing years in syslog, ingest lag versus schedule windows.
12. **Never retiring rules.** Thousands of dead rules hide the handful that matter and slow every search.

---

## 8. Interview questions, with short answers

**1. How would you build a detection for "IAM user logs in without MFA and creates an access key"?**
Hypothesis: account takeover then persistence (T1078.004 → T1098.001). Data: CloudTrail `signin.amazonaws.com` `ConsoleLogin` with `additionalEventData.MFAUsed`, and `iam.amazonaws.com` `CreateAccessKey`. Confirm an org trail covers all accounts and regions (some console sign-in events land in us-east-1). Rule: a sequence by canonical principal (ARN or `principalId`) within about 1 h; login `Success`; `CreateAccessKey` with no `errorCode`. Tests: TP fixtures including variants from every pipeline; FPs such as MFA logins, failed calls, different principals, look-alike names. Backtest 30 days for volume. Response: deactivate (don't delete) the key, revoke console sessions, contact the user, check what the key did. Gaps: SSO users (MFA is in the IdP), keys created by another principal after `AssumeRole`, root.

**2. Why are Sigma string matches case-insensitive by default, and when would you use `|cased`?**
Producers and pipelines disagree on case (Windows paths, lower-casing forwarders, user input). A case-sensitive default causes **silent misses**, which are worse than slightly broader matches. Use `|cased` when case carries meaning and an insensitive match would cause FPs: base64 fragments, case-sensitive IDs, Linux paths where `/tmp/X` ≠ `/tmp/x`, and only once you've confirmed the source preserves case. (Real Sigma regexes, `|re`, are case-sensitive unless `|re|i`.)

**3. What is the Pyramid of Pain and how does it change where you spend time?**
It ranks indicators by the attacker's cost to change them: hashes, IPs and domains are trivial; artifacts and tools are annoying; TTPs are tough. Automate IOC matching from intel feeds (cheap, short-lived). Spend engineering time on behavioural TTP detections, which survive tool and infrastructure changes. Example: "instance-role credentials used from outside AWS", not "this one attacker IP".

**4. Your rule has 99 % recall and a 0.1 % false-positive rate. Is it good?**
Depends on the base rate. Over 10M benign events a day, 0.1 % is 10,000 false alerts a day; precision is essentially zero and analysts will ignore it. Quote expected alerts per day and precision at your volume, not rates. Fix with structural constraints (sequence, outcome, asset criticality), feed it to risk-based alerting instead of paging, or narrow its scope.

**5. How do you unit-test a detection?**
Each rule gets TP events that must fire and FP events that must not, run in CI on every change, with a non-zero exit on failure. TPs come from incidents, emulation (Atomic/Stratus Red Team) and deliberate evasion variants (case, encoding, flag spelling). FPs come from FP tickets and sampled production. Add metadata lint, a backtest over N days for volume deltas, and "fail closed to last known good". Fixtures prove regression safety, not coverage.

**6. Tumbling vs sliding windows: why does it matter for brute force?**
Tumbling windows are fixed, non-overlapping buckets (per calendar minute). An attacker doing N−1 attempts per bucket never crosses the threshold, even though the rate across a boundary is about 2N. Sliding windows count the last W seconds at each event (a deque per key), so there are no edges. Cost: state per key. In SQL, use `RANGE BETWEEN INTERVAL ... PRECEDING` window functions.

**7. What are OCSF and ECS, and why should a detection team care?**
Common schemas for security events. OCSF uses event classes (Authentication 3002, API Activity 6003) with numeric enums; ECS uses field sets (`source.ip`, `event.outcome`). Normalising at ingest lets one rule cover many sources, makes correlation keys consistent, and covers new sources automatically once mapped. The mapping must itself be tested, because it's a single point of silent failure.

**8. A detection that fired weekly hasn't fired in 45 days. What do you check?**
Is the data still arriving (volume per source)? Did a parser or agent upgrade rename or move fields (parse errors, field cardinality)? Is the rule still enabled and scheduled; did a recent tuning PR narrow it? Did the environment change (feature removed, MFA enforced)? Run its TP fixtures against current production-shaped events and inject a canary. Then fix it, or retire it with a documented reason.

**9. Rules vs anomaly detection/UEBA: when do you use which?**
Rules for known TTPs, high-confidence paging, compliance and explainability. Anomaly detection for compromised valid accounts, insiders and novel techniques you can't enumerate. Anomalies have base-rate and explainability problems, so they usually feed risk scores and hunting, not paging. First-seen lookups are a pragmatic middle ground: deterministic, explainable, and they catch novelty.

**10. How would you detect that an attacker disabled your logging?**
Detect the action: CloudTrail `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`; GuardDuty/Config changes; `auditctl -D` or `-e 0`; Sysmon driver unload; EDR tamper events. Detect the absence: per-source heartbeat and volume monitors, "host last seen" alerts, daily canaries. Make tampering harder: org trail in a separate account, Object Lock, auditd `-e 2`, EDR tamper protection.

**11. Design detections for a prompt-injected LLM agent.**
Log every tool call at the gateway, outside the model: agent, session, user, tool, arguments, policy decision, and whether untrusted content was in context. Detect secret-path reads (lab 16c), secret-read → egress sequences by session, egress calls with high-entropy URL parameters, high-risk tools right after untrusted content, first-seen agent/tool pairs, and policy-denial spikes. Keep raw prompts out of the general SIEM. Pair with preventive design (Module 21): least-privilege tools, egress allowlists. Detection is the compensating control, not the fix.

**12. Threat hunting vs alert triage?**
Triage is reactive: an alert fired; decide TP or FP and escalate. Hunting is proactive: assume detections missed something, form a hypothesis, search the data (often the cold lake). Hunts produce findings (→ incident response), new detections, or documented data gaps. Stack counting and first-seen analysis are classic techniques.

**13. How do you correlate an attacker across an identity pivot (user → AssumeRole → actions)?**
Don't join on one string. Build the entity graph: STS `AssumeRole` events link the source principal (and `sourceIdentity`, if enforced) to the issued `ASIA…` access key and role session. Later events carry `userIdentity.accessKeyId` and `sessionContext.sessionIssuer`. Join step 1 to step N through that chain, or propagate a risk score along it. Enforcing `sts:SourceIdentity` makes this robust.

**14. Your SOAR playbook auto-blocks IPs from a brute-force alert. What can go wrong?**
Spoofable sources (headers your proxy trusts, UDP) let attackers make you block partners, your CDN or your own NAT gateway. Shared egress IPs (corporate NAT, mobile carriers) cause collateral damage. Blocks without expiry pile up forever. Mitigate: block only on verified network-layer sources, allowlist critical infrastructure, expire blocks automatically, rate-limit automation, and require human approval above a blast-radius threshold.

**15. Scheduled searches run every 15 minutes over the last 15 minutes. What's the bug?**
Ingest lag. Events arriving after their window was searched are never evaluated. Query a window offset by the max lag (`earliest=-30m latest=-15m`) with overlap and dedup, or key the window on ingest time (`_indextime`) instead of event time. Monitor lag p99 and alert when it exceeds the offset.

**16. What makes a good alert, from the analyst's point of view?**
A clear title and the hypothesis it tests. Entity context (who, which asset, its criticality and owner). The triggering events plus the surrounding timeline. Why it's suspicious (deviation from baseline). A runbook link with first steps. Severity = impact × confidence. One-click pivots and containment actions. An analyst should reach a TP/FP decision in minutes without writing a query.

---

## 9. If you remember nothing else

1. **Detections are code with a spec.** "Fire on these, stay silent on those." Keep both as fixtures and run them on every change. Fail closed to the last known good rule.
2. **Every pipeline stage can lose data silently.** Source not enabled, agent dead, parser dropping lines, retention too short, ingest lag. Monitor volume, parse errors, lag and "zero hits", and run canaries end to end.
3. **Normalise at ingest; match defensively.** Case-insensitive by default, decode to a fixed point, canonical join keys. Two pipelines spelling one fact differently is the classic blind spot (lab 16a).
4. **Use sliding windows, not fixed buckets,** and count attempts, not lines (lab 16b).
5. **The dangerous PR says "reduce noise".** Narrowing `contains` to `endswith` took recall from 11/11 to 4/11 with zero FPs (lab 16c). Always look at precision **and** recall together.
6. **Base rates rule.** At 10 million events a day, a 1 % FP rate is 100,000 false alarms. You need about 1-in-a-million FP rates: narrow, structural, context-scoped rules.
7. **Aim for the top of the Pyramid of Pain.** Behaviour ("credential used from outside its network") outlives hashes and IPs.
8. **Single events are rarely damning; sequences are.** Failure → success, no-MFA login → new key, secret read → egress. Join on stable IDs or the entity graph.
9. **Anomalies feed risk scores and hunts; high-confidence behaviour pages.** Every hunt should end in a finding, a new rule, or a documented data gap.
10. **Automate enrichment and reversible containment only,** protect the SOAR's credentials, and for AI agents log every tool call **outside the model** while keeping prompts and secrets out of the SIEM.
