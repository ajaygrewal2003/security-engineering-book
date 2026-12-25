# Module 16 — Detection Engineering

> Prevention fails. Every control in Parts I–III has a bypass, a misconfiguration or a zero-day waiting for it, and every mature security program assumes breach. Detection engineering is the discipline of turning raw telemetry into **high-signal, tested, version-controlled alerts** that fire when an attacker is in your environment and stay quiet when they aren't. To a software engineer it should feel familiar: detections are code, logs are an API with a schema, alerts are a product with users (on-call analysts), and false positives are bugs. This module teaches you to build the pipeline, write the rules, test them like code, and measure whether they work.

## Learning objectives

By the end of this module you will be able to:

- **Explain** the end-to-end telemetry pipeline (sources → collection → normalisation → storage → detection → response) and where each stage silently loses data.
- **Choose** telemetry sources for a threat: EDR, auditd, Sysmon, CloudTrail, Kubernetes audit, application logs, Zeek, and LLM tool-call audit logs.
- **Map** detections to MITRE ATT&CK and reason about their durability with the Pyramid of Pain.
- **Write** Sigma-style rules with field modifiers and conditions, plus correlation and sequence rules with join keys and time windows.
- **Test** detections like code, with true-positive and false-positive fixtures, CI gates and backtesting.
- **Measure** detection quality with precision, recall and alert volume, and reason about alert fatigue quantitatively.
- **Design** a detection lifecycle: hypothesis → data → rule → test → deploy → tune → retire.
- **Contrast** rules, anomaly detection and UEBA, and know when each is the right tool.
- **Detect** application-level and AI-level abuse, including prompt-injected agents, from tool-call audit logs.

## Prerequisites

- Modules 01 (threat modeling), 03 (Linux internals), 09 (authn/authz) and 13 (cloud security). You should know what CloudTrail, IAM principals and sshd are.
- Python 3.10+. Every lab is stdlib-only and offline.
- Optional, for stretch goals: `pip install pysigma sigma-cli`, Docker for an ELK/OpenSearch or Splunk free trial, and Zeek.

---

## 1. Mental model: detection is a data product with an adversarial user

As a software engineer you already know observability: logs, metrics, traces, dashboards, SLO alerts. Detection engineering reuses that machinery with one huge difference: **the thing you're trying to observe is actively trying not to be observed**, and it reads your documentation.

```
             SRE alerting                         Security detection
   ┌───────────────────────────────┐    ┌──────────────────────────────────────┐
   │ Failure is accidental          │    │ "Failure" is an intelligent adversary │
   │ Signal is usually loud (5xx↑)  │    │ Signal is deliberately quiet          │
   │ Base rate of incidents: high-ish│   │ Base rate: tiny (1 bad in 10^6 events)│
   │ False negative = slow page     │    │ False negative = breach goes unseen   │
   │ Schema changes = broken dash   │    │ Schema changes = silent blind spot    │
   └───────────────────────────────┘    └──────────────────────────────────────┘
```

The whole module hangs on one pipeline:

```
  ┌──────────── SOURCES ─────────────┐   ┌─ COLLECT ─┐  ┌── NORMALISE ──┐  ┌── STORE ──┐  ┌─ DETECT ─┐  ┌─ RESPOND ─┐
  │ EDR / Sysmon / auditd  (host)    │   │ agents    │  │ parse         │  │ SIEM hot  │  │ rules    │  │ triage    │
  │ CloudTrail / k8s audit (control) │──►│ syslog    │─►│ map to schema │─►│ tier      │─►│ correl.  │─►│ SOAR      │
  │ App + auth logs        (app)     │   │ S3/SQS    │  │ (OCSF / ECS)  │  │ data lake │  │ anomaly  │  │ case mgmt │
  │ Zeek / VPC flow / DNS  (network) │   │ Kafka     │  │ enrich (geo,  │  │ (cold,    │  │ hunting  │  │ IR (M17)  │
  │ LLM gateway tool calls (AI)      │   │ OTel      │  │ asset, user)  │  │ cheap)    │  │          │  │           │
  └──────────────────────────────────┘   └───────────┘  └───────────────┘  └───────────┘  └──────────┘  └───────────┘
        ▲ coverage gaps                    ▲ drops,         ▲ parse errors,    ▲ retention,    ▲ FP/FN        ▲ fatigue
          (unlogged APIs,                    backpressure,    schema drift,      cost-driven     (this module)  (MTTR)
           disabled agents)                  clock skew       wrong timezone     sampling
```

Every arrow is a place where data disappears **without an error**. Labs 16a and 16b are both, at heart, about the normalise stage: two pipelines rendering the same fact differently, and a parser that silently drops lines it can't read.

> **Interview tip:** When asked "how would you detect X?", walk the pipeline left to right. What source records X? Is it enabled and collected? What fields identify X? What normal behaviour looks like X? How do you test the rule? Who responds and with what context? That structure alone puts you ahead of most candidates.

---

## 2. Telemetry sources: what each one actually sees

### 2.1 How it works

Each source sits at a different layer and records a different *kind* of truth:

| Source | Layer | Records | Typical fields | Blind to |
|---|---|---|---|---|
| **EDR** (CrowdStrike, Defender, SentinelOne, osquery+) | kernel/host | process start/exit, file writes, network connects, module loads, often with parent chain | `process.pid`, `process.parent`, `command_line`, `hash`, `user` | anything not on a host with an agent; encrypted payload contents |
| **Sysmon** (Windows) | kernel (ETW + driver) | EID 1 process create, 3 network, 7 image load, 8 CreateRemoteThread, 10 ProcessAccess (LSASS!), 11 file create, 13 registry, 22 DNS | `Image`, `CommandLine`, `ParentImage`, `Hashes`, `TargetImage`, `GrantedAccess` | depends entirely on the config XML; the default config is near-useless |
| **auditd** (Linux) | kernel audit subsystem | syscalls matching rules (`execve`, `connect`, `open` on watched paths), with `auid` (login uid survives `sudo`) | `type=SYSCALL`, `syscall=59`, `exe`, `auid`, `uid`, `key` | anything you didn't write a rule for; high volume if rules are broad |
| **CloudTrail** (AWS) | cloud control plane | every management API call (+ optional data events: S3 object, Lambda invoke) | `eventName`, `eventSource`, `userIdentity`, `sourceIPAddress`, `requestParameters`, `errorCode` | **data events off by default** (S3 GetObject!), in-instance activity, ~5–15 min delivery delay |
| **Kubernetes audit** | k8s API server | every API request at the configured level (Metadata/Request/RequestResponse) | `verb`, `objectRef.resource`, `user.username`, `sourceIPs`, `requestObject` | `kubectl exec` *contents*, container-internal syscalls, kubelet direct calls |
| **App logs** | application | business events: login, password reset, role change, export, payment | whatever devs wrote, often unstructured | everything devs didn't log; often lacks user/session/IP |
| **Zeek / NSM** | network | connection logs, DNS, HTTP, TLS (SNI, JA3/JA4), files, x509 | `conn.log` uid, `id.orig_h`, `id.resp_p`, `duration`, `orig_bytes` | encrypted payloads, east-west traffic you don't tap, cloud-native service traffic |
| **VPC Flow Logs** | network (cloud) | 5-tuple + bytes + accept/reject per interface | `srcaddr`, `dstaddr`, `dstport`, `action`, `bytes` | DNS to AmazonProvidedDNS (use Route 53 Resolver logs), payloads |
| **LLM gateway / tool-call audit** | AI app | prompts, completions, tool calls with arguments, policy decisions | `agent.id`, `session`, `tool.name`, `tool.arguments`, `decision` | the model's "reasoning"; content of tools that run out of band |

### 2.2 How it breaks

- **Not enabled.** CloudTrail S3 data events, k8s audit (off by default on many self-managed clusters), Sysmon not deployed, auditd with no rules. Coverage you assume but don't have is the most common real-world gap.
- **Not collected.** The agent is installed but crashed, a forwarder is backpressured, a lambda shipping logs is throttled. The fix is to monitor **volume per source per host** (§9.4).
- **Truncated.** Windows command lines over 8 KB, syslog message size limits (1 KB on some UDP relays), k8s audit at `Metadata` level dropping the request body.
- **Attacker-controlled.** Attackers clear logs (`wevtutil cl`, `history -c`, `StopLogging` on CloudTrail, `DeleteTrail`), tamper with agents, or simply use a path that isn't logged (in-memory execution, cloud APIs with no CloudTrail coverage).
- **Spoofable fields.** `userAgent`, `X-Forwarded-For`, process names (`cp /bin/bash /tmp/sshd`), Kerberos ticket fields. Never key a high-confidence rule on attacker-controlled strings alone.

### 2.3 Concrete example: one attack, four vantage points

An attacker gets a shell in a container and reads the instance role's credentials from IMDS:

```
  EDR/auditd (node)     : execve("/usr/bin/curl", ["curl","http://169.254.169.254/latest/meta-data/iam/..."]) auid=4294967295
  Zeek / flow logs      : 10.0.3.14:43122 -> 169.254.169.254:80  (often NOT visible: link-local, never leaves the host)
  k8s audit             : nothing (no API server call)
  CloudTrail (later)    : AssumedRole/node-role/i-0abc... calls s3:ListBuckets from 203.0.113.9 (not an AWS IP!)
```

The **best** detection is the last one (GuardDuty's `InstanceCredentialExfiltration` logic: instance-role credentials used from outside the instance's network). It survives the attacker changing tools, because it keys on *what the credential is and where it's used*. That's why §4 matters.

> **In production:** Build a **data source inventory**: a table of source → owner → enabled? → collected? → retention → fields → which ATT&CK data components it covers. MITRE publishes "data components" for every technique, so you can compute which techniques are *even theoretically* detectable with what you collect.

### 2.4 Configuring the high-value sources

**auditd** rules (`/etc/audit/rules.d/50-detect.rules`):

```bash
# every execve by a logged-in user (auid set) -- the backbone of Linux process telemetry
-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=unset -k exec
# persistence locations (lab 17a)
-w /etc/cron.d/ -p wa -k persist_cron
-w /etc/systemd/system/ -p wa -k persist_systemd
-w /etc/ld.so.preload -p wa -k persist_preload
-w /root/.ssh/authorized_keys -p wa -k persist_sshkeys
# credential material
-w /etc/shadow -p r -k cred_read
# make the ruleset immutable until reboot (attacker with root must reboot to change it -- noisy)
-e 2
```

`auid` (the audit login UID) is set at login by `pam_loginuid` and **survives `su`/`sudo`**. That's how you attribute `sudo -i; rm -rf` to the human who logged in.

**Sysmon**: start from a community config (SwiftOnSecurity, olafhartong/sysmon-modular) and *test* that EID 10 (ProcessAccess) on `lsass.exe` is captured with `GrantedAccess`, which is the core signal for credential dumping.

**Kubernetes audit policy** (excerpt):

```yaml
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: ["RequestReceived"]
rules:
  - level: RequestResponse        # who exec'd into what
    resources: [{group: "", resources: ["pods/exec", "pods/attach", "pods/portforward"]}]
  - level: Metadata               # never log secret *values*
    resources: [{group: "", resources: ["secrets", "configmaps"]}]
  - level: RequestResponse        # RBAC changes are privilege escalation
    resources: [{group: "rbac.authorization.k8s.io"}]
  - level: None                   # drop the firehose
    users: ["system:kube-proxy"]
  - level: Metadata
```

**CloudTrail**: an organization trail, all regions, log-file validation on, delivered to a **separate log-archive account** with S3 Object Lock, plus data events for sensitive buckets and Lambda. An attacker with admin in a workload account then can't `StopLogging` the org trail or delete its objects.

---

## 3. Log schemas: OCSF and ECS

### 3.1 Why schemas matter

Without a schema, every rule encodes every source's quirks: `src_ip`, `sourceIPAddress`, `id.orig_h`, `client.ip`, `c-ip`. Five rules for one idea, and each new source silently isn't covered. A schema means **normalise once at ingest, write rules against meaning**.

```
   raw CloudTrail                     raw sshd line                 raw Okta System Log
   {"eventName":"ConsoleLogin",       "Accepted password for        {"eventType":"user.session.start",
    "sourceIPAddress":"1.2.3.4",       bob from 1.2.3.4 port 22"     "client":{"ipAddress":"1.2.3.4"}}
    "responseElements":...}
            │                                  │                               │
            └──────────────┬───────────────────┴───────────────┬───────────────┘
                           ▼                                   ▼
              OCSF Authentication (class_uid 3002)     ECS: event.category=authentication
              activity_id=1 (Logon)                         event.outcome=success
              status_id=1 (Success)                         source.ip=1.2.3.4
              src_endpoint.ip=1.2.3.4                       user.name=bob
              user.name=bob, is_mfa=false                   (custom: mfa.used=false)
```

### 3.2 OCSF vs ECS

| | **OCSF** (Open Cybersecurity Schema Framework) | **ECS** (Elastic Common Schema, merging into OpenTelemetry semantic conventions) |
|---|---|---|
| Model | **Event classes** (`class_uid`) in categories: System Activity (1xxx), Findings (2xxx), IAM (3xxx), Network (4xxx), Discovery (5xxx), Application (6xxx) | Flat-ish **field sets** (`source.*`, `process.*`, `user.*`) plus `event.kind/category/type/outcome` |
| Enums | Numeric `activity_id`, `status_id`, `severity_id` with string captions | Keyword values (`event.outcome: success`) |
| Used by | AWS Security Lake, Splunk, many vendors | Elastic, OTel ecosystem |
| Strength | Precise semantics per class; profiles (cloud, container) | Simple, easy to adopt incrementally |

Practical guidance: pick one, write the mapping as **code with tests** (the same fixture approach as lab 16c), and keep the raw event alongside the normalised one (`raw` / `unmapped` fields) for forensics.

### 3.3 How normalisation breaks (lab 16a)

```python
# pipeline A (native CloudTrail)      pipeline B (legacy syslog forwarder)
"eventName": "ConsoleLogin"            "eventName": "consolelogin"          # lower-cased
"arn": "...:user/dev+ops"              "arn": "...:user/dev%2Bops"          # URL-encoded
"MFAUsed": "No"                        "MFAUsed": "NO"
```

A rule written against pipeline A's spelling doesn't see pipeline B. Worse, a **correlation** across both never joins, because the keys differ. The fix is layered: normalise in the pipeline (canonical case, decode once, a typed schema), **and** write rules defensively (case-insensitive compare, which is Sigma's default for a reason).

> **Pitfall:** Timezones. A syslog line has no year and no timezone, CloudTrail is UTC, and app logs are often server-local. A correlation window of 10 minutes across sources whose clocks disagree by an hour finds nothing. Store `@timestamp` in UTC and keep `event.ingested` separately. The difference is your pipeline latency, worth alerting on.

---

## 4. SIEM architecture and security data lakes

### 4.1 How it works

```
                     ┌───────────────────────────── control: detections-as-code repo ──────────┐
                     │                                                                         │
 sources ─► Kafka / ─►  stream processor ─────────► HOT (SIEM index, 7–90 d) ──► scheduled/     │
            Kinesis    (parse, map OCSF,      │      Splunk, Elastic, Sentinel,   streaming    ──┼─► alerts ─► SOAR ─► case
            OTel coll.  enrich, dedupe,       │      Chronicle                    rules          │
                        route, redact PII)    │                                                 │
                                              └────► COLD (data lake, 1–7 y) ◄── hunting,      ──┘
                                                     S3/GCS + Parquet/Iceberg      backtests,
                                                     queried via Athena/Trino/     IR lookback
                                                     Snowflake/BigQuery
```

- **Streaming detections** evaluate each event (or a small state window) as it arrives: Flink, Kafka Streams, Panther, the Elastic EQL engine, Splunk real-time searches. Latency is seconds. Joins over long windows need state stores.
- **Scheduled detections** run a query every N minutes over the last N+lag minutes. They're easy to write and the norm in Splunk/Sentinel. **Pitfall:** if the schedule window doesn't overlap the ingest lag, late-arriving events are never evaluated. Always query `[now - interval - max_lag, now - max_lag]`, or key on ingest time.
- **Data lake** (Security Lake, Snowflake, Databricks): cheap columnar storage with long retention, used for hunting, backtesting rules against months of data, and IR lookback. Separating storage from the SIEM's per-GB licence is the main economic driver of modern architectures.

### 4.2 How it breaks

| Failure | Mechanism | Effect |
|---|---|---|
| Cost-driven filtering | "Drop DNS logs, they're 40 % of volume" | Exfil-over-DNS and C2 beaconing become invisible |
| Index-time parsing bug | Field extracted wrong after an agent upgrade | Rules silently stop matching; no error anywhere |
| Ingest lag > schedule overlap | Batch arrives 20 min late, query looks back 15 | Events never evaluated |
| Retention shorter than dwell time | Attacker in for 200 days, SIEM keeps 90 | IR can't find initial access |
| Single-tenant log admin | SOC admins can delete indices | Insider or compromised admin erases evidence |

### 4.3 Mitigations

Immutable cold copies (S3 Object Lock), per-source volume monitors, parse-error metrics, ingest-lag SLOs, and a test that runs a **canary event** end to end. Emit a synthetic "detection canary" log every 5 minutes from every source class and alert if its detection doesn't fire. That's the security equivalent of a synthetic health check.

---

## 5. MITRE ATT&CK and the Pyramid of Pain

### 5.1 ATT&CK

ATT&CK is a knowledge base of adversary behaviour organised as **Tactics** (the why: Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Discovery, Lateral Movement, Collection, Command and Control, Exfiltration, Impact) → **Techniques** (the how: T1078 Valid Accounts) → **Sub-techniques** (T1078.004 Cloud Accounts) → **Procedures** (what a specific group actually did). It has Enterprise (Windows/Linux/macOS/Cloud/Containers), Mobile and ICS matrices. **MITRE ATLAS** is the sibling for attacks on ML/AI systems (AML.T0051 LLM Prompt Injection, for example).

Uses for a detection engineer:

1. **Shared vocabulary.** Tag every rule (`attack.t1098.001`) so coverage can be computed.
2. **Coverage mapping.** Which techniques relevant to *your* threat model have zero, one, or tested detections? DeTT&CT and ATT&CK Navigator layers visualise this.
3. **Data source planning.** Each technique lists the data components needed to see it.

> **Pitfall:** "We cover 80 % of ATT&CK" is a vanity metric. One weak rule per technique is not coverage. Coverage means **a tested detection that fires on realistic procedures for that technique in your environment**. Weight by your threat model, not by the size of the matrix.

### 5.2 The Pyramid of Pain (David Bianco)

```
                         ▲  hard for the attacker to change
                        ╱ ╲
                       ╱TTPs╲           behaviour: "credential used from outside its network"
                      ╱───────╲
                     ╱  Tools   ╲       "Mimikatz-like LSASS access pattern"
                    ╱─────────────╲
                   ╱ Network/Host   ╲   "named pipe \\.\pipe\msagent_*", user-agent strings
                  ╱   Artifacts      ╲
                 ╱─────────────────────╲
                ╱    Domain Names        ╲   evil-c2.example
               ╱───────────────────────────╲
              ╱        IP Addresses          ╲  203.0.113.9
             ╱─────────────────────────────────╲
            ╱          Hash Values               ╲   sha256 of the dropper
           ╱───────────────────────────────────────╲
                         trivial to change
```

Detections keyed on the bottom (hashes, IPs) are cheap to write, near-zero false-positive, and expire the moment the attacker recompiles or rotates infrastructure. Detections at the top (TTPs) are expensive, noisier and durable. A healthy program has IOC matching (automated from threat intel) **and** behavioural detections. Your engineering time goes to the top of the pyramid.

---

## 6. Detection-as-code with Sigma

### 6.1 How it works

**Sigma** is a vendor-neutral YAML rule format for log events. A backend (pySigma) compiles it to Splunk SPL, Elastic KQL/EQL/ES|QL, Sentinel KQL, and so on. Structure:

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

**Semantics you must know** (and that lab 16a's engine implements):

| Construct | Meaning |
|---|---|
| map under a selection | **AND** of all key/value pairs |
| list of values for one key | **OR** (any value matches) unless `\|all` |
| list of maps | OR of maps |
| `field\|contains` / `startswith` / `endswith` | substring operators; wildcards `*` in plain values mean the same |
| `field\|re` | regex (anchoring is your job); **case-sensitive** in real Sigma unless you add `\|i` (`\|re\|i`). The lab engine ignores case here too unless `\|cased` |
| `field\|cidr`, `\|base64offset`, `\|windash`, `\|exists` | specialised modifiers (CIDR, all three base64 alignments, `-` vs `/` flags, presence) |
| `field: null` | field absent or empty |
| string comparison | **case-insensitive by default**; `\|cased` opts in to exact case |
| `condition` | boolean over selection names: `and`, `or`, `not`, `1 of selection_*`, `all of them` |

Sigma 2.0 adds **correlation rules** (`event_count`, `value_count`, `temporal`, `temporal_ordered`) that reference other rules by name, grouped by fields over a timespan. That's the standard form for lab 16a's sequence and lab 16b's threshold.

### 6.2 The engine, mechanically

Lab 16a ships `patched/engine.py` (lab 16c reuses an identical copy as `minisigma/engine.py`). Its core is three functions. Read them:

```python
def match_value(log_value, rule_value, mods):
    op = next((m for m in mods if m in OPERATORS), "equals")
    ...
    lv = apply_transforms(str(log_value), mods)     # urldecode (to fixed point), lower, strip
    rv = apply_transforms(str(rule_value), mods)
    if op == "re":
        return re.search(rv, lv, 0 if "cased" in mods else re.IGNORECASE) is not None
    if "cased" not in mods:
        lv, rv = lv.casefold(), rv.casefold()       # Sigma default: case-insensitive
    return {"equals": lv == rv, "contains": rv in lv,
            "startswith": lv.startswith(rv), "endswith": lv.endswith(rv)}[op]

def match_selection(event, selection):              # map = AND, list = OR
    for spec, expected in selection.items():
        field, mods = parse_field_spec(spec)        # "a.b|contains|all"
        values = expected if isinstance(expected, list) else [expected]
        hits = [match_value(get_field(event, field), v, mods) for v in values]
        if not (all(hits) if "all" in mods else any(hits)):
            return False
    return True
```

The condition is parsed by a recursive-descent parser into a tree (`expr := term (or term)*`, `term := factor (and factor)*`, `factor := not factor | (expr) | 1 of pat | NAME`), giving `not` > `and` > `or` precedence like real Sigma.

The sequence evaluator keeps **per-join-key partial matches**:

```
 event stream (time-sorted) ─►  key = canon(event[by])
                                 state[key] = [(start_t, next_step, events), ...]
                                 for each partial: expire if t - start_t > within
                                                   advance if event matches steps[next_step]
                                                   emit alert when next_step == len(steps)
                                 if event matches steps[0]: open a new partial
```

That's a tiny version of what Splunk's `transaction`, Elastic EQL `sequence by user.name with maxspan=1h [...] [...]` and Sigma `temporal_ordered` correlations do. The memory cost is O(open partials). In a streaming engine you bound it with the window and a per-key cap, or an attacker can flood step 1 to exhaust state.

### 6.3 How rules break: the evasion catalogue

| Weakness | Example | Evasion | Fix |
|---|---|---|---|
| Exact case | `eventName\|cased: ConsoleLogin` | pipeline lower-cases | default case-insensitive; normalise at ingest |
| No decoding | match `ConsoleLogin` | `Console%4Cogin` | `urldecode` to a fixed point; decode at ingest |
| Raw join key | `by: userIdentity.arn` | `%2B` vs `+` | canonicalise the key |
| `endswith` on a mid-string token | `CommandLine\|endswith: '.env'` | `cat .env \| base64` | `contains` or an anchored regex |
| Process name match | `Image\|endswith: '\\mimikatz.exe'` | rename the binary | match behaviour (`GrantedAccess` to LSASS), `OriginalFileName`, hash |
| Flag spelling | `-enc` | `-EncodedCommand`, `/enc`, `-e^nc`, Unicode dashes | `\|windash`, regex on normalised command line |
| Field missing | `ParentImage: ...` | event source doesn't populate it | require field existence and alert on its absence |
| Fixed time buckets | 5 per calendar minute | 3/minute forever | sliding windows (lab 16b) |

### 6.4 Version control and review

A detection repo looks like any service repo:

```
detections/
  rules/aws/console_nomfa_then_accesskey.yml
  rules/linux/ssh_bruteforce_then_success.yml
  tests/aws/console_nomfa_then_accesskey/{tp,fp}/*.json      # fixtures
  pipelines/ocsf_cloudtrail.yml                               # field mappings
  .github/workflows/ci.yml                                    # lint, unit test, backtest, deploy
  CODEOWNERS                                                  # detection owners review changes
```

PR review asks: which hypothesis does this rule test? What fixtures prove it? What's the backtested alert volume? What's the runbook? Who owns it?

---

## 7. Testing detections: unit tests, CI and backtests

### 7.1 How it works

A detection has a specification: the set of events it should match and the set it should not. Encode both:

```json
{
  "rule": "llm_agent_secret_read.json",
  "true_positives":  [{"name": ".env.production read", "event": {...}}, ...],
  "false_positives": [{"name": "docs/.environment-setup.md", "event": {...}}, ...]
}
```

CI then runs four gates (lab 16c's `patched/ci.py`):

```
 PR ─► [1 syntax] ─► [2 metadata: id, level, ATT&CK tag, owner] ─► [3 fixtures: TP all fire, FP none fire]
                                                                         │
                      ┌──────────────────────────────────────────────────┘
                      ▼
               [4 backtest on 7–30 d of real data: alert count Δ, top-N matching values]
                      │ pass                                     │ fail
                      ▼                                          ▼
                 deploy (staged: "test" status ─► stable)   keep LAST KNOWN GOOD live
```

### 7.2 How it breaks (lab 16c)

The PR that blinds you is never labelled "disable detection". It's labelled "reduce noise":

```diff
-      {"tool.arguments.path|contains": [".env", ".aws/credentials", ".ssh/id_", ".git-credentials", "/proc/self/environ", ...]},
+      {"tool.arguments.path|endswith": ["/.env", "/credentials", "/id_rsa", "/id_ed25519"]},
```

The rule parses, the diff looks reasonable, and the noise disappears. Recall drops from 11/11 to 4/11. A syntax-only CI merges it. The unit-tested CI prints:

```
recall on fixtures 4/11 = 36%; FP fired 0/6
  - MISSED true positive: environment-specific dotenv (.env.production)
  - MISSED true positive: shell cat piped to base64
  ... (five more misses)
CI FAILED -> proposed rules REJECTED, live rules remain deployed
```

### 7.3 Where fixtures come from

1. **Real incidents.** Every incident's telemetry becomes a TP fixture (sanitised). Every false-positive ticket becomes an FP fixture.
2. **Adversary emulation.** Atomic Red Team tests, Stratus Red Team (cloud), and lab 18c's purple-team flow generate realistic TPs.
3. **Sampled production.** Pull random real events for the rule's log source as an FP corpus; it also catches schema drift.
4. **Evasion variants.** For every TP, write the case, encoding and spacing variants you can think of (§6.3). That's exactly lab 16a's attack corpus.

> **In production:** Also test the **negative space of the pipeline**: a "detection canary" per rule category that injects a known TP into the live pipeline daily and asserts an alert was created. Unit tests prove the rule logic. Canaries prove the rule is deployed, enabled, receiving data and routing alerts.

---

## 8. The detection lifecycle

```
  ┌────────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐
  │ HYPOTHESIS │──►│   DATA   │──►│   RULE   │──►│   TEST   │──►│  DEPLOY  │──►│   TUNE   │──►│  RETIRE  │
  └────────────┘   └──────────┘   └──────────┘   └──────────┘   └──────────┘   └──────────┘   └──────────┘
   threat model,    is it logged?   Sigma/SQL/     TP + FP         staged:        FP review,     no longer
   intel report,    collected?      EQL; ATT&CK    fixtures,       "test" status  allowlists     relevant,
   incident,        parsed?         tag; severity; backtest,       → shadow mode  w/ expiry,     superseded,
   red team         retention?      runbook        emulation       → paging       recall check   or data gone
        ▲                                                                              │
        └───────────────────────────── feedback: misses from IR & purple team ─────────┘
```

1. **Hypothesis.** One falsifiable sentence: "An attacker who phishes an IAM user without MFA will log in to the console and create an access key within an hour for persistence." It comes from the threat model (Module 01), threat intel, an incident, or a red-team finding.
2. **Data.** Which source records it? Is it enabled everywhere (all accounts, all regions)? What's the ingest latency? Write this down. "We can't detect X because Y isn't logged" is a legitimate, valuable output.
3. **Rule.** Encode the behaviour. Pick severity by **impact × confidence**. Attach a **runbook**: what to check, how to contain, who to escalate to.
4. **Test.** Fixtures plus backtest. Ship with known gaps documented.
5. **Deploy** in stages. *Shadow mode* first: alerts go to a review queue, not the pager, for 1–2 weeks. Measure.
6. **Tune.** Every FP gets a disposition. Fixes go into the rule **with a fixture** and, for allowlists, an **expiry date and owner**. An allowlist entry without expiry is a permanent blind spot ("`svc-backup` is allowed to do X" is exactly the account an attacker will use).
7. **Retire.** Rules that haven't fired in 12 months *and* can't be validated by emulation, rules whose data source is gone, rules superseded by a better one. A rule that can't fire still costs compute and attention, and gives false confidence.

---

## 9. Alert quality: precision, recall, fatigue

### 9.1 The metrics

```
                         actually malicious      actually benign
   alert fired           TP                      FP
   no alert              FN                      TN

   precision = TP / (TP + FP)     "when it pages, how often is it real?"
   recall    = TP / (TP + FN)     "of the real attacks, how many did we catch?"
```

### 9.2 Base-rate arithmetic: why a 99 %-accurate rule is useless

Suppose 10 million events a day, 10 of them truly malicious. A detector with 99 % recall and a 1 % false-positive rate fires on `0.99 × 10 + 0.01 × 9,999,990 ≈ 100,010` events. Precision is `9.9 / 100,010 ≈ 0.0001`. Analysts see 10,000 false alarms per real one, stop looking, and the real one is missed anyway.

You need a false-positive **rate** around 1e-6 or better per event, which is why good rules are narrow, structural (sequence, join, outcome), and scoped by context (asset criticality, identity type).

### 9.3 Alert fatigue as a system property

- Track per rule: alerts/day, true-positive rate (from analyst dispositions), median time-to-triage, and the % auto-closed.
- Budget: an analyst can deeply triage perhaps 10–20 alerts per shift. If the total volume exceeds the team's capacity, you're not detecting anything. You're sampling.
- Prefer **fewer, higher-fidelity alerts with rich context** (who, what asset, what happened before and after, a link to the runbook) over many thin ones.
- Use **risk-based alerting**: low-fidelity rules don't page. They add risk score to an entity (user/host), and you alert when an entity's aggregate risk crosses a threshold within a window. Splunk RBA and Elastic's entity risk scoring both work this way.

### 9.4 Detections for the detections

| Health signal | Catches |
|---|---|
| Events/min per source per host vs a baseline | dead agents, broken forwarders, `StopLogging` |
| Parse-error rate per sourcetype | format change after upgrade (lab 16b's ISO timestamps) |
| `event.ingested - @timestamp` p99 | pipeline lag exceeding schedule overlap |
| Rule hit count = 0 for N days | broken field names, schema drift |
| Daily canary detection fired | end-to-end pipeline integrity |
| CloudTrail `StopLogging`, `DeleteTrail`, `PutEventSelectors`; `auditctl -D`; Sysmon driver unload | attacker tampering |

---

## 10. Correlation and sequence detections

### 10.1 How it works

Single events are rarely damning. **Combinations** are: failures *then* success (lab 16b), no-MFA login *then* key creation (lab 16a), new OAuth app consent *then* mailbox export, pod exec *then* outbound connection to a new ASN.

Three shapes:

```
 threshold      ─ count(events) ≥ N   grouped by key   within window W
 sequence       ─ A then B (then C)   same key         within W        (ordered)
 temporal / co-occurrence ─ A and B   same key         within W        (any order)
 value_count    ─ count(DISTINCT field) ≥ N  by key    within W        (spraying: many users, one IP)
```

### 10.2 How correlations break

- **Join keys diverge** across sources (lab 16a). Canonicalise, or join on a stable ID (`principalId`, `accessKeyId`, session ID) rather than a display string.
- **Tumbling windows** have edges (lab 16b). Use sliding windows, or overlap the tumbling ones.
- **Out-of-order events.** Logs from many hosts arrive unsorted. Sort by event time with a lateness allowance (streaming watermarks).
- **Pivot gaps.** The attacker changes identity between steps (`AssumeRole`) or IP between steps. Correlate on the *entity graph* (session → role → original principal via `sourceIdentity` or STS `AssumeRole` events), not one field.
- **State exhaustion.** Unbounded per-key state is a DoS vector on your detection pipeline.

### 10.3 Example in three query languages

The same lab 16b logic:

```sql
-- SQL (Athena/Trino) over an OCSF authentication table
WITH f AS (
  SELECT src_ip, time,
         COUNT(*) OVER (PARTITION BY src_ip ORDER BY time
                        RANGE BETWEEN INTERVAL '10' MINUTE PRECEDING AND CURRENT ROW) AS fails_10m
  FROM auth WHERE status = 'Failure'
)
SELECT s.src_ip, s.user_name, s.time
FROM auth s JOIN f ON f.src_ip = s.src_ip
WHERE s.status = 'Success' AND s.auth_protocol IN ('password','keyboard-interactive')
  AND f.fails_10m >= 8 AND s.time BETWEEN f.time AND f.time + INTERVAL '10' MINUTE;
```

```
// Elastic EQL
sequence by source.ip with maxspan=10m
  [authentication where event.outcome == "failure"] with runs=8
  [authentication where event.outcome == "success"]
```

```
| Splunk SPL
index=linux sourcetype=linux_secure ("Failed" OR "Accepted")
| eval outcome=if(searchmatch("Accepted"),"success","failure")
| sort 0 _time
| streamstats time_window=10m count(eval(outcome="failure")) AS fails by src
| where outcome="success" AND fails>=8
```

---

## 11. Anomaly detection and UEBA versus rules

| | Rules (signatures, correlations) | Anomaly / UEBA |
|---|---|---|
| Question | "Did this known-bad pattern occur?" | "Is this unusual *for this entity*?" |
| Good at | known TTPs, compliance, explainability | novel behaviour, insider threat, compromised valid accounts |
| Bad at | unknown techniques | base rates, explainability, poisoning, cold start |
| FP source | broad patterns | normal change (new job, new project, travel) |
| Testing | fixtures (deterministic) | statistical eval on labelled history; harder |

How UEBA works in practice: build per-entity baselines (first-seen tables, peer groups, time-of-day histograms) and score deviations. Examples: "first time this user called `iam:CreateAccessKey` in 90 days", "first login from this ASN for this user", "bytes uploaded 20× this host's p99", or "this service account suddenly calls `s3:GetObject` on 300 buckets (its peers average 2)".

**First-seen ("new X for Y") detections** are the highest-value, lowest-effort anomaly detections. They're a lookup table, not ML:

```python
seen = load_table("user_api_firstseen")             # (user, eventName) -> first_ts
if (user, event) not in seen and event in SENSITIVE_APIS:
    alert("first use of sensitive API by user", ...)
seen[(user, event)] = now
```

How anomaly detection breaks: attackers **live off the land** (use the victim's normal tools at normal times), slowly poison baselines (boiling frog), or act during noisy periods such as reorgs and launches. Seasonal patterns (month-end batch jobs) cause FP storms. Anomalies should usually **feed risk scores and hunts**, not page directly.

---

## 12. Threat hunting

Hunting is **proactive, hypothesis-driven search for attackers your detections missed**. A hunt that finds nothing still produces value: confirmed visibility, a new detection, or a documented data gap.

```
  hypothesis ─► scope data ─► query & pivot ─► findings?
      ▲                                           │ yes: escalate to IR (M17)
      │                                           │ no:  document absence + visibility
      └──── new detection (lifecycle §8) ◄────────┘ always: can this hunt become a rule?
```

Approaches:

- **Hypothesis-driven** (PEAK/TaHiTI frameworks): "If an attacker abused our CI OIDC trust, we'd see `AssumeRoleWithWebIdentity` with an unusual `sub` claim."
- **Intel-driven**: a new report describes a TTP; check whether it happened here in the last 180 days, using data-lake retention.
- **Baseline/stack counting** (frequency analysis): list every parent→child process pair across the fleet and look at the rare ones. List every `authorized_keys` entry fleet-wide and look at the singletons.

```sql
-- "stack counting": rare persistence across the fleet
SELECT unit_file_hash, exec_start, COUNT(DISTINCT host) AS hosts
FROM systemd_units_inventory
GROUP BY 1,2 HAVING COUNT(DISTINCT host) <= 2
ORDER BY hosts;
```

> **Interview tip:** Distinguish hunting from alert triage. Triage is reactive and starts from an alert. Hunting starts from a hypothesis, assumes the detections failed, and its deliverable is usually a new detection or a data-gap ticket.

---

## 13. SOAR: automation and response

SOAR (Security Orchestration, Automation and Response: Tines, Torq, Splunk SOAR, XSOAR, or plain Lambdas and Step Functions) turns runbooks into code:

```
 alert ─► enrich (asset owner, user's manager, geo/ASN, recent auth, EDR process tree, threat intel)
       ─► decide (auto-close known FP / ask user via Slack "was this you?" / escalate)
       ─► act    (disable key, revoke sessions, isolate host, block IP)  ← human approval for destructive steps
       ─► record (case timeline, evidence links)
```

Example: an automated response to lab 16a's alert.

```python
def respond_console_nomfa_accesskey(alert):
    user = alert["key"].rsplit("/", 1)[-1]
    new_key = alert["events"][-1]["responseElements"]["accessKey"]["accessKeyId"]
    ctx = enrich(user)                                  # owner, last 30 d of source IPs, MFA devices
    if alert_ip(alert) in ctx.known_ips and ctx.ticket_open_for("key rotation"):
        return close(alert, "expected rotation")        # documented FP path
    iam.update_access_key(UserName=user, AccessKeyId=new_key, Status="Inactive")  # reversible!
    slack.ask(ctx.user_slack, f"Did you just log in without MFA and create {new_key}?")
    page_oncall(alert, ctx, severity="SEV2")
```

Design principles: automate **enrichment** freely, automate **reversible containment** (deactivate, don't delete; isolate, don't wipe), and require a human for destructive or high-blast-radius actions. **The SOAR platform's credentials are crown jewels**: it can disable users and change firewalls. Protect it like production IAM admin.

> **Pitfall:** Automated responses can be *weaponised*. If an alert auto-blocks the source IP and the attacker can spoof the source (UDP, or an `X-Forwarded-For` header your WAF trusts), they can make you block your own partners or your CDN.

---

## 14. Detection for application-level and AI-level events

### 14.1 Application security events

Infrastructure logs can't tell you that user 123 exported 50,000 customer records, or that a password reset was requested for 400 accounts from one IP. The application must emit **security events** with a stable schema:

```json
{"ts":"2026-11-03T10:02:11Z","event":"authz.denied","actor":{"id":"u-123","session":"s-9","ip":"203.0.113.9"},
 "resource":{"type":"invoice","id":"inv-777","owner":"u-456"},"action":"read","reason":"not_owner",
 "request_id":"r-abc","service":"billing-api","version":"2.14.1"}
```

High-value app detections: bursts of `authz.denied` across sequential IDs (IDOR probing, Module 09), password-reset or OTP request floods, MFA disable followed by an email change, a privilege grant followed by bulk export, webhook URL changes, API key creation from a new device. The OWASP Logging Cheat Sheet and the **OWASP AppSensor** detection-point catalogue are the canonical references.

### 14.2 LLM and agent tool-call audit logs

Once an LLM can call tools, the **tool call** is the security-relevant event, the equivalent of `execve` for agents. Prompt injection (Modules 20–21) is hard to *prevent* inside the model, so detection on tool calls is a core compensating control. Log at the gateway or agent runtime, **outside the model**:

```json
{"time":"2026-11-03T10:00:07Z","event_type":"llm.tool_call",
 "agent":{"id":"support-bot","version":"1.8.0","session":"s-42"},
 "user":{"id":"u-1001","tenant":"acme"},
 "model":{"provider":"anthropic","name":"..."},
 "tool":{"name":"read_file","arguments":{"path":"/srv/app/.env.production"}},
 "context":{"untrusted_input_sources":["email:msg-8812","web:https://attacker.example/p"]},
 "decision":{"policy":"allow","rule":"default"},
 "result":{"bytes":812,"truncated":false}}
```

Detection patterns:

| Pattern | Rule shape | ATT&CK / ATLAS |
|---|---|---|
| Agent reads credential files | lab 16c: tool ∈ {read_file, shell} and path/command matches secret indicators | T1552.001 / AML.T0051 |
| **Read-sensitive then egress** | sequence by `session`: secret read → `http_get`/`send_email` with an external destination within 5 min | T1567 / AML.T0057 |
| Tool call follows untrusted content | `context.untrusted_input_sources` non-empty and `tool.name` ∈ high-risk set | AML.T0051.001 indirect injection |
| Data in URL | `http_get.url` with a long base64/hex query parameter | T1048 |
| Agent does something it never does | first-seen (agent.id, tool.name) pair | UEBA |
| Policy-denied spikes | many `decision.policy=deny` in one session = injection attempts | — |

```json
{"title":"Agent session reads a secret then calls an egress tool",
 "detection":{
   "secret_read":{"event_type":"llm.tool_call","tool.name":["read_file","shell"],
                  "tool.arguments.path|re":"(\\.env|\\.aws/credentials|\\.ssh/id_)"},
   "egress":{"event_type":"llm.tool_call","tool.name":["http_get","http_post","send_email"]}},
 "sequence":{"steps":["secret_read","egress"],"by":"agent.session","within_seconds":300,"timestamp":"time"}}
```

> **Pitfall:** Don't log full prompts and tool results into a broadly accessible SIEM. They contain customer data and the very secrets you're detecting. Log hashes, sizes, classifications and pointers, keep the raw text in a restricted store with short retention, and apply the same data-classification rules you'd apply to the application database.

---

## Defense-in-depth summary

| Control | Layer | Stops / catches | Does NOT stop / catch |
|---|---|---|---|
| Org CloudTrail to a locked log-archive account | collection | log deletion by a workload-account admin | activity not covered by CloudTrail; data events if not enabled |
| Normalisation to OCSF/ECS at ingest | pipeline | spelling/encoding divergence across sources (lab 16a) | sources that aren't collected at all |
| Case-insensitive, decoding rule semantics | rule | trivial string evasions | semantic evasions (a different API that does the same thing) |
| Sequence/correlation with canonical join keys | rule | multi-step attacks with weak individual signals | identity pivots between steps unless you join on the entity graph |
| Sliding-window thresholds | rule | low-and-slow across bucket edges (lab 16b) | distributed attacks below the per-key threshold |
| TP/FP unit tests in CI | engineering | recall regressions from tuning (lab 16c) | techniques no one wrote a fixture for |
| Backtesting on real data | engineering | precision regressions, noisy deploys | rare benign events absent from the window |
| Detection canaries, volume and parse monitors | operations | dead pipelines, schema drift, tampering | correct pipelines with logically wrong rules |
| Risk-based alerting / UEBA | analytics | compromised valid accounts, novel behaviour | patient attackers who blend into the baseline |
| SOAR enrichment and reversible containment | response | slow MTTR, inconsistent handling | bad decisions encoded into automation; SOAR compromise |
| Tool-call audit at the LLM gateway | AI app | injected agents touching secrets or egress | harm done entirely in the model's text output |

## Common mistakes engineers make

1. **Writing rules from one example event.** You get exact-case literals, a field that's only present in one source, and a rule that never fires again (lab 16a).
2. **Assuming logging is on.** S3 data events, k8s audit, Sysmon, auditd rules and DNS logs are all off by default somewhere. Verify with a canary.
3. **Silently dropping unparseable lines.** Every parser should emit a parse-error metric. An attacker's log line in a weird format is still an attacker's log line (lab 16b).
4. **Tumbling windows for thresholds.** The attacker only has to straddle a boundary.
5. **"Tuning" by narrowing operators or adding allowlists with no tests and no expiry.** It's the most common way detections die (lab 16c).
6. **Measuring coverage by counting rules or ATT&CK cells** instead of tested, emulated detections weighted by threat model.
7. **Paging on anomalies.** Use them for risk scoring and hunting. Page on high-confidence behaviour.
8. **Keying on attacker-controlled strings** (process name, user agent) for high-severity rules.
9. **No runbook.** An alert that the on-call engineer doesn't know how to triage is noise with extra steps.
10. **Logging secrets and prompts into the SIEM**, which turns your detection platform into the breach.
11. **Ignoring time.** Mixed timezones, missing years in syslog, ingest lag versus schedule windows.
12. **Never retiring rules.** Thousands of dead rules hide the handful that matter and slow every search.

## Labs

| Lab | What you build | Difficulty | Time |
|---|---|---|---|
| [16a — Mini Sigma engine: no-MFA console login → CreateAccessKey](labs/sigma-mfa-accesskey/LAB.md) | Sigma-like engine with modifiers, conditions and sequences; naive vs robust rule under case/encoding evasion, with a benign corpus | ★★☆☆ | 60–90 min |
| [16b — SSH brute force then success](labs/ssh-bruteforce-correlation/LAB.md) | sliding-window correlation over auth.log; low-and-slow, PAM, IPv6, RFC 3339 evasions | ★★☆☆ | 45–75 min |
| [16c — Detection unit tests (CI gate)](labs/detection-unit-tests/LAB.md) | TP/FP fixture harness that blocks a recall-killing tuning PR on an LLM tool-call detection | ★★★☆ | 60–120 min |

Run all: `bash scripts/test-labs.sh 16` from the repo root. In each lab, "vulnerable" means the weak detection, "patched" means the robust detection, and the "exploit" is attack telemetry that evades the weak one and is caught by the robust one.

## Interview questions

<details><summary>1. Walk me through how you'd build a detection for "IAM user logs in without MFA and creates an access key".</summary>

Hypothesis: an account takeover followed by persistence (T1078.004 → T1098.001). Data: CloudTrail `signin.amazonaws.com ConsoleLogin` with `additionalEventData.MFAUsed`, and `iam.amazonaws.com CreateAccessKey`. Confirm an org trail covers all accounts and regions (console sign-in events for some cases land in us-east-1). Rule: a sequence by canonical principal (ARN or `principalId`) within ~1 h, login `Success`, `CreateAccessKey` without `errorCode`. Test: TP fixtures, including variants from every ingest pipeline; FPs such as MFA logins, failed calls, different principals and look-alike event names. Backtest 30 days to size the volume. Response: deactivate (don't delete) the new key, revoke console sessions, contact the user, then check what the key was used for. Gaps: SSO users (MFA lives in the IdP), keys created by a different principal after `AssumeRole`, root.
</details>

<details><summary>2. Why are Sigma string matches case-insensitive by default, and when would you want `|cased`?</summary>

Because log producers and pipelines disagree on case (Windows paths, lower-casing forwarders, user input). A case-sensitive default produces silent false negatives, which are worse than slightly broader matches. Use `|cased` when case carries meaning and an insensitive match would cause false positives: base64 fragments, case-sensitive identifiers, or Linux paths where `/tmp/X` and `/tmp/x` are different files and you've confirmed the source preserves case.
</details>

<details><summary>3. What is the Pyramid of Pain and how does it change where you spend engineering time?</summary>

It ranks indicators by how costly they are for the attacker to change: hashes, IPs and domains are trivial; artifacts and tools are annoying; TTPs are tough. IOC matching should be automated from intel feeds, since it's cheap and short-lived. Engineering time should go into behavioural (TTP) detections, which survive tool and infrastructure rotation. Example: detect "instance-role credentials used from outside AWS", not "this one attacker IP".
</details>

<details><summary>4. Your rule has 99% recall and a 0.1% false-positive rate. Is it good?</summary>

It depends on the base rate. Over 10M benign events a day, 0.1 % is 10,000 false alerts a day, so precision is essentially zero and analysts will ignore it. Quote the expected alerts per day and precision at your volume, not rates. To fix it, add structural constraints (sequence, outcome, asset criticality), feed it into risk-based alerting instead of paging, or narrow the scope.
</details>

<details><summary>5. How do you unit-test a detection? What goes into the fixtures?</summary>

Each rule gets TP events that must fire and FP events that must not, run in CI on every change, with a non-zero exit on failure. TPs come from incidents, emulation (Atomic/Stratus Red Team) and deliberate evasion variants (case, encoding, flag spelling). FPs come from FP tickets and sampled production. On top: metadata lint, a backtest over N days for volume deltas, and "fail closed to last-known-good". Fixtures prove regression safety, not coverage.
</details>

<details><summary>6. Explain tumbling vs sliding windows and why it matters for brute-force detection.</summary>

Tumbling windows are fixed, non-overlapping buckets (per calendar minute). An attacker at N−1 attempts per bucket never crosses the threshold even though the rate across a boundary is ~2N. Sliding windows evaluate the last W seconds at each event (a deque per key), so there are no edges. The cost is state per key. In batch SQL, use `RANGE BETWEEN INTERVAL ... PRECEDING` window functions.
</details>

<details><summary>7. What are OCSF and ECS and why would a detection team care?</summary>

They're common schemas for security events. OCSF uses event classes (e.g. Authentication 3002, API Activity 6003) with typed enums. ECS uses field sets (`source.ip`, `event.outcome`). Normalising at ingest lets one rule cover many sources, makes correlation keys consistent, and makes new sources automatically covered by existing rules once mapped. The mapping itself must be tested, because it's a single point of silent failure.
</details>

<details><summary>8. A detection that used to fire weekly hasn't fired in 45 days. What do you check?</summary>

Is the data still arriving (volume per source)? Did a parser or agent upgrade rename or move fields (parse errors, field cardinality)? Is the rule still enabled and scheduled, and did a recent tuning PR narrow it? Did the environment change (the feature removed, MFA enforced)? Run the rule's TP fixtures against current production-shaped events and inject a canary. Then fix, or retire with a documented reason.
</details>

<details><summary>9. Rules vs anomaly detection/UEBA — when do you use which?</summary>

Rules suit known TTPs, high-confidence paging, compliance and explainability. Anomaly detection suits compromised valid accounts, insiders and novel techniques where you can't enumerate the bad pattern. Anomalies have base-rate problems and poor explainability, so they usually feed risk scores and hunting rather than paging. "First-seen" lookups are a pragmatic middle ground: deterministic, explainable, and they catch novelty.
</details>

<details><summary>10. How would you detect that an attacker disabled your logging?</summary>

Detect the action: CloudTrail `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`; GuardDuty/Config changes; `auditctl -D` or `-e 0`; Sysmon driver unload; EDR sensor tamper events. Detect the absence: per-source heartbeat and volume monitors, "host last seen" alerts, and daily canaries. Make tampering harder: an org trail in a separate account, Object Lock, auditd `-e 2`, EDR tamper protection.
</details>

<details><summary>11. Design detections for a prompt-injected LLM agent.</summary>

Log every tool call at the gateway, outside the model: agent, session, user, tool, arguments, policy decision, and whether untrusted content was in context. Detect secret-path reads (lab 16c), secret-read → egress sequences by session, egress tool calls with high-entropy URL parameters, high-risk tools invoked right after ingesting untrusted content, first-seen agent/tool pairs, and spikes in policy denials. Keep raw prompts out of the general SIEM. Pair this with preventive design (Module 21): least-privilege tools and egress allowlists. Detection is the compensating control, not the fix.
</details>

<details><summary>12. What's the difference between threat hunting and alert triage?</summary>

Triage is reactive: an alert fired, so decide TP or FP and escalate. Hunting is proactive: assume the detections missed something, form a hypothesis, and search the data (often the cold data lake) for evidence. Hunts produce findings (→ IR), new detections, or documented data gaps. Stack counting and first-seen analysis are classic techniques.
</details>

<details><summary>13. How would you correlate an attacker across an identity pivot (user → AssumeRole → actions)?</summary>

Don't join on one string. Build the entity graph: STS `AssumeRole` events link the source principal (and `sourceIdentity`, if enforced) to the issued `ASIA…` access key and role session. Subsequent events carry `userIdentity.accessKeyId` and `sessionContext.sessionIssuer`. Join step 1 to step N through that chain, or propagate a risk score along it. Enforcing `sts:SourceIdentity` makes this robust.
</details>

<details><summary>14. Your SOAR playbook auto-blocks IPs from a brute-force alert. What can go wrong?</summary>

Spoofable sources (headers your proxy trusts, UDP) let attackers make you block partners, your CDN, or your own NAT gateway. Shared egress IPs (corporate NAT, mobile carriers) cause collateral damage. Blocks without expiry accumulate forever. Mitigations: block only on verified network-layer sources, use allowlists for critical infrastructure, expire blocks automatically, rate-limit automation, and require human approval above a blast-radius threshold.
</details>

<details><summary>15. Scheduled SIEM searches run every 15 minutes over the last 15 minutes. What's the bug?</summary>

Ingest lag. Events that arrive after their window has been searched are never evaluated. Fix by querying a window offset by max lag (`earliest=-30m latest=-15m`) with overlap and dedup, or by keying the window on ingest time (`_indextime`) instead of event time. Monitor lag p99 and alert when it exceeds the offset.
</details>

<details><summary>16. What makes a good alert, from the analyst's point of view?</summary>

A clear title and the hypothesis it tests. Entity context (who, which asset, its criticality and owner). The triggering events plus the surrounding timeline. Why it's suspicious (deviation from baseline). A runbook link with first triage steps. A severity that reflects impact × confidence. One-click pivots and containment actions. An analyst should reach a TP/FP decision in minutes without writing a query.
</details>

## Further reading

- MITRE ATT&CK: <https://attack.mitre.org/> · MITRE ATLAS: <https://atlas.mitre.org/>
- Sigma specification and rules: <https://github.com/SigmaHQ/sigma-specification>, <https://github.com/SigmaHQ/sigma> · pySigma: <https://github.com/SigmaHQ/pySigma>
- David Bianco, "The Pyramid of Pain" (2013): <https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html>
- OCSF schema: <https://schema.ocsf.io/> · Elastic Common Schema: <https://www.elastic.co/guide/en/ecs/current/>
- AWS CloudTrail record contents: <https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html>; sign-in events: <https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html>
- Kubernetes auditing: <https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/>
- Linux audit system, `auditctl(8)`, `audit.rules(7)` man pages; Red Hat Security Guide chapter on auditd
- Microsoft Sysinternals Sysmon: <https://learn.microsoft.com/sysinternals/downloads/sysmon>
- Zeek documentation: <https://docs.zeek.org/>
- Palantir, "Alerting and Detection Strategy Framework": <https://github.com/palantir/alerting-detection-strategy-framework>
- Splunk PEAK threat hunting framework; Sqrrl "A Framework for Cyber Threat Hunting"
- OWASP Logging Cheat Sheet and OWASP AppSensor guide
- Atomic Red Team: <https://github.com/redcanaryco/atomic-red-team> · Stratus Red Team: <https://github.com/DataDog/stratus-red-team>
- Anton Chuvakin & others, "Detection engineering" blog series; the "Detection Engineering Weekly" newsletter

## Ethics & legal note

Detection work involves reading other people's activity. Collect only what you need, respect privacy law (GDPR and employee-monitoring rules vary by jurisdiction; involve legal and works councils where they apply), restrict who can query raw logs, and never log secrets or full sensitive payloads. Generate attack telemetry only on systems you own or are explicitly authorised to test. All labs here use synthetic, offline data.
