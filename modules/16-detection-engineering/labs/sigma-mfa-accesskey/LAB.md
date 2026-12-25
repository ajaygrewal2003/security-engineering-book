# Lab 16a — A mini Sigma engine and the "console login without MFA → CreateAccessKey" detection

**Difficulty:** ★★☆☆ · **Time:** 60–90 min · **Runs:** offline, Python 3 stdlib

> **How "vulnerable / patched / exploit" maps onto a detection lab**
>
> | Directory | In an AppSec lab | In this detection lab |
> |---|---|---|
> | `vulnerable/` | vulnerable code | a **weak rule**: exact-case matching, raw join key |
> | `patched/` | fixed code | a **robust rule**: case-insensitive, URL-decoded, canonical join key |
> | `exploit/` | the attack | the **attacker's telemetry** (`attack_cloudtrail.jsonl`) plus `evade.py`, which reports whether the attack produced an alert |
> | "exploit succeeds" | you got in | **the attack evaded the detection** |
>
> `test.sh` passes only if the attack evades the weak rule, the robust rule catches all three attack sequences, **and** the robust rule raises zero alerts on `data/benign_cloudtrail.jsonl`. Catching attacks is easy if you're allowed to page on everything. The benign corpus is the precision check.

## Goal

1. Read `patched/engine.py`, a ~400-line Sigma-like engine: field modifiers (`contains`, `startswith`, `endswith`, `re`, `all`, `cased`, `urldecode`, `lower`, `strip`, `exists`), a condition grammar (`and`/`or`/`not`/`1 of sel*`), and **sequence** rules joined on a key within a time window.
2. Work out why the naive rule in `vulnerable/rules/` misses an account takeover that is plainly in the logs.
3. Write a rule that catches it without paging on the 19 benign events.

## The threat

An attacker phishes or stuffs an IAM user's console password. That user has no MFA. The attacker logs in to the console and, within minutes, calls `iam:CreateAccessKey` so they keep access after the password is rotated (ATT&CK **T1078.004** Valid Accounts: Cloud, then **T1098.001** Account Manipulation: Additional Cloud Credentials).

```
 t=0      signin.amazonaws.com  ConsoleLogin   MFAUsed=No   result=Success  src=203.0.113.50
 t=+9m    iam.amazonaws.com     CreateAccessKey  caller=same principal       src=203.0.113.50
          └────────── same userIdentity.arn, < 1 h apart ──────────┘   ==> ALERT
```

## Setup

```bash
cd modules/16-detection-engineering/labs/sigma-mfa-accesskey
python3 data/make_corpus.py      # optional: regenerates the two corpora
python3 patched/engine.py --rules patched/rules --logs exploit/attack_cloudtrail.jsonl | python3 -m json.tool
bash test.sh
```

## Steps

1. Run the naive rule over the attack log:
   `python3 vulnerable/engine.py --rules vulnerable/rules --logs exploit/attack_cloudtrail.jsonl`. You get no output.
2. Open `exploit/attack_cloudtrail.jsonl` and compare each event field by field with the rule. Note that the SIEM has **two ingest pipelines**. The native CloudTrail→S3→SQS path is faithful. A legacy syslog forwarder lower-cases some values and percent-encodes ARNs.
3. List every reason each of the three attack sequences slips through. There are at least five distinct ones.
4. Write your own rule in `vulnerable/rules/` (keep the naive one aside), run `python3 exploit/evade.py vulnerable` until it reports `EXPLOIT FAILED`, then run the benign corpus through it and make sure it stays silent.
5. Run `bash test.sh`.

<details><summary>Hint 1</summary>
Real Sigma compares strings <b>case-insensitively</b> by default. The naive rule opted into <code>|cased</code> everywhere, which is the same mistake as writing <code>WHERE eventName = 'ConsoleLogin'</code> in a case-sensitive SQL engine or <code>==</code> in Python.
</details>

<details><summary>Hint 2</summary>
A sequence rule is only as good as its <b>join key</b>. <code>arn:aws:iam::111122223333:user/dev%2Bops</code> and <code>…user/dev+ops</code> are the same principal but different strings. Normalise the key (<code>by: "userIdentity.arn|urldecode|strip|lower"</code>).
</details>

<details><summary>Hint 3</summary>
<code>%2540</code> is a <i>double</i>-encoded <code>@</code>. The engine's <code>urldecode</code> decodes up to three times until it reaches a fixed point. And <code>Console%4Cogin</code> is an encoded <code>L</code> inside the event name.
</details>

<details><summary>Solution</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

Why each sequence is missed by the naive rule:

| Seq | Evasion in the telemetry | Naive rule assumption that breaks |
|---|---|---|
| 1 `dev+ops` | `eventName: "consolelogin"`, `MFAUsed: "NO"` | exact-case equality |
| 1 | login ARN `user/dev%2Bops`, key ARN `user/dev+ops` | raw join key: the two halves never meet |
| 2 `carol@corp` | `eventSource: "Signin.amazonaws.com"`, `MFAUsed: "no"` | exact-case equality |
| 2 | login ARN double-encoded `carol%2540corp` | raw join key, and a single decode isn't enough |
| 3 `eve` | `eventName: "Console%4Cogin"`, `"createaccesskey"` | no decoding, exact case |

`patched/rules/console_nomfa_then_accesskey.json`:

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
"sequence": {"steps": ["login_nomfa","create_key"],
             "by": "userIdentity.arn|urldecode|strip|lower",
             "within_seconds": 3600, "timestamp": "eventTime"}
```

Precision features, each one tied to a benign event:

* `responseElements.ConsoleLogin = Success` → `gina` (failed login) stays silent.
* `errorCode: null` (field must be absent) → `harry`'s `AccessDenied` CreateAccessKey stays silent.
* Equality, not `contains`, on `eventName` → `judy`'s `CreateAccessKeyPair` look-alike stays silent.
* Join key → `erin` logs in and `frank` makes the key, so no alert.
* `within_seconds` → `dave` makes a key 2 h later, so no alert. (Is that right? See Stretch goals.)
</details>

## Why the patch works

The robust rule matches on the **meaning** of the event, not its spelling. It normalises before comparing: decode to a fixed point, trim, compare case-insensitively. It also normalises the **join key** so that two pipelines that render one identity differently still correlate. Its precision comes from structural constraints (outcome, error code, exact event name, same principal, time window), not from brittle string literals.

**What it doesn't cover:**

* An attacker who creates the key from a *different* principal (for example, they assume a role first). Correlating on `sourceIPAddress` or on the console session's `accessKeyId` (ASIA…) is the next step.
* Root-account logins (`userIdentity.type = Root`). Write a separate, higher-severity rule.
* SSO/Identity Center users. Their logins are `signin.amazonaws.com` events with `userIdentity.type = AssumedRole` and the MFA decision lives in the IdP's logs, not CloudTrail.
* Pipelines that **drop** events (throttling, a broken forwarder). No rule can detect what was never ingested. Monitor log *volume* per source.

## Detection idea (meta-detection)

Normalise at **ingest**, not in every rule. Map both pipelines to one schema (OCSF `Authentication` class 3002 / `API Activity` class 6003, or ECS `event.action`, `user.name`), canonicalise once, and alert when a pipeline's field-value cardinality changes. For example, `eventName` suddenly having lower-case variants means a parser changed upstream.

## Stretch goals

1. Add a third step: `CreateAccessKey` → first API call **using the new key** (`userIdentity.accessKeyId == responseElements.accessKey.accessKeyId`) from a new IP. That needs a join on *different* fields per step. Extend the engine.
2. `dave` creates a key 125 minutes after a no-MFA login. Is a 1 h window right? Pull 30 days of your own CloudTrail, plot the distribution of login→CreateAccessKey gaps, and choose the window from data.
3. Translate the rule into real Sigma YAML and run `sigma convert -t splunk` / `-t elasticsearch` (pySigma) on it. Compare the generated queries' case handling.
4. Write the same detection as an Athena SQL query over a CloudTrail table using `LAG()` window functions.
