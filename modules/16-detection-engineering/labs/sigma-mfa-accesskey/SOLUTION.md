# Solution — Lab 16a A mini Sigma engine and the "console login without MFA → CreateAccessKey" detection

> **Spoiler warning.** This is the complete answer. Try the LAB.md steps and its three hints first; you learn far more from finding the five evasions yourself.
>
> **Time to follow along:** 30–45 min · **Where to run it:** `modules/16-detection-engineering/labs/sigma-mfa-accesskey/`, any OS with Python 3.9+ (Linux, macOS or WSL). No network, no AWS account, no third-party packages.

---

## 1. The bug in one paragraph

The rule in `vulnerable/rules/console_nomfa_then_accesskey.json` was written by copying field values out of **one** pretty CloudTrail event and comparing them byte for byte. Every field carries `|cased` (exact case), nothing is URL-decoded, and the sequence is joined on the raw string `userIdentity.arn`. The SIEM is fed by two pipelines. The native CloudTrail path is faithful. A legacy syslog forwarder lower-cases some values and percent-encodes ARNs. So the same attack shows up as `consolelogin`, `Signin.amazonaws.com`, `Console%4Cogin`, `MFAUsed: "NO"`, and with ARNs like `user/dev%2Bops` on the login but `user/dev+ops` on the key creation. Each difference makes a selection fail to match, or makes the two halves of the sequence land under different join keys, so **all three account takeovers in `exploit/attack_cloudtrail.jsonl` produce zero alerts**. The rule is also imprecise: it pages on `harry`, whose `CreateAccessKey` call was denied.

## 2. Background you need

* **Sigma semantics** (module README [§6.1](../../README.md#61-how-it-works)): a map under a selection is AND, a list of values is OR, `field: null` means "absent", and string comparison is **case-insensitive by default**. `|cased` is an opt-in that you almost never want on log data.
* **The engine** (README [§6.2](../../README.md#62-the-engine-mechanically)): `match_value()` applies transforms (`urldecode` up to 3 times until nothing changes, `strip`, `lower`) to both the log value and the rule value, then compares. Sequences keep **partial matches per join key**.
* **The evasion catalogue** (README [§6.3](../../README.md#63-how-rules-break-the-evasion-catalogue)): exact case, no decoding, raw join key are the first three rows. This lab is those three rows.
* **ATT&CK:** T1078.004 Valid Accounts: Cloud Accounts (the no-MFA login) followed by T1098.001 Account Manipulation: Additional Cloud Credentials (the new access key that survives a password reset).

How a sequence rule decides, in one picture:

```
 events sorted by eventTime
   │
   ▼
 key = keyed_value(event, sequence.by)      e.g. "userIdentity.arn|urldecode|strip|lower"
   │
   ├─ does event match steps[0] (login_nomfa)?  ─yes─► open partial  state[key] += (t, step=1)
   │
   └─ for every open partial under THIS key, not older than within_seconds:
          does event match steps[1] (create_key)? ─yes─► ALERT {key, events:[login, key]}
```

If the login and the key creation compute **different keys**, they live in different buckets and never meet, even if both selections match perfectly.

## 3. Step-by-step walkthrough

All commands run from the lab directory:

```bash
cd modules/16-detection-engineering/labs/sigma-mfa-accesskey
```

### Step 1. Confirm the naive rule is blind

```bash
python3 vulnerable/engine.py --rules vulnerable/rules --logs exploit/attack_cloudtrail.jsonl
```

Real output: **nothing at all**, exit code 0. The engine prints one JSON line per alert; no lines means no alerts.

`evade.py` does the same thing and tells you which of the three attacker principals got away:

```bash
python3 exploit/evade.py vulnerable
```

```
alerts fired: 0; attack sequences caught: 0/3
  MISSED: arn:aws:iam::111122223333:user/carol@corp
  MISSED: arn:aws:iam::111122223333:user/dev+ops
  MISSED: arn:aws:iam::111122223333:user/eve
EXPLOIT SUCCEEDED (attack evaded detection)
```

In a detection lab "exploit succeeded" means **the attacker was not seen**. `evade.py` runs the engine, canonicalises each alert's `key` (decode three times, strip, lower) and checks it against the three expected principals.

### Step 2. Read the attack telemetry field by field

`exploit/attack_cloudtrail.jsonl` has 7 events: three login → key pairs plus one noise event. The fields that matter, side by side with what the naive rule demands:

```
 rule demands (|cased)          seq 1  dev+ops            seq 2  carol@corp              seq 3  eve
 ---------------------------    -----------------------   ----------------------------   -------------------------
 eventSource signin.amazonaws.com  signin.amazonaws.com   Signin.amazonaws.com   ✗       signin.amazonaws.com
 eventName   ConsoleLogin          consolelogin       ✗   ConsoleLogin                   Console%4Cogin       ✗
 MFAUsed     No                    NO                 ✗   no                     ✗       No
 login arn   (join key)            user/dev%2Bops         user/carol%2540corp            user/eve
 key   arn   (join key)            user/dev+ops       ✗   user/carol@corp        ✗       user/eve
 key eventName CreateAccessKey     CreateAccessKey        CreateAccessKey                createaccesskey      ✗
```

That gives the five (really six) distinct reasons the LAB.md asks for:

1. **Case of `eventName`** (`consolelogin`, `createaccesskey`).
2. **Case of `eventSource`** (`Signin.amazonaws.com`).
3. **Case of `MFAUsed`** (`NO`, `no`).
4. **Percent-encoding inside a value** (`Console%4Cogin`, where `%4C` is `L`).
5. **Raw join key**: `dev%2Bops` vs `dev+ops` (`%2B` is `+`).
6. **Double encoding of the join key**: `carol%2540corp`. `%25` is `%`, so one decode gives `carol%40corp` and a second gives `carol@corp`. You can see it in Python:

```bash
python3 -c "from urllib.parse import unquote; s='carol%2540corp'; print(unquote(s)); print(unquote(unquote(s)))"
```

```
carol%40corp
carol@corp
```

### Step 3. Fix the rule one weakness at a time (and watch the count move)

Work on a copy so the naive rule stays around for comparison. The `vulnerable/` and `patched/` engines are byte-identical; only the rules differ, so any copy of the engine works.

```bash
mkdir -p /tmp/16a && cp -r vulnerable /tmp/16a/try
```

Then edit `/tmp/16a/try/rules/console_nomfa_then_accesskey.json` in stages and re-run `python3 /tmp/16a/try/engine.py --rules /tmp/16a/try/rules --logs exploit/attack_cloudtrail.jsonl` after each one. These are the real results of doing exactly that:

| Stage | Change | Sequences caught | Why |
|---|---|---|---|
| A | delete every `\|cased` | **0/3** | case now matches, but `eve`'s `Console%4Cogin` still isn't `ConsoleLogin`, and `dev+ops` / `carol@corp` still have mismatched join keys |
| B | add `\|urldecode` to `eventSource` and `eventName` | **1/3** (`eve`) | `eve`'s ARN is the same on both halves, so once the name decodes the pair meets |
| C | `"by": "userIdentity.arn\|urldecode\|strip\|lower"` | **3/3** | the two encodings of each ARN now compute the same key |

Stage C catches everything, which is where most people stop. Now run it against the benign corpus:

```bash
python3 /tmp/16a/try/engine.py --rules /tmp/16a/try/rules --logs data/benign_cloudtrail.jsonl
```

It produces **one** alert, with key `arn:aws:iam::111122223333:user/harry`. Look at harry's events in `data/benign_cloudtrail.jsonl`: a no-MFA login at 09:50, then a `CreateAccessKey` at 09:52 that carries `"errorCode": "AccessDenied"`. The call **failed**; no key exists. Paging on it is a false positive. (The original naive rule fires on harry too: run `python3 vulnerable/engine.py --rules vulnerable/rules --logs data/benign_cloudtrail.jsonl | wc -l` and you get `1`.)

| Stage | Change | Benign alerts |
|---|---|---|
| D | add `"errorCode": null` to `create_key` | **0** |

`null` in a selection means "field must be absent", and successful CloudTrail calls have no `errorCode`.

### Step 4. Understand the benign corpus (the precision check)

The 19 benign events are each a trap for a specific over-broad rule:

| Principal | What happens | Feature that keeps it silent |
|---|---|---|
| `alice`, `alice2`, `ivan` | login **with** MFA (`Yes` / `YES`) | `MFAUsed` must be `No`/`false` (case-insensitive) |
| `bob` | no-MFA login, then only `DescribeInstances` | no `CreateAccessKey` step |
| `gha-run-1234` | CI creates a key, never logged in | step 1 never matched for that key |
| `dave` | no-MFA login 09:20, key at **11:25** (2 h 5 m) | `within_seconds: 3600` |
| `erin` → `frank` | erin logs in, **frank** creates a key | join key differs |
| `gina` | login `Failure`, key `AccessDenied` | `ConsoleLogin: Success` |
| `harry` | login Success, key `AccessDenied` | `errorCode: null` |
| `judy` | `CreateAccessKeyPair` (an EC2-style look-alike) | equality, not `contains`, on `eventName` |

To prove the last row matters, change `create_key`'s `eventName|urldecode` to `eventName|urldecode|contains` in your copy. The benign run then alerts on `arn:aws:iam::111122223333:user/judy`. Equality is deliberate.

### Step 5. Compare with the shipped robust rule

```bash
python3 exploit/evade.py patched
```

```
alerts fired: 3; attack sequences caught: 3/3
EXPLOIT FAILED (every attack sequence was detected)
```

And the alerts themselves (key and the two matched events):

```bash
python3 patched/engine.py --rules patched/rules --logs exploit/attack_cloudtrail.jsonl \
  | python3 -c "import json,sys
for l in sys.stdin:
    a=json.loads(l); print(a['key'], a['level'], [(e['eventTime'], e['eventName']) for e in a['events']])"
```

```
arn:aws:iam::111122223333:user/dev+ops high [('2026-11-03T09:00:00Z', 'consolelogin'), ('2026-11-03T09:09:00Z', 'CreateAccessKey')]
arn:aws:iam::111122223333:user/carol@corp high [('2026-11-03T09:20:00Z', 'ConsoleLogin'), ('2026-11-03T09:31:00Z', 'CreateAccessKey')]
arn:aws:iam::111122223333:user/eve high [('2026-11-03T09:40:00Z', 'Console%4Cogin'), ('2026-11-03T09:44:00Z', 'createaccesskey')]
```

Notice the alert keeps the **original** event values (`consolelogin`, `Console%4Cogin`): transforms are applied only for comparison, never written back to the evidence. That's what you want in an alert an analyst will read. Piping one alert through `python3 -m json.tool` (the LAB.md setup command) shows the full events:

```
{
    "events": [
        {
            "additionalEventData": {
                "LoginTo": "https://console.aws.amazon.com/",
                "MFAUsed": "NO",
...
            "userIdentity": {
                "accountId": "111122223333",
                "arn": "arn:aws:iam::111122223333:user/dev%2Bops",
...
```

Finally, the robust rule on the benign corpus:

```bash
python3 patched/engine.py --rules patched/rules --logs data/benign_cloudtrail.jsonl | wc -l
```

```
0
```

## 4. The exploit, explained line by line

The "exploit" is two things: the attacker telemetry (`exploit/attack_cloudtrail.jsonl`, generated by `data/make_corpus.py`) and the scorer `exploit/evade.py`.

```python
EXPECTED = {
    "arn:aws:iam::111122223333:user/dev+ops",
    "arn:aws:iam::111122223333:user/carol@corp",
    "arn:aws:iam::111122223333:user/eve",
}
```
The ground truth: three compromised principals, in canonical form.

```python
out = subprocess.run([sys.executable, os.path.join(target, "engine.py"),
                      "--rules", os.path.join(target, "rules"), "--logs", ATTACK], ...)
```
Runs the engine **from the directory under test** (`vulnerable/` or `patched/`) with that directory's rules, exactly like your SIEM would.

```python
def canon(arn: str) -> str:
    for _ in range(3):
        arn = unquote(arn)
    return arn.strip().lower()
caught = {canon(a["key"]) for a in alerts}
```
Scores fairly: an alert counts no matter how the rule spelled its key. This is why the naive rule can't "pass" by accident with a raw `dev%2Bops` key, and why your rule may use any canonicalisation that ends at the same identity.

```python
missed = sorted(EXPECTED - caught)
if missed:
    print("EXPLOIT SUCCEEDED (attack evaded detection)"); return 0
print("EXPLOIT FAILED (every attack sequence was detected)"); return 1
```
One missed takeover is enough for the attacker to win. Recall must be 3/3.

In the telemetry, the three sequences are built to exercise different weaknesses. Sequence 3 (`eve`) is the subtle one: its ARN is clean, so a learner who only fixes the join key still misses it because of `Console%4Cogin` and `createaccesskey`.

## 5. The fix, explained

Diff of the detection logic (`vulnerable/rules` → `patched/rules`):

```diff
     "login_nomfa": {
-      "eventSource|cased": "signin.amazonaws.com",
-      "eventName|cased": "ConsoleLogin",
-      "responseElements.ConsoleLogin|cased": "Success",
-      "additionalEventData.MFAUsed|cased": "No"
+      "eventSource|urldecode|strip": "signin.amazonaws.com",
+      "eventName|urldecode|strip": "ConsoleLogin",
+      "responseElements.ConsoleLogin|strip": "Success",
+      "additionalEventData.MFAUsed|strip": ["No", "false"]
     },
     "create_key": {
-      "eventSource|cased": "iam.amazonaws.com",
-      "eventName|cased": "CreateAccessKey"
+      "eventSource|urldecode|strip": "iam.amazonaws.com",
+      "eventName|urldecode|strip": "CreateAccessKey",
+      "errorCode": null
     }
   },
   "sequence": {
     "steps": ["login_nomfa", "create_key"],
-    "by": "userIdentity.arn",
+    "by": "userIdentity.arn|urldecode|strip|lower",
```

Why each change closes a hole:

| Change | Hole closed |
|---|---|
| remove `\|cased` | back to Sigma's default case-insensitive compare: `consolelogin`, `Signin.amazonaws.com`, `NO`, `no` match |
| `\|urldecode` on `eventSource`/`eventName` | `Console%4Cogin` decodes to `ConsoleLogin` before comparison |
| `\|strip` | trailing whitespace from a forwarder can't break equality |
| `MFAUsed: ["No", "false"]` | list = OR; covers pipelines that render the flag as a boolean |
| `errorCode: null` | only **successful** key creations count (fixes the `harry` false positive) |
| `by: ...\|urldecode\|strip\|lower` | `dev%2Bops`→`dev+ops`, `carol%2540corp`→`carol@corp` (two rounds), so both halves share one bucket |

The engine itself is unchanged (`diff vulnerable/engine.py patched/engine.py` prints nothing). That's the point of detection-as-code: the fix is a reviewed change to a rule file.

**What it still does NOT cover:**

* The key is created by a **different principal** (attacker assumes a role first, or creates the key for another user from a different identity). Correlate on `sourceIPAddress` or the console session's temporary `accessKeyId`.
* **Root** logins (`userIdentity.type = Root`): needs its own, higher-severity rule.
* **SSO / Identity Center** users: their MFA decision lives in the IdP's logs, not in CloudTrail's `MFAUsed`.
* The **1-hour window** is a guess: `dave` (2 h 5 m) is silent. An attacker who waits longer also is. Choose the window from your own data (Stretch goal 2).
* **Dropped events.** If a pipeline loses the login event, no rule fires. Monitor per-source volume.
* Normalising in every rule is fragile. The durable fix is normalising **at ingest** into one schema (OCSF / ECS), as the LAB.md "Detection idea" says.

## 6. Verify

```bash
bash test.sh
```

```
== vulnerable (naive rule) ==
alerts fired: 0; attack sequences caught: 0/3
  MISSED: arn:aws:iam::111122223333:user/carol@corp
  MISSED: arn:aws:iam::111122223333:user/dev+ops
  MISSED: arn:aws:iam::111122223333:user/eve
EXPLOIT SUCCEEDED (attack evaded detection)
[ok] attack evades the naive rule
== patched (robust rule) ==
alerts fired: 3; attack sequences caught: 3/3
EXPLOIT FAILED (every attack sequence was detected)
[ok] patched rule catches every sequence
== false-positive check on benign corpus ==
[ok] 0 alerts on benign corpus
PASS
```

`test.sh` checks three things: the attack evades the naive rule, the robust rule catches all three sequences, and the robust rule is silent on the 19 benign events. If you wrote your own rule into `vulnerable/rules/` (LAB.md step 4), the first check will now fail, which is expected; move the naive rule back before running `test.sh`.

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| `RuleError: unknown modifier 'lowercase' in 'eventName\|lowercase'` | modifier not in the engine's list | use only `contains startswith endswith re exists all cased urldecode lower strip` |
| removed `\|cased`, still 0/3 | join key still raw, `%4C` still encoded | add `\|urldecode` to `eventName` and canonicalise `by` |
| 2/3, `carol@corp` missed | you URL-decoded once by hand (or with a single `unquote` in a custom engine) | `carol%2540corp` is double-encoded; the engine's `urldecode` loops until a fixed point |
| benign run alerts on `harry` | no outcome check on step 2 | `"errorCode": null` |
| benign run alerts on `judy` | used `contains` on `eventName` | use equality; `CreateAccessKeyPair` contains `CreateAccessKey` |
| benign run alerts on `erin` | `by` set to something too coarse (e.g. `recipientAccountId`) | join on the principal ARN |
| `json.decoder.JSONDecodeError` loading rules | trailing comma or comment in your rule JSON | validate with `python3 -m json.tool < yourrule.json` |
| `test.sh` says naive rule caught everything | you edited `vulnerable/rules/` in place | restore the original naive rule; keep your version elsewhere |

## 8. Check your understanding

1. Why does removing `|cased` alone still catch **zero** sequences?
<details><summary>Answer</summary>
Case was only one of the problems per sequence. <code>dev+ops</code> and <code>carol@corp</code> also have different ARN spellings on the two halves, so their login and key events sit under different join keys. <code>eve</code>'s ARN is fine but her event name is percent-encoded (<code>Console%4Cogin</code>), so step 1 never matches. Each sequence needs every one of its weaknesses fixed before it fires.
</details>

2. Why do the `urldecode` transforms decode repeatedly instead of once? Is there a risk in decoding too much?
<details><summary>Answer</summary>
Attackers and buggy shippers double-encode (<code>%2540</code> → <code>%40</code> → <code>@</code>). One decode leaves <code>carol%40corp</code>, which doesn't equal <code>carol@corp</code>. The risk of decoding is that a legitimate value containing a literal <code>%41</code> gets changed; for identifiers like ARNs and event names that's acceptable, and the engine caps it at three rounds so a crafted value can't make decoding loop forever.
</details>

3. What does `"errorCode": null` do, and which benign event proves you need it?
<details><summary>Answer</summary>
<code>null</code> means "this field must be absent or null". Successful CloudTrail calls have no <code>errorCode</code>. <code>harry</code>'s <code>CreateAccessKey</code> failed with <code>AccessDenied</code>, so no key exists and alerting on it is a false positive.
</details>

4. An attacker logs in without MFA as `alice-dev`, assumes a role `ops-admin`, and creates an access key for `svc-backup`. Does the patched rule fire? What would you correlate on instead?
<details><summary>Answer</summary>
No. The key creation's <code>userIdentity.arn</code> is the assumed-role ARN, not <code>alice-dev</code>, so the join key differs. Correlate on <code>sourceIPAddress</code> plus a short window, or follow the session chain (<code>AssumeRole</code> events link the source identity, and <code>sourceIdentity</code> can be propagated), and treat any <code>CreateAccessKey</code> for a different user as higher severity on its own.
</details>

5. Why is it better to normalise at ingest rather than in every rule?
<details><summary>Answer</summary>
Every rule author has to remember every pipeline quirk, and one forgotten <code>|urldecode</code> re-opens the hole. Normalising once into a schema (OCSF/ECS) fixes it for all rules, and you can alert when a pipeline's output changes shape (for example, lower-case <code>eventName</code> variants suddenly appear).
</details>
