# Solution — Lab 17b CloudTrail investigation: SSRF-stolen instance credentials and S3 exfiltration

> **Spoiler warning.** This is the complete answer, including the ground truth. Try LAB.md steps 1–3 and the three hints first; reconstructing the second key yourself is the main lesson.
>
> **Time to follow along:** 40–60 min · **Where to run it:** `modules/17-incident-response/labs/cloudtrail-investigation/`, any OS with Python 3.9+. `jq` is optional but recommended (`sudo apt install jq` on Debian/Ubuntu, `brew install jq` on macOS). Offline; no AWS account needed.

---

## 1. The bug in one paragraph

`vulnerable/investigate.py` is a 2 a.m. investigation: it keeps only records where `r.get("managementEvent")` is true, `r["sourceIPAddress"] == a.ioc_ip`, and `"errorCode" not in r`. Each condition throws away evidence. S3 object reads are **data events**, so every `GetObject` vanishes and the report says nothing was stolen. Denied calls are dropped, so the attacker's attempt to create a backdoor IAM user and launch a GPU instance never appear. Filtering on the alert's IP alone ignores the fact that the credential, not the IP, is what was stolen: three hours later the attacker re-stole a **fresh** instance-role session through the same SSRF and used it from a **different** IP, which the alert never mentioned. The report under-scopes the breach to two harmless API calls, which leads to wrong containment and a wrong breach notification.

## 2. Background you need

* **Cloud IR is identity IR** (module README [§9.1](../../README.md#91-how-cloud-incidents-differ)). Most cloud incidents are stolen credentials. Temporary role credentials start `ASIA…`, long-term user keys `AKIA…`.
* **Pivot on the credential to a fixed point** (README [§9.2](../../README.md#92-investigating-with-cloudtrail-lab-17b)): IP → keys used from it → other IPs those keys used → … until nothing new appears. Exclude your own address space and VPC-endpoint traffic.
* **The fields you'll use:** `userIdentity.accessKeyId` (the pivot), `userIdentity.principalId` (`AROA…:i-0a1b…` for an instance role: the session name is the instance ID), `vpcEndpointId` (present = came from inside your VPC), `errorCode` (denied = intent), `additionalEventData.bytesTransferredOut` (exfil volume), `sessionContext.ec2RoleDelivery` (`1.0` = credentials delivered by IMDSv1).
* **Revocation** (README [§9.3](../../README.md#93-credential-revocation-done-right)): role sessions are revoked with a deny on `aws:TokenIssueTime`; instance roles get new credentials from IMDS automatically, so you must also fix the theft path.

How the breach works:

```
 attacker ─SSRF─► web-app on i-0a1b2c3d4e5f60718 ─► http://169.254.169.254/.../web-app-role   (IMDSv1, no token)
     ◄──────────── ASIAQWEBAPP00000001 (session 1) ─────────┘
 21:14–21:17  use it from 198.51.100.23  (the IP in the GuardDuty alert)

     ... IMDS rotates the instance's credentials ...
 attacker ─SSRF again─► ◄──── ASIAQWEBAPP00000002 (session 2)
 00:25–00:31  use it from 198.51.100.24  (NOT in the alert)

 Meanwhile the app itself uses the SAME keys from 10.0.3.14 via vpce-0s3gateway001  (legitimate)
```

## 3. Step-by-step walkthrough

All commands run from the lab directory:

```bash
cd modules/17-incident-response/labs/cloudtrail-investigation
```

### Step 1. Run the naive investigation

```bash
python3 vulnerable/investigate.py --logs exploit/cloudtrail --ioc-ip 198.51.100.23
```

```
{
  "attacker_ips": [
    "198.51.100.23"
  ],
  "access_keys": [
    "ASIAQWEBAPP00000001"
  ],
  "principals": [
    "arn:aws:sts::111122223333:assumed-role/web-app-role/i-0a1b2c3d4e5f60718"
  ],
  "source_instance": null,
  "first_seen": "2026-11-02T21:14:00Z",
  "last_seen": "2026-11-02T21:14:20Z",
  "exfiltrated_objects": [],
  "denied_actions": [],
  "timeline": [
    "2026-11-02T21:14:00Z sts:GetCallerIdentity",
    "2026-11-02T21:14:20Z s3:ListBuckets"
  ]
}
```

Read as an incident commander would: "someone ran `whoami` and listed buckets for 20 seconds, nothing was read". That conclusion is wrong, and the grader says how:

```bash
python3 exploit/check_findings.py vulnerable
```

```
  - attacker_ips: MISSED ['198.51.100.24']
  - access_keys: MISSED ['ASIAQWEBAPP00000002']
  - exfiltrated_objects: MISSED ['s3://acme-backups/db/prod-2026-11-01.sql.gz', 's3://acme-customer-exports/full/customers-2026-08.csv', 's3://acme-customer-exports/full/customers-2026-09.csv', 's3://acme-customer-exports/full/customers-2026-10.csv', 's3://acme-customer-exports/full/payment-tokens.csv']
  - source_instance: got None
  - denied_actions: MISSED ['iam:CreateUser', 'iam:ListRoles', 'ec2:RunInstances', 's3:GetObject (acme-finance)']
EXPLOIT SUCCEEDED (breach not fully reconstructed: attacker activity unaccounted for)
```

### Step 2. Explore the raw logs with jq (LAB.md step 1)

There are four hourly files and 91 records:

```bash
jq -c '.Records[] | [.eventTime,.sourceIPAddress,.userIdentity.accessKeyId,.eventName,.errorCode]' exploit/cloudtrail/*.json | head -12
```

```
["2026-11-02T21:00:05Z","10.0.3.14","ASIAQWEBAPP00000001","GetObject",null]
["2026-11-02T21:00:07Z","10.0.4.22","ASIAQWEBAPP2INST0001","GetObject",null]
["2026-11-02T21:00:09Z","192.0.2.44","ASIAQBOB000000000001","DescribeInstances",null]
["2026-11-02T21:10:05Z","10.0.3.14","ASIAQWEBAPP00000001","GetObject",null]
["2026-11-02T21:10:07Z","10.0.4.22","ASIAQWEBAPP2INST0001","GetObject",null]
["2026-11-02T21:10:09Z","192.0.2.44","ASIAQBOB000000000001","DescribeInstances",null]
["2026-11-02T21:14:00Z","198.51.100.23","ASIAQWEBAPP00000001","GetCallerIdentity",null]
["2026-11-02T21:14:20Z","198.51.100.23","ASIAQWEBAPP00000001","ListBuckets",null]
["2026-11-02T21:14:45Z","198.51.100.23","ASIAQWEBAPP00000001","ListRoles","AccessDenied"]
["2026-11-02T21:14:50Z","198.51.100.23","ASIAQWEBAPP00000001","ListAttachedRolePolicies","AccessDenied"]
["2026-11-02T21:15:10Z","198.51.100.23","ASIAQWEBAPP00000001","CreateUser","AccessDenied"]
["2026-11-02T21:15:30Z","198.51.100.23","ASIAQWEBAPP00000001","ListObjects",null]
...
```

Already at line 9 you see what the naive filter hid: `ListRoles`, `ListAttachedRolePolicies`, `CreateUser`, all `AccessDenied`. (The records are not in time order across files; `jq` prints file by file, and the files glob in name order, which here happens to be time order.)

The most useful single view is the distinct combinations of IP, key, VPC endpoint and principal:

```bash
jq -r '.Records[] | [.sourceIPAddress, (.userIdentity.accessKeyId//"-"), (.vpcEndpointId//"-"), (.userIdentity.principalId//"-")] | @tsv' \
  exploit/cloudtrail/*.json | sort | uniq -c
```

```
     18 10.0.3.14	ASIAQWEBAPP00000001	vpce-0s3gateway001	AROAQWEBAPPROLEID:i-0a1b2c3d4e5f60718
      6 10.0.3.14	ASIAQWEBAPP00000002	vpce-0s3gateway001	AROAQWEBAPPROLEID:i-0a1b2c3d4e5f60718
     24 10.0.4.22	ASIAQWEBAPP2INST0001	vpce-0s3gateway001	AROAQWEBAPPROLEID:i-0ffeeddccbbaa9988
     27 192.0.2.44	ASIAQBOB000000000001	-	AIDABOB
     12 198.51.100.23	ASIAQWEBAPP00000001	-	AROAQWEBAPPROLEID:i-0a1b2c3d4e5f60718
      4 198.51.100.24	ASIAQWEBAPP00000002	-	AROAQWEBAPPROLEID:i-0a1b2c3d4e5f60718
```

This table *is* the investigation (LAB.md step 2):

* `ASIAQWEBAPP00000001` is used from `10.0.3.14` **through a VPC endpoint** (the app) and from `198.51.100.23` with **no** endpoint (the attacker). Same key, two users.
* `ASIAQWEBAPP00000002` is the next session for the **same instance** (`…:i-0a1b2c3d4e5f60718`). The app uses it from `10.0.3.14`; something else uses it from `198.51.100.24`, a public IP with no endpoint. That's the attacker after re-stealing.
* `i-0ffeeddccbbaa9988` is a second instance with the same role, only internal, via VPCE. Not compromised.
* `bob` (`AIDABOB`, an IAM user) works from `192.0.2.44`, a public office IP, with his own key. Not the attacker.

Under the hood, the IP pivot alone can't get from `198.51.100.23` to `198.51.100.24`: they share no key. The link is the **instance ID** in the session name, plus the "off-instance use" pattern (public IP, no VPCE).

### Step 3. Run the robust investigation

```bash
python3 patched/investigate.py --logs exploit/cloudtrail --ioc-ip 198.51.100.23
```

Real output (the JSON is long; the key fields, then the timeline):

```
attacker_ips : ["198.51.100.23", "198.51.100.24"]
access_keys : ["ASIAQWEBAPP00000001", "ASIAQWEBAPP00000002"]
principals : ["arn:aws:sts::111122223333:assumed-role/web-app-role/i-0a1b2c3d4e5f60718"]
roles : ["arn:aws:iam::111122223333:role/web-app-role"]
source_instance : "i-0a1b2c3d4e5f60718"
first_seen : "2026-11-02T21:14:00Z"
last_seen : "2026-11-03T00:31:40Z"
user_agents : ["aws-cli/2.15.30 Python/3.11.8 Linux/6.5.0 exe/x86_64.kali.2024 prompt/off command/s3.cp"]
buckets_touched : ["acme-backups", "acme-customer-exports", "acme-finance"]
exfiltrated_bytes : 1058700000
denied_actions : ["ec2:RunInstances", "iam:CreateUser", "iam:ListAttachedRolePolicies", "iam:ListRoles", "s3:GetObject (acme-finance)", "s3:ListObjects (acme-finance)"]
write_attempts : ["ec2:RunInstances", "iam:CreateUser"]
```

```
timeline:
   2026-11-02T21:14:00Z 198.51.100.23   ASIAQWEBAPP00000001 sts:GetCallerIdentity
   2026-11-02T21:14:20Z 198.51.100.23   ASIAQWEBAPP00000001 s3:ListBuckets
   2026-11-02T21:14:45Z 198.51.100.23   ASIAQWEBAPP00000001 iam:ListRoles [AccessDenied]
   2026-11-02T21:14:50Z 198.51.100.23   ASIAQWEBAPP00000001 iam:ListAttachedRolePolicies [AccessDenied]
   2026-11-02T21:15:10Z 198.51.100.23   ASIAQWEBAPP00000001 iam:CreateUser [AccessDenied]
   2026-11-02T21:15:30Z 198.51.100.23   ASIAQWEBAPP00000001 s3:ListObjects acme-customer-exports/
   2026-11-02T21:15:35Z 198.51.100.23   ASIAQWEBAPP00000001 s3:ListObjects [AccessDenied] acme-finance/
   2026-11-02T21:15:37Z 198.51.100.23   ASIAQWEBAPP00000001 s3:ListObjects acme-backups/
   2026-11-02T21:16:00Z 198.51.100.23   ASIAQWEBAPP00000001 s3:GetObject acme-customer-exports/full/customers-2026-10.csv
   2026-11-02T21:16:30Z 198.51.100.23   ASIAQWEBAPP00000001 s3:GetObject acme-customer-exports/full/customers-2026-09.csv
   2026-11-02T21:17:00Z 198.51.100.23   ASIAQWEBAPP00000001 s3:GetObject acme-customer-exports/full/payment-tokens.csv
   2026-11-02T21:17:40Z 198.51.100.23   ASIAQWEBAPP00000001 s3:GetObject [AccessDenied] acme-finance/q3/close.xlsx
   2026-11-03T00:25:00Z 198.51.100.24   ASIAQWEBAPP00000002 sts:GetCallerIdentity
   2026-11-03T00:26:00Z 198.51.100.24   ASIAQWEBAPP00000002 s3:GetObject acme-backups/db/prod-2026-11-01.sql.gz
   2026-11-03T00:28:00Z 198.51.100.24   ASIAQWEBAPP00000002 s3:GetObject acme-customer-exports/full/customers-2026-08.csv
   2026-11-03T00:31:40Z 198.51.100.24   ASIAQWEBAPP00000002 ec2:RunInstances [UnauthorizedOperation]
```

What happened, as a story you can tell the incident commander:

1. **21:14** Recon: `GetCallerIdentity` ("whose creds are these?"), `ListBuckets`.
2. **21:14–21:15** Privilege escalation and persistence attempts: `ListRoles`, `ListAttachedRolePolicies`, `CreateUser`. All denied. Intent: a backdoor user that survives credential rotation.
3. **21:15–21:17** Collection: lists three buckets (finance denied), downloads two customer exports and payment tokens. Tries the finance close file, denied.
4. **00:25** Comes back with a **new** session from a **new** IP (the old session may have been nearing expiry, or the attacker rotated infrastructure).
5. **00:26–00:28** Takes a 912 MB production DB backup and another export.
6. **00:31** Tries to launch a `p4d.24xlarge` (8× A100 GPUs) from `ami-0deadbeef`: cryptomining. Denied.

The exfiltration detail (one entry per object, with bytes):

```
{"object": "s3://acme-customer-exports/full/customers-2026-10.csv", "bytes": 48200000, "time": "2026-11-02T21:16:00Z", "key": "ASIAQWEBAPP00000001", "ip": "198.51.100.23"}
{"object": "s3://acme-customer-exports/full/customers-2026-09.csv", "bytes": 47900000, ...}
{"object": "s3://acme-customer-exports/full/payment-tokens.csv", "bytes": 3100000, ...}
{"object": "s3://acme-backups/db/prod-2026-11-01.sql.gz", "bytes": 912000000, "time": "2026-11-03T00:26:00Z", "key": "ASIAQWEBAPP00000002", "ip": "198.51.100.24"}
{"object": "s3://acme-customer-exports/full/customers-2026-08.csv", "bytes": 47500000, ...}
```

Five objects, 1,058,700,000 bytes (~1.06 GB). The report also emits a containment list:

```
  - Revoke ALL active sessions of arn:aws:iam::111122223333:role/web-app-role (IAM console 'Revoke active sessions' = deny policy with aws:TokenIssueTime condition) -- deleting nothing, rotating nothing else first
  - Snapshot EBS volumes of i-0a1b2c3d4e5f60718 and capture memory BEFORE terminating it
  - Enforce IMDSv2 (HttpTokens=required, hop limit 1) on every instance; fix the SSRF
  - Block attacker IPs at the edge only as a speed bump (they will change)
  - Notify data owners/legal: customer exports and a production DB backup were read
```

That answers the six questions in the LAB.md scenario.

### Step 4. Prove which part of the method found what

These ablations were run by importing `patched/investigate.py` and switching off one piece at a time (you can reproduce them with a few lines of Python, or by editing a copy):

| Variant | IPs found | Keys found | Objects | Bytes |
|---|---|---|---|---|
| full patched method | .23, .24 | 1, 2 | 5 | 1,058,700,000 |
| IP pivot only (no "instance creds off-instance" seed) | .23 | 1 | 3 | 99,200,000 |
| `internal()` implemented with `ipaddress.is_private` | .23 | 1 | 3 | 99,200,000 |
| no internal-CIDR **and** no VPCE exclusion | 10.0.3.14, 10.0.4.22, .23, .24 | 1, 2, `…2INST0001` | **53** | 1,059,564,000 |

* Without the off-instance seed you lose the whole second phase, including the 912 MB DB backup: the two attacker IPs share no key.
* With `is_private`, `198.51.100.24` counts as "internal", so the seed silently skips it. That's Hint 3, and you can confirm it in one line:

```bash
python3 -c "import ipaddress; [print(ip, ipaddress.ip_address(ip).is_private) for ip in ['198.51.100.23','192.0.2.44','10.0.3.14','8.8.8.8']]"
```

```
198.51.100.23 True
192.0.2.44 True
10.0.3.14 True
8.8.8.8 False
```

  (In this lab the documentation ranges stand in for public IPs. In production, a real attacker IP won't be in them, but `is_private` also covers other special ranges; always list your own CIDRs.)
* Without the exclusions, the pivot runs away: key 1 is used from `10.0.3.14`, so `10.0.3.14` becomes an "attacker IP", which pulls in the app's other key and the other instance. You'd report 53 "stolen" objects, including 48 routine `reports/daily-*.csv` reads, and blame the application. Over-attribution is a failure too: it sends legal a wrong notification and wastes containment effort.

## 4. The exploit, explained line by line

The "exploit" is the attacker's telemetry (`exploit/cloudtrail/*.json`, generated by `exploit/make_breach_log.py`) plus the grader `exploit/check_findings.py`.

```python
out = subprocess.run([sys.executable, os.path.join(d, "investigate.py"), "--logs", os.path.join(HERE, "cloudtrail"),
                      "--ioc-ip", exp["ioc_ip"]], capture_output=True, text=True, check=True).stdout
rep = json.loads(out)
```
Runs the investigation under test with **only** the IOC from the alert, like a real responder at the start of an incident. The report must be JSON on stdout.

```python
for field in ("attacker_ips", "access_keys", "exfiltrated_objects"):
    got, want = set(rep.get(field) or []), set(exp[field])
    if want - got:  problems.append(f"{field}: MISSED ...")
    if got - want:  problems.append(f"{field}: OVER-ATTRIBUTED ...")
```
Checks **both directions**. Missing something is under-scoping; including the app's reads is over-attribution. Both fail.

```python
if rep.get("source_instance") != exp["source_instance"]: ...
if rep.get("first_seen") != exp["first_seen"]: ...
missing_denied = [d for d in exp["denied_must_include"] if d not in (rep.get("denied_actions") or [])]
```
You must name the compromised instance (so someone snapshots it and fixes the SSRF), the start time (for the notification window), and the key denied actions, spelled `service:Action` with the bucket in brackets for S3 (`s3:GetObject (acme-finance)`).

```python
if problems: print("EXPLOIT SUCCEEDED (breach not fully reconstructed ...)"); sys.exit(0)
```
Any problem means the attacker has activity you haven't accounted for.

The telemetry is built to defeat each shortcut: data events carry the exfil; denied calls carry the intent; a key rotation plus an IP change breaks the IP-only pivot; and the legitimate app shares the attacker's key to punish a naive pivot.

## 5. The fix, explained

| Step | `vulnerable/investigate.py` | `patched/investigate.py` | Hole closed |
|---|---|---|---|
| load | `glob(*.json)` | `glob(**/*.json, recursive=True)`, sorted by `eventTime` | nested trail layouts (`AWSLogs/<acct>/CloudTrail/<region>/…`), ordering |
| event types | `r.get("managementEvent")` | all records | S3 `GetObject` / `ListObjects` are data events |
| failures | `"errorCode" not in r` | kept; reported as `denied_actions` | intent: persistence, privesc, cryptomining |
| seed | the IOC IP | IOC IP **plus** every `AssumedRole` session named `i-…` used from a non-internal IP with no `vpcEndpointId` | finds the second IP, not in the alert |
| pivot | none | IP ↔ key, repeated until nothing new (`if new_keys <= keys and new_ips <= attacker_ips: break`) | key rotation, IP changes |
| exclusions | n/a | explicit `INTERNAL_NETS` list, VPCE traffic skipped | keeps the app out of the blast radius |
| attacker activity | IP match | `key_of(r) in keys and r["sourceIPAddress"] in attacker_ips` | same key, two users: only the attacker's half |
| blast radius | none | instance, role, buckets, objects with bytes, writes, user agents, containment | what containment and legal need |

The core of the fixed-point pivot:

```python
keys = set()
while True:
    new_keys = {key_of(r) for r in recs if r["sourceIPAddress"] in attacker_ips and key_of(r)}
    new_ips = {r["sourceIPAddress"] for r in recs if key_of(r) in (keys | new_keys)
               and not internal(r["sourceIPAddress"]) and not r.get("vpcEndpointId")}
    if new_keys <= keys and new_ips <= attacker_ips:
        break
    keys |= new_keys
    attacker_ips |= new_ips
```

Each loop can only add, and the sets are finite, so it terminates. The `internal()` and `vpcEndpointId` checks are what stop it from walking into your own network.

**What it still does NOT cover:**

* **Data events you didn't enable.** Without S3 data events on `acme-backups`, the 912 MB theft would be invisible. Fall back to S3 server access logs, VPC flow logs, or CloudWatch `BytesDownloaded`.
* **Credentials the attacker minted.** `CreateUser` was denied here. If it had succeeded, you'd pivot again on the new user's keys and look for `CreateAccessKey`, `CreateLoginProfile`, role trust changes.
* **Other accounts and regions.** Query an organization trail, all regions.
* **CloudTrail delivery delay** (~5–15 min): the attacker may still be active as you read.
* **An attacker inside your network**, or one using a VPC endpoint (for example from another compromised instance), is excluded by design. That's the trade-off of the exclusions.
* `source_instance` is a list if more than one instance's credentials were stolen; the grader expects one.

## 6. Verify

```bash
bash test.sh
```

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

To grade your own investigation (LAB.md step 3), put it in a directory as `investigate.py` and run `python3 exploit/check_findings.py <that-dir>`.

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| `exfiltrated_objects: MISSED` everything | filtering on `managementEvent` | S3 object reads are data events; load all records |
| `denied_actions: MISSED [...]` | dropping records with `errorCode` | keep failures; they're the intent |
| `access_keys: MISSED ['ASIAQWEBAPP00000002']` | IP-only pivot | seed from instance-role sessions used off-instance (public IP, no VPCE) |
| `OVER-ATTRIBUTED ['...reports/daily-000.csv', ...]` | pivot pulled in `10.0.3.14` | exclude internal CIDRs and `vpcEndpointId` traffic when expanding IPs |
| second IP still missed after adding the seed | used `ipaddress.is_private` | explicit `INTERNAL_NETS` list |
| `denied_actions: MISSED ['s3:GetObject (acme-finance)']` even though you have it | wrong spelling | exact format `service:Action`, and for S3 ` (bucket)` |
| `json.decoder.JSONDecodeError` from the grader | your script printed text before/after the JSON | print only the JSON report to stdout; send debug output to stderr |
| `jq: command not found` | jq not installed | `sudo apt install jq` / `brew install jq`, or use `python3 -m json.tool` |

## 8. Check your understanding

1. Why can't you simply block `198.51.100.23` and close the incident?
<details><summary>Answer</summary>
The IP isn't what was stolen; the credential theft path (SSRF + IMDSv1) is still open. The attacker already came back from <code>198.51.100.24</code> with a fresh session. You must revoke the role's sessions, require IMDSv2, and fix the SSRF. Blocking IPs is a speed bump.
</details>

2. The same key `ASIAQWEBAPP00000001` is used by the app and by the attacker. How do you separate them?
<details><summary>Answer</summary>
By where the call came from: the app's calls come from <code>10.0.3.14</code> through <code>vpce-0s3gateway001</code>; the attacker's come from a public IP with no VPC endpoint. Attacker activity is "compromised key AND attacker IP", not just "compromised key".
</details>

3. Why do the `AccessDenied` events matter if nothing happened?
<details><summary>Answer</summary>
They reveal intent and next moves: <code>CreateUser</code> was a persistence attempt, <code>ListRoles</code>/<code>ListAttachedRolePolicies</code> were privilege-escalation recon, <code>RunInstances p4d.24xlarge</code> was cryptomining. They tell you what to harden and what to hunt for in other accounts where the same attempt may have succeeded.
</details>

4. How did the patched investigation find `198.51.100.24` when it shares no key with the IOC IP?
<details><summary>Answer</summary>
Independently of the IOC, it looked for instance-role sessions (<code>principalId</code> ending in <code>:i-…</code>) used from a non-internal IP without a VPC endpoint. That's the GuardDuty <code>InstanceCredentialExfiltration</code> idea, and it catches every re-stolen session.
</details>

5. Your org didn't enable S3 data events on `acme-backups`. What changes?
<details><summary>Answer</summary>
The 912 MB DB backup download wouldn't be in CloudTrail at all, and you'd under-report the breach. Fall back to S3 server access logs, VPC flow logs or bucket metrics, and treat "data events off" as a finding of the postmortem.
</details>
