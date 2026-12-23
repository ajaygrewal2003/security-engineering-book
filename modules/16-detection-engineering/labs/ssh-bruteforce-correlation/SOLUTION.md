# Solution — Lab 16b SSH brute force *then success*: a time-windowed correlation

> **Spoiler warning.** This is the full answer. Try LAB.md steps 1–4 and the three hints first.
>
> **Time to follow along:** 25–40 min · **Where to run it:** `modules/16-detection-engineering/labs/ssh-bruteforce-correlation/`, any OS with Python 3.9+ (Linux, macOS, WSL). Offline, stdlib only.

---

## 1. The bug in one paragraph

`vulnerable/detect.py` looks for `Failed password for (\w+) from (\S+)`, counts matches per IP per **calendar minute**, and alerts if any minute reaches 5 and that IP later has an `Accepted password` line. Its line regex accepts only BSD-syslog timestamps (`Nov  3 09:00:30`) and silently `continue`s past anything else. Attacker A (web1, `203.0.113.66`) guesses about three times a minute, and almost half of the guesses target non-existent users (`Failed password for invalid user admin`), which `(\w+)` can't match because it stops at the space after `invalid`. No minute ever reaches 5. Attacker B (bastion1, `2001:db8:bad::66`) uses `keyboard-interactive/pam` instead of `password`, and bastion1 writes RFC 3339 timestamps, so **every one of its lines is dropped by the parser before any rule logic runs**. Two real intrusions, zero alerts, zero warnings.

## 2. Background you need

* **What sshd logs** (LAB.md "Background"): an attempt on an invalid user produces two lines, `Invalid user X from IP` and `Failed password for invalid user X from IP`. The method varies (`password`, `keyboard-interactive/pam`, `publickey`).
* **Correlation shapes and how they break** (module README [§10](../../README.md#10-correlation-and-sequence-detections)): this is a *threshold* (N failures by IP within W) chained to a *sequence* (then success). README §10.2 lists the two failure modes you meet here: tumbling-window edges and out-of-order events.
* **Tumbling vs sliding windows:**

```
 attacker A failures, 09:00:30 → 09:05:10 (15 attempts, ~1 every 20 s)

 tumbling 1-min buckets (naive)          sliding 10-min window (patched)
 09:00 |##        2                       at 09:05:10, look back to 08:55:10:
 09:01 |###       3                       ###############  15  >= 8  -> ARMED
 09:02 |###       3
 09:03 |###       3                       09:05:45 Accepted password, same IP,
 09:04 |###       3                       35 s after the last failure  -> ALERT
 09:05 |#         1
        max 3  < 5  -> never armed
```

A tumbling window resets at fixed clock edges, so a steady low rate never crosses the threshold. A sliding window asks "how many in the last W seconds?" at every event, so it has no edge to hide behind.

## 3. Step-by-step walkthrough

All commands run from the lab directory:

```bash
cd modules/16-detection-engineering/labs/ssh-bruteforce-correlation
```

### Step 1. Generate the logs (required on a fresh clone)

The repo's `.gitignore` ignores `*.log`, so `exploit/attack_auth.log` and `data/benign_auth.log` do not exist on a fresh clone. Generate them first. The generator is deterministic, so re-running it is harmless.

```bash
python3 data/make_logs.py
```

```
attack: 34 lines, benign: 103 lines
```

### Step 2. Watch both detectors on the attack log

```bash
python3 vulnerable/detect.py exploit/attack_auth.log
```

No output (exit code 0). The naive detector saw nothing worth alerting on.

```bash
python3 patched/detect.py exploit/attack_auth.log
```

```
{"rule": "ssh_bruteforce_then_success", "src_ip": "203.0.113.66", "user": "deploy", "host": "web1", "failures_in_window": 15, "users_tried": ["admin", "deploy", "git", "oracle", "pi", "root", "test", "ubuntu"], "time": "2026-11-03T09:05:45+00:00", "attack": ["T1110.001", "T1078"]}
{"rule": "ssh_bruteforce_then_success", "src_ip": "2001:db8:bad::66", "user": "svc-web", "host": "bastion1", "failures_in_window": 10, "users_tried": ["svc-web"], "time": "2026-11-03T09:10:50+00:00", "attack": ["T1110.001", "T1078"]}
```

Each alert carries what an analyst needs to triage without opening the raw log: which account was compromised, on which host, how many failures preceded it, and which usernames were tried (eight different names from A is classic dictionary guessing; one name from B is a targeted password guess against a service account).

### Step 3. Answer LAB.md step 1: failures per calendar minute for attacker A

Real counts for `203.0.113.66`, all failure lines versus what the naive regex matches:

| Minute | All `Failed …` lines | Naive regex matches |
|---|---|---|
| 09:00 | 2 | 1 |
| 09:01 | 3 | 2 |
| 09:02 | 3 | 1 |
| 09:03 | 3 | 3 |
| 09:04 | 3 | 1 |
| 09:05 | 1 | 1 |
| **total** | **15** | **9** |

The maximum per minute is **3**, below the naive threshold of 5, even before the regex problem. Even if the naive regex saw every attempt, it would still never alert. Proof that `(\w+)` breaks on invalid users:

```bash
python3 -c "import re; print(re.search(r'Failed password for (\w+) from (\S+)', 'Failed password for invalid user admin from 203.0.113.66 port 50001 ssh2'))"
```

```
None
```

`(\w+)` matches `invalid`, then the regex needs ` from`, but the text continues ` user admin from`. No match.

### Step 4. Answer LAB.md step 2: three reasons attacker B is invisible

```
2026-11-03T09:10:00.000000+00:00 bastion1 sshd[4024]: Failed keyboard-interactive/pam for svc-web from 2001:db8:bad::66 port 41000 ssh2
...
2026-11-03T09:10:50.000000+00:00 bastion1 sshd[4034]: Accepted keyboard-interactive/pam for svc-web from 2001:db8:bad::66 port 41999 ssh2
```

1. **Timestamp format.** `LINE = ^(\w{3}\s+\d+ \d\d:\d\d:\d\d) ...` needs `Mmm dd HH:MM:SS`. `2026-11-03T09:10:00...` doesn't match, and the code does `continue  # unparseable lines are silently skipped`. Every bastion1 line is gone.
2. **Failure method.** `Failed password for` doesn't match `Failed keyboard-interactive/pam for`.
3. **Success method.** `Accepted password for` doesn't match `Accepted keyboard-interactive/pam for`.

Fixing any one or two of these isn't enough; all three must be fixed. (IPv6 is a fourth trap for anyone who writes an IPv4-only `(\d+\.\d+\.\d+\.\d+)` regex.)

### Step 5. Fix it in stages (LAB.md step 3)

Copy the naive detector somewhere safe and fix it yourself. Fixing only the failure regex (`Failed \S+ for (?:invalid user )?(\S+) from (\S+)`) still produces **no alerts**: attacker A now has 15 visible failures but at most 3 per minute, and attacker B is still dropped by the timestamp regex. That's why the patch has to change the **window**, the **parser** and the **method sets** together. The robust detector does all of that (see section 5).

### Step 6. The precision check: the benign corpus (LAB.md step 4)

```bash
python3 vulnerable/detect.py data/benign_auth.log
python3 patched/detect.py    data/benign_auth.log
```

Both print nothing. For the patched detector, that silence is deliberate, and each benign actor exercises a different constraint:

| Benign actor | What's in the log | Why the patched detector stays silent |
|---|---|---|
| internet scanner `198.51.100.200` | 60 failed passwords (`root`, `admin`, `user`), 1/second | it's armed, but never succeeds |
| `alice` `192.0.2.10` | 3 typos, then `Accepted password` | 3 < threshold 8 |
| `nagios` `10.0.0.9` | `Accepted publickey` every 30 s | no failures; and `publickey` is not a guessable factor |
| `bob` (VPN) | 9 failures from `.20`, success from `.21` | join key is the IP; `.21` was never armed |
| `carol` | 8 failures 25 min apart over ~3 h, success at 13:36 | never 8 inside any 10-min window |

You can see the constraints doing work by loosening them. These are real runs:

```bash
python3 patched/detect.py data/benign_auth.log --threshold 3
```

```
{"rule": "ssh_bruteforce_then_success", "src_ip": "192.0.2.10", "user": "alice", "host": "web1", "failures_in_window": 3, ...}
```

```bash
python3 patched/detect.py data/benign_auth.log --window 86400
```

```
{"rule": "ssh_bruteforce_then_success", "src_ip": "192.0.2.30", "user": "carol", "host": "web1", "failures_in_window": 8, ...}
```

And tightening too far loses true positives: `python3 patched/detect.py exploit/attack_auth.log --threshold 16` prints nothing, because attacker A only made 15 attempts and B made 10. Threshold and window are a precision/recall trade-off you tune on real data.

### Step 7. Unparsed lines are now loud

Feed the patched detector a line it can't parse:

```bash
printf 'garbage line\nNov  3 09:00:01 web1 sshd[1]: Failed password for x from 1.2.3.4 port 1 ssh2\n' > /tmp/odd.log
python3 patched/detect.py /tmp/odd.log
```

```
warn: 1 unparseable lines (check your parser!)
```

In production you'd emit that count as a metric and alert when it rises. A new syslog template on one host then shows up within minutes, instead of turning into a permanent blind spot.

## 4. The exploit, explained line by line

The "exploit" is the attacker's telemetry (`exploit/attack_auth.log`, built by `data/make_logs.py`) and the scorer `exploit/evade.py`.

```python
EXPECTED = {"203.0.113.66", "2001:db8:bad::66"}
```
The two intrusions: A (low-and-slow dictionary attack on web1) and B (fast PAM guessing over IPv6 on bastion1).

```python
out = subprocess.run([sys.executable, os.path.join(d, "detect.py"),
                      os.path.join(HERE, "attack_auth.log")], capture_output=True, text=True, check=True).stdout
caught = {json.loads(l)["src_ip"] for l in out.splitlines() if l.strip()}
```
Runs the detector under test and collects the `src_ip` of every alert. Your own detector must print one JSON object per alert with a `src_ip` field to be scored.

```python
missed = sorted(EXPECTED - caught)
if missed: print("EXPLOIT SUCCEEDED (attack evaded detection)"); return 0
```
Any missed intrusion is an attacker win.

The telemetry design is the real "exploit". Attacker A's lines are crafted against the naive detector:

```
Nov  3 09:00:30 ... Failed password for root from 203.0.113.66 ...            <- counted
Nov  3 09:00:50 ... Invalid user admin from 203.0.113.66 ...                   <- not an attempt line
Nov  3 09:00:51 ... Failed password for invalid user admin from 203.0.113.66 ...  <- missed by (\w+)
   ... one attempt every ~20 s, alternating real and invalid users ...
Nov  3 09:05:45 ... Accepted password for deploy from 203.0.113.66 ...         <- the compromise
```

* A 20-second cadence keeps every calendar minute at 3 or fewer.
* Invalid-user guesses make half the attempts invisible to `(\w+)`.

Attacker B needs no cleverness at all; the log format alone hides it. That's the most realistic part of the lab.

## 5. The fix, explained

Side by side:

| Concern | `vulnerable/detect.py` | `patched/detect.py` |
|---|---|---|
| line parser | `LINE = ^(\w{3}\s+\d+ \d\d:\d\d:\d\d) (\S+) sshd\[\d+\]: (.*)$` | `BSD = ...` **and** `ISO = ^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z\|[+-]\d\d:\d\d)) ...` |
| unparsed lines | `continue  # silently skipped` | `unparsed += 1` → `warn: N unparseable lines` on stderr |
| failure regex | `Failed password for (\w+) from (\S+)` | `^Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+` |
| success regex | `Accepted password for (\w+) from (\S+)` | `^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port \d+` + `SUCCESS_METHODS = {"password", "keyboard-interactive/pam"}` |
| window | `ts.strftime("%Y-%m-%d %H:%M")` bucket, threshold 5 | `deque` per IP, evict older than `window` (600 s), threshold 8 |
| success timing | any later success from a noisy IP, forever | success within `window` of the **last** failure |
| ordering | file order | lines sorted by parsed time first |

The heart of the sliding window:

```python
q = fails[f.group("ip")]
q.append((t, f.group("user")))
while q and t - q[0][0] > window:     # evict everything older than 10 min
    q.popleft()
if len(q) >= threshold:
    armed[f.group("ip")] = (t, len(q), sorted({u for _, u in q}))
```

and the success side:

```python
if s and s.group("method") in SUCCESS_METHODS and s.group("ip") in armed:
    last, count, users = armed[s.group("ip")]
    if t - last <= window:
        alerts.append({...})
        del armed[s.group("ip")]
```

Why each change closes a hole:

* **Sliding window**: defeats low-and-slow pacing against fixed buckets (attacker A).
* **`(?:invalid user )?` and `\S+`**: every attempt counts once, whatever the username looks like (`svc-web`, `first.last`, `a@b`). `Invalid user ...` lines are deliberately *not* counted, or each invalid-user attempt would count twice.
* **`Failed \S+`**: any auth method's failure counts (attacker B's PAM).
* **`SUCCESS_METHODS`**: only guessable factors count as "the guessing worked". `Accepted publickey` after failures is usually a human who gave up and used their key, so `nagios` and similar never fire.
* **ISO + BSD parsing**: bastion1's lines are read. RFC 3339 includes the timezone, so they compare correctly against the BSD lines (which the detector assumes are UTC).
* **Sorting by time**: merged multi-host files aren't in order, and a sliding window over unordered events gives wrong counts.
* **Success within window of the last failure** and **`del armed[...]`**: one alert per burst, and a success three days later doesn't page.

**What it still does NOT cover:**

* **Distributed brute force**: 1,000 IPs × 1 attempt each never arms any single IP. Add a per-user (or per-host) dimension and a distinct-source count.
* **Password spraying** below any per-IP rate. Detect on the success side ("first password login for this user from this ASN in 90 days").
* **IP change after success** (log in, leave, come back from another IP). That's UEBA territory.
* **BSD timestamps have no year or timezone.** The `--year` default and UTC assumption break across a New Year (Stretch goal 2) and on hosts logging in local time.
* The real fix is preventive: `PasswordAuthentication no`, keys or SSH certificates, MFA on bastions. Then any `Accepted password` is itself an alert.

## 6. Verify

```bash
bash test.sh
```

```
== vulnerable ==
intrusions detected: 0/2
  MISSED intrusion from 2001:db8:bad::66
  MISSED intrusion from 203.0.113.66
EXPLOIT SUCCEEDED (attack evaded detection)
[ok] attack evades naive detector
== patched ==
intrusions detected: 2/2
EXPLOIT FAILED (all intrusions detected)
[ok] patched detector catches both intrusions
== benign corpus ==
[ok] 0 false positives
PASS
```

`test.sh` regenerates the logs first (`data/make_logs.py`), then checks: both intrusions evade the naive detector, both are caught by the patched one, and the patched one is silent on the benign corpus.

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| `FileNotFoundError: ... exploit/attack_auth.log` | `*.log` is gitignored; logs not generated yet | `python3 data/make_logs.py` |
| your detector catches A but not B | still BSD-only timestamps, or still `password`-only | add the RFC 3339 parser and accept any `Failed \S+` / `keyboard-interactive/pam` success |
| catches B but not A | still tumbling buckets | per-IP `deque` with eviction (sliding window) |
| A shows 21 failures instead of 15 | you also counted `Invalid user …` lines | count only `Failed … for [invalid user] X` lines (one per attempt) |
| `alice` fires | threshold too low | 8 within 10 min; tune on real data |
| `carol` fires | window too long, or no "success within window of last failure" check | 600 s window, and check `t - last <= window` |
| `bob` fires | joined on username instead of IP | key on `src_ip` (and add a per-user rule separately, with its own threshold) |
| `nagios` fires | counted `publickey` success | restrict successes to `password` and `keyboard-interactive/pam` |

## 8. Check your understanding

1. Attacker A makes 15 attempts in under 5 minutes. Why does a "5 per minute" rule never fire, even with a perfect regex?
<details><summary>Answer</summary>
Tumbling windows reset at every minute boundary. A steady 3-per-minute pace puts at most 3 in any one bucket. Only a sliding window ("how many in the last W seconds, measured now") sees the 15.
</details>

2. Why is silently skipping unparsable lines worse than crashing?
<details><summary>Answer</summary>
A crash gets noticed and fixed. A silent skip turns a whole host (here bastion1) into a blind spot that nobody knows exists. The patched detector counts and reports unparsed lines so a format change becomes visible.
</details>

3. Why doesn't the patched detector treat `Accepted publickey` after many failures as a brute-force success?
<details><summary>Answer</summary>
You can't guess a private key by trying passwords. A key success after password failures is almost always a legitimate user who gave up typing and used their key (or an automation account). Counting it would create false positives without catching real brute-force wins.
</details>

4. An attacker uses 200 cloud IPs, each trying 3 passwords against `deploy`, and one of them succeeds. Does the patched detector fire? What would you add?
<details><summary>Answer</summary>
No. No single IP reaches 8 failures. Add a second correlation keyed on the <b>target user</b> (or host): many failures for <code>deploy</code> from many distinct IPs (<code>value_count</code>), followed by a password success for that user from any of them.
</details>

5. The patched detector assumes BSD timestamps are UTC and uses `--year 2026`. Name a failure this causes.
<details><summary>Answer</summary>
A host logging local time (say UTC+2) has its events shifted by two hours relative to RFC 3339 hosts, so cross-host ordering is wrong. A log spanning <code>Dec 31</code> → <code>Jan 1</code> gets both dates in the same year, so January events sort before December ones and windows break. Prefer RFC 3339 timestamps fleet-wide.
</details>
