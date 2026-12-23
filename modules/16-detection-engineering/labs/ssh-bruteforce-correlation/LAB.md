# Lab 16b — SSH brute force *then success*: a time-windowed correlation

**Difficulty:** ★★☆☆ · **Time:** 45–75 min · **Runs:** offline, Python 3 stdlib

> **Mapping for this detection lab**
>
> | Directory | Meaning here |
> |---|---|
> | `vulnerable/detect.py` | **weak detection**: one regex, fixed calendar-minute buckets, BSD-syslog timestamps only |
> | `patched/detect.py` | **robust detection**: every failure flavour, sliding window, both timestamp formats, IPv6, loud about unparsed lines |
> | `exploit/attack_auth.log` + `evade.py` | the **attacker's telemetry**. "Exploit succeeds" means an intrusion produced no alert |
>
> `test.sh` passes when both intrusions evade the weak detector, both are caught by the robust one, and the robust one raises **zero** alerts on `data/benign_auth.log`, which contains a 60-attempt internet scanner, a fat-fingered admin, a monitoring host, a VPN user, and a slow forgetful user.

## Goal

"Many failed SSH logins" is noise, because every internet-facing host gets thousands a day. The signal is **many failures followed by a success from the same source**: the guessing worked. Build that correlation so it survives a patient attacker and heterogeneous log formats.

## Background: what sshd actually logs

```
Nov  3 09:00:50 web1 sshd[4002]: Invalid user admin from 203.0.113.66 port 50001
Nov  3 09:00:51 web1 sshd[4003]: Failed password for invalid user admin from 203.0.113.66 port 50001 ssh2
Nov  3 09:01:10 web1 sshd[4004]: Failed password for deploy from 203.0.113.66 port 50002 ssh2
2026-11-03T09:10:00.000000+00:00 bastion1 sshd[4024]: Failed keyboard-interactive/pam for svc-web from 2001:db8:bad::66 port 41000 ssh2
Nov  3 09:05:45 web1 sshd[4031]: Accepted password for deploy from 203.0.113.66 port 50999 ssh2
```

* One attempt against a **non-existent** user produces two lines (`Invalid user …` and `Failed password for invalid user …`). Count *attempts*, not lines.
* The auth method varies: `password`, `keyboard-interactive/pam`, `publickey`. `Accepted publickey` after password failures is usually a human who gave up and used their key. Don't treat it as a brute-force success.
* BSD syslog timestamps have **no year and no timezone**. rsyslog's `RSYSLOG_FileFormat` writes RFC 3339 instead. One fleet, two formats.

## Setup & steps

```bash
cd modules/16-detection-engineering/labs/ssh-bruteforce-correlation
python3 data/make_logs.py                 # REQUIRED on a fresh clone: *.log is gitignored
python3 vulnerable/detect.py exploit/attack_auth.log    # silence
python3 patched/detect.py    exploit/attack_auth.log    # two alerts
bash test.sh
```

> **Note:** the repo's `.gitignore` ignores `*.log`, so `exploit/attack_auth.log` and `data/benign_auth.log` do not exist on a fresh clone. Run `data/make_logs.py` first (it is deterministic, so re-running it is harmless). `test.sh` runs it for you.

1. Read `exploit/attack_auth.log`. Count failures per IP per calendar minute for attacker A. What's the maximum?
2. Why does attacker B (bastion1) produce nothing at all in the naive detector? There are three independent reasons.
3. Fix `vulnerable/detect.py` yourself before reading `patched/`.
4. Make sure your fix produces **no alert** for `bob` (failures from `.20`, success from `.21`) or for `carol` (8 failures spread over 3 hours).

<details><summary>Hint 1</summary>
Fixed (tumbling) windows have edges. Three attempts a minute never reaches 5 in any single minute, but there are 15 within five minutes. Use a <b>sliding</b> window: a deque per IP, evict entries older than <code>window</code>.
</details>

<details><summary>Hint 2</summary>
<code>(\w+)</code> stops at a space, so it captures <code>invalid</code> and the rest of the regex fails. Usernames can also contain <code>.</code>, <code>-</code>, <code>@</code>.
</details>

<details><summary>Hint 3</summary>
The naive line regex only accepts <code>Mmm dd HH:MM:SS</code>. Every bastion1 line is silently skipped, and so is everything from any host whose syslog template is different. A parser that swallows lines it can't read is a blind spot nobody sees.
</details>

<details><summary>Solution</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

Weak detector failure modes:

| # | Weakness | Exploited by |
|---|---|---|
| 1 | Tumbling 1-minute buckets, threshold 5 | Attacker A: 3 tries/min for 5 min (low-and-slow) |
| 2 | `Failed password for (\w+) from` ignores `invalid user` lines | Attacker A: 6 of 15 attempts are against invalid users |
| 3 | Only `password` method | Attacker B: `keyboard-interactive/pam` |
| 4 | Only BSD timestamps; unparsed lines silently dropped | Attacker B: bastion1 uses RFC 3339 |
| 5 | `Accepted password` only | Attacker B succeeds via `keyboard-interactive/pam` |

The robust version (`patched/detect.py`):

```python
FAIL = re.compile(r"^Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+")
...
q = fails[ip]; q.append((t, user))
while q and t - q[0][0] > window: q.popleft()      # sliding window
if len(q) >= threshold: armed[ip] = (t, len(q), users)
...
if ok and method in {"password", "keyboard-interactive/pam"} and ip in armed \
       and t - armed[ip][0] <= window:  -> ALERT
```

It also sorts lines by parsed time (files merged from many hosts are not ordered) and prints a warning with the count of unparseable lines.
</details>

## Why the patch works

The robust detector models the **behaviour** (a burst of failed guesses from one source, then a guessable-factor success from that source) rather than one log line's spelling. A sliding window has no edges for an attacker to straddle. Counting every failure flavour removes the "use invalid usernames" and "use PAM" evasions. Handling both timestamp formats, and reporting unparsed lines, closes the silent-drop blind spot.

**What it doesn't cover:**

* **Distributed** brute force: 1,000 IPs × 1 attempt each. Correlate per *target user* (or per host) too, and use threshold-on-distinct-sources.
* **Password spraying** (one password × many users) at a rate below any per-IP threshold. Detect on the success side instead: "first successful password login for this user from this ASN/country in 90 days".
* Attackers who stop after a success and come back hours later from another IP with the same creds. That's a UEBA "new source for user" problem.
* The right fix is preventive: `PasswordAuthentication no`, keys or SSH certificates, MFA on bastions. Then *any* `Accepted password` is an alert.

## Detection idea

Ship this as a SIEM correlation rule. In Sigma 2.0 correlation syntax it's an `event_count` rule (failures ≥ 8 over 10 min, grouped by `src_ip`) chained with a `temporal_ordered` correlation to the success event. In Splunk: `transaction src_ip maxspan=10m startswith=… endswith=…`, or better, `streamstats time_window=10m count by src_ip`.

## Stretch goals

1. Add a per-user dimension so a 50-IP distributed attack on `deploy` fires.
2. Add the year-rollover bug: a file that spans `Dec 31 23:59:59` → `Jan  1 00:00:01`. Fix the year inference.
3. Emit OCSF `Authentication` (class 3002) events from the parser, then write the correlation on the normalised events using the lab 16a engine.
