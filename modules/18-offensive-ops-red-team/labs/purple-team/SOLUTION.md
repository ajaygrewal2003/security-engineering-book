# Solution — Lab 18c Purple team: turn the attack chain into a detection

> **Spoiler warning.** This is the full answer. Do LAB.md steps 1–2 yourself first (work out why the naive rule is silent); it takes five minutes and it's the lesson.
>
> **Time to follow along:** 25–40 min · **Where to run it:** `modules/18-offensive-ops-red-team/labs/purple-team/`, any OS with Python 3.9+. Offline, stdlib only. `capture.py` briefly starts lab 18a's vulnerable server on a random free localhost port and stops it again. Do labs 18a and 16a first.

---

## 1. The bug in one paragraph

`vulnerable/rules/backup_then_admin.json` was written by copying literals out of one imagined event: step 1 is `"path|cased": "/config.bak"`, step 2 is `"path|cased": "/admin/flag"`, joined `by: "src_ip"` within 600 s. The engine's default operator is **equality**, so step 1 only matches a path that is exactly `/config.bak`. Lab 18a's exploit requests `/config.bak?cb=1734` (a cache-buster), which fetches the same file because the app ignores the query string, but is a different string in the log. Step 1 never matches, so the sequence never starts, and the attack that is plainly in the log produces no alert. The rule also has no outcome check, so it **does** fire on a harmless scanner that got a `404` for `/config.bak` and a `401` for `/admin/flag`. It misses the real attack and pages on noise.

## 2. Background you need

* **Purple teaming** (module README [§9](../../README.md#9-purple-teaming)): red executes a technique, blue checks the telemetry, together they write or tune the detection, red re-runs a variation. The goal is coverage, with precision.
* **The engine** is lab 16a's mini-Sigma engine (`engine.py` here is lab 16a's `../../../16-detection-engineering/labs/sigma-mfa-accesskey/patched/engine.py` plus one extra transform, `pathnorm`, for URL-path normalization). Key semantics: default operator is equality; `|re` is `re.search` (matches anywhere, anchoring is your job); `|startswith`; strings compare case-insensitively unless `|cased`; transforms (`urldecode`, `lower`, `strip`, `pathnorm`) run left-to-right on the value before comparison; a sequence rule keeps partial matches per join key and alerts when the steps complete in order within `within_seconds`. See lab 16a's SOLUTION.md for the internals.
* **The attack** is lab 18a: read the served `/config.bak` backup, take the admin token, call `/admin/flag`. Both requests return `200`.
* **Equivalent URLs** (LAB.md Hint 1): many strings can fetch the same resource. A rule that hard-codes one spelling is evaded by any other.

What the detector sees and how the robust rule decides:

```
 attack_access.jsonl
 ts0   198.51.100.23  GET /config.bak?cb=1734  200  ─► backup_read?  normalize path, regex backup-suffix AND 200  ✓  open partial for key 198.51.100.23
 ts0+  198.51.100.23  GET /admin/flag          200  ─► admin_access? startswith /admin/ AND status 200          ✓  same key, < 600 s  ─► ALERT

 naive rule:  "/config.bak?cb=1734" == "/config.bak" ?  no  ─► no partial ever opens ─► silence
```

## 3. Step-by-step walkthrough

All commands run from the lab directory:

```bash
cd modules/18-offensive-ops-red-team/labs/purple-team
```

### Step 1. Capture the real telemetry from lab 18a

```bash
python3 exploit/capture.py
```

```
[1] leaked admin token from /config.bak: adm_live_7f3c9a1e2b8d4f60
[2] GET /admin/flag with stolen token -> 200
    {"flag": "FLAG{backup_file_leaked_the_admin_token}"}
EXPLOIT SUCCEEDED
captured 2 access-log events to .../modules/18-offensive-ops-red-team/labs/purple-team/exploit/attack_access.jsonl (exploit rc=0)
```

Under the hood, `capture.py` picks a free port, starts `../attack-chain-flag/vulnerable/server.py` with `ACCESS_LOG` pointing at `exploit/attack_access.jsonl`, runs lab 18a's exploit against it, then terminates the server. Nothing in the log is hand-written.

```bash
cat exploit/attack_access.jsonl
```

```
{"ts": "2026-12-23T20:38:23.060804Z", "src_ip": "198.51.100.23", "method": "GET", "path": "/config.bak?cb=1734", "status": 200, "session": null, "user_agent": "chain-poc/1.0"}
{"ts": "2026-12-23T20:38:23.062054Z", "src_ip": "198.51.100.23", "method": "GET", "path": "/admin/flag", "status": 200, "session": "admin-token", "user_agent": "chain-poc/1.0"}
```

(Your timestamps will be the time you ran it.) Two `200`s, about a millisecond apart, same client. The `src_ip` is the `X-Forwarded-For` value lab 18a's exploit sends.

### Step 2. Run the naive rule (LAB.md step 1)

```bash
python3 engine.py --rules vulnerable/rules --logs exploit/attack_access.jsonl
```

No output: zero alerts.

```bash
python3 exploit/evade.py vulnerable
```

```
alerts fired: 0; attacking sources 6, caught 0, missed 6
  MISSED: 198.51.100.23
  MISSED: 203.0.113.10
  MISSED: 203.0.113.11
  MISSED: 203.0.113.12
  MISSED: 203.0.113.13
  MISSED: 203.0.113.14
EXPLOIT SUCCEEDED (attack evaded detection)
```

The six "attacking sources" are the primary chain (`198.51.100.23`, from `attack_access.jsonl`) plus five equivalent-spelling chains in `exploit/attack_variants.jsonl` (`/config.bak;`, `/config.bak%3Fx`, `/config.bak/`, `/settings.php~`, `/.config.swp`), each from its own IP. The naive rule misses every one.

### Step 3. Find out why (LAB.md step 2)

Put the rule and the log line side by side:

```
 rule   backup_read:   "path|cased": "/config.bak"        operator: equals (default), exact case
 log    path:          "/config.bak?cb=1734"
                        ^^^^^^^^^^^ same resource ...  ^^^^^^^^ ... but not the same string
```

Step 1 fails, so `run_sequence()` never opens a partial match for `198.51.100.23`, and step 2's perfectly matching `/admin/flag` event has nothing to complete. The other brittle choices (`|cased`, step 2 pinned to exactly `/admin/flag`, raw `src_ip` key) don't matter for *this* log, but each is another one-character evasion (`/CONFIG.BAK`, `/admin/users`, a trailing space in a forwarded header).

Now the precision side. Run the naive rule on the benign corpus:

```bash
python3 engine.py --rules vulnerable/rules --logs data/benign_access.jsonl
```

It produces one alert, for key `192.0.2.99`, built from these events (condensed):

```
192.0.2.99 [('/config.bak', 404), ('/admin/flag', 401)]
```

That's `scanbot/0.9` probing paths and getting nothing: a `404` and a `401`. The naive rule has no outcome check, so failed probes look like a successful chain. Missing the real attack while paging on an internet scanner is the worst of both worlds.

### Step 4. Run the robust rule (LAB.md step 3)

```bash
python3 exploit/evade.py patched
```

```
alerts fired: 6; attacking sources 6, caught 6, missed 0
EXPLOIT FAILED (attack was detected)
```

All six sources — the primary chain and the five variant spellings — fire. The primary alert itself:

```bash
python3 engine.py --rules patched/rules --logs exploit/attack_access.jsonl | python3 -m json.tool
```

```
{
    "events": [
        {
            "method": "GET",
            "path": "/config.bak?cb=1734",
            ...
            "src_ip": "198.51.100.23",
            "status": 200,
            ...
        },
        {
            "method": "GET",
            "path": "/admin/flag",
            "session": "admin-token",
            "src_ip": "198.51.100.23",
            "status": 200,
            ...
        }
    ],
    "key": "198.51.100.23",
    "level": "high",
    "rule_id": "c0ffee18-0003-4d2a-9b7e-robust000001",
    "title": "Config-backup disclosure followed by admin API access (robust)"
}
```

The alert carries both events, so an analyst sees the backup read and the admin call without searching. `"session": "admin-token"` on the second event also tells them which credential was used: the static token, not a login.

### Step 5. The precision check (LAB.md step 4)

```bash
python3 engine.py --rules patched/rules --logs data/benign_access.jsonl | wc -l
```

```
0
```

Why each benign actor stays silent:

| Benign event(s) | Robust rule's verdict |
|---|---|
| `scanbot` `192.0.2.99`: `/config.bak` 404, `/backup.old` 404, `/admin/flag` 401 | `backup_read` and `admin_access` both require `status: 200` |
| monitor `192.0.2.50`: `/admin/health` 200 ×3 | step 2 only; no preceding backup 200 from that IP |
| real admin `192.0.2.70`: `/admin/flag` 200, `/admin/users` 200 | step 2 only |
| backup service `192.0.2.60`: `/reports/export.backup` 200 | step 1 matches, but that IP never touches `/admin/` |
| editor `192.0.2.80`: `/templates/app.config` 200 | same: step 1 alone |
| ordinary browsing (`/`, `/login`, `/style.css`, `/favicon.ico` 404) | matches neither step |

### Step 6. Prove that each precision feature is necessary

Two variations of the robust rule, run on the benign corpus (copies in a scratch directory; real outputs):

**Without `status: 200`** on either step:

```
  192.0.2.99 [('/config.bak', 404), ('/admin/flag', 401)]
  192.0.2.99 [('/backup.old', 404), ('/admin/flag', 401)]
```

Two false positives, both the scanner: exactly the naive rule's mistake, twice (the regex matches `.old` too).

**Without the sequence** (just `backup_read` as a single-event rule with `condition: backup_read`):

```
  192.0.2.60 [('/reports/export.backup', 200)]
  192.0.2.80 [('/templates/app.config', 200)]
```

Two false positives: legitimate backup and config downloads. So the outcome check removes the scanner noise, and the sequence (backup **then** admin, same IP, within 10 minutes) removes the legitimate-download noise. Neither alone is enough.

### Step 7. Red tries a variation (the last step of the purple loop)

How robust is the robust backup step now? It **normalizes the path first** (`path|urldecode|pathnorm|re`) and then matches `(?i)/[^?;]*(\.(bak|old|bkp|backup|save|swp|swo|config)|~)$`. Running each spelling through the engine's `urldecode`+`pathnorm` transforms and then the regex (real results):

| Path | After urldecode+pathnorm | Regex |
|---|---|---|
| `/config.bak` | `/config.bak` | match |
| `/config.bak?cb=1734` | `/config.bak` | match |
| `/CONFIG.BAK` | `/CONFIG.BAK` | match |
| `/reports/export.backup` | `/reports/export.backup` | match |
| `/config.bak;` | `/config.bak` | match |
| `/config.bak;x` | `/config.bak` | match |
| `/config.bak%3Fx` | `/config.bak` | match |
| `/config.bak/` | `/config.bak` | match |
| `/config.json~` | `/config.json~` | match |
| `/settings.php~` | `/settings.php~` | match |
| `/.config.swp` | `/.config.swp` | match |
| `/index.html` | `/index.html` | **no match** |

`pathnorm` drops the query (`?…`) and `;params` and collapses a trailing slash; `urldecode` (run first) turns `%3F` back into `?` so it too is dropped. That's why all five spellings in `attack_variants.jsonl` collapse to `/config.bak` and fire. The `~` and `.swp`/`.swo` alternatives cover editor backups. Spellings like `//config.bak`, `/./config.bak` and `/a/../config.bak` also match, because the regex is searched anywhere and the string still ends in `.bak`. What this still can't see is the same trick on the *admin* step: `//admin/flag` or `/./admin/flag` fail `startswith: /admin/` on a server that resolves them to `/admin/flag`. That needs path canonicalization at ingest, not just prefix or suffix matching. Add any new spelling as a lab-16c fixture before widening the rule.

## 4. The exploit, explained line by line

`exploit/capture.py` (produces the telemetry):

```python
LAB18A = os.path.normpath(os.path.join(HERE, "..", "..", "attack-chain-flag"))
...
open(OUT, "w").close()  # truncate
port = free_port()
env = dict(os.environ, ACCESS_LOG=OUT)
proc = subprocess.Popen([sys.executable, server, str(port)], env=env, ...)
...
rc = subprocess.run([sys.executable, exploit, str(port)]).returncode
time.sleep(0.2)  # let the last log line flush
finally:
    proc.terminate(); proc.wait()
```
It reuses lab 18a unchanged: same server, same exploit, a random free port (so it never collides with an 18a server you left running), and the server's own `ACCESS_LOG` feature. If lab 18a is missing, it keeps the committed copy.

`exploit/evade.py` (scores a rule set):

```python
ATTACKER_IP = "198.51.100.23"  # the primary chain's X-Forwarded-For source
logs = [ATTACK] + ([VARIANTS] if os.path.exists(VARIANTS) else [])
...
caught = {a.get("key", "").strip().lower() for a in alerts}
expected = {ATTACKER_IP} | src_ips(VARIANTS)   # every attacking source must be caught
missed = sorted(expected - caught)
if missed:
    print("EXPLOIT SUCCEEDED (attack evaded detection)"); return 0
```
It replays the primary telemetry plus `attack_variants.jsonl` (the equivalent spellings), and the attack counts as detected only if *every* attacking source's IP shows up as an alert `key`. A single-event rule (no sequence, so no `key`) wouldn't count, which nudges you toward correlating the chain rather than alerting on one request.

## 5. The fix, explained

```diff
   "detection": {
     "backup_read": {
-      "path|cased": "/config.bak"
+      "path|urldecode|pathnorm|re": "(?i)/[^?;]*(\\.(bak|old|bkp|backup|save|swp|swo|config)|~)$",
+      "status": 200
     },
     "admin_access": {
-      "path|cased": "/admin/flag"
+      "path|startswith": "/admin/",
+      "status": 200
     }
   },
   "sequence": {
     "steps": ["backup_read", "admin_access"],
-    "by": "src_ip",
+    "by": "src_ip|strip|lower",
     "within_seconds": 600,
     "timestamp": "ts"
   }
```

Reading the normalized backup step:

```
path|urldecode|pathnorm           decode %xx, then drop ?query, ;params and a trailing /
(?i)                              case-insensitive (redundant with the engine default, harmless)
/[^?;]*                           a slash, then anything (no ? or ; survive normalization anyway)
(\.(bak|old|bkp|backup|save|swp|swo|config)|~)   a backup extension OR a trailing ~
$                                 at the end of the normalized path
```
Because `pathnorm` already removed the query, `;params` and the trailing slash (and `urldecode` ran first, so `%3F` became `?` and was dropped), the regex only has to recognise the suffix at the end of a clean path.

| Change | Hole closed |
|---|---|
| `\|urldecode\|pathnorm` before the regex | `?query`, `;params`, trailing `/`, `%3F` and other encodings — every spelling in `attack_variants.jsonl` |
| `\|re` on a suffix class incl. `~`/`.swp`/`.swo` | other backup names and editor backups; case |
| `status: 200` on both steps | scanner probes (404/401) no longer look like a chain |
| `startswith: /admin/` | any admin endpoint, not just `/admin/flag` |
| `by: src_ip\|strip\|lower` | stray whitespace or case in a forwarded header can't split the join |
| sequence + 600 s window (kept) | legitimate backup downloads and legitimate admin use don't alert on their own |

As in lab 16a, the alert keeps the raw events (`/config.bak?cb=1734`), so evidence isn't rewritten by the normalisation.

**What it still does NOT cover:**

* **Different IPs for the two steps.** Read the backup from one host, use the token from another, and the join key differs. Add a rule on the credential: any use of a static admin token (`session: "admin-token"`) from a new IP, or a short global window.
* **Path spellings that change the resource string on the admin step** (`//admin/flag`, `/./admin/flag`, `/x/../admin/flag`), which fail `startswith: /admin/`. `pathnorm` handles query/`;params`/trailing-slash and `urldecode` handles `%xx`, but collapsing `.`/`..`/duplicate slashes is path *canonicalization*, best done at ingest.
* **A chain without a served backup**: the token leaked through Git history, logs, or SSRF. Each source needs its own detection.
* **Telemetry gaps**: if the proxy drops the query string or `X-Forwarded-For`, both the evasion and the join change. And `X-Forwarded-For` is client-controlled unless your load balancer overwrites it (see lab 18b).
* **A legitimate public backup endpoint** followed by admin use from the same IP (a partner's service account). Allowlist it with a `not filter` selection (Stretch goal 1).

## 6. Verify

```bash
bash test.sh
```

```
== capture attacker telemetry by running lab 18a ==
[1] leaked admin token from /config.bak: adm_live_7f3c9a1e2b8d4f60
[2] GET /admin/flag with stolen token -> 200
    {"flag": "FLAG{backup_file_leaked_the_admin_token}"}
EXPLOIT SUCCEEDED
captured 2 access-log events to .../modules/18-offensive-ops-red-team/labs/purple-team/exploit/attack_access.jsonl (exploit rc=0)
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
[ok] naive rule false-positives on the benign scanner (1 alert(s)) -- that's the point of the lab:
      FP: 192.0.2.99 -> /config.bak (404) , /admin/flag (401)
PASS
```

`test.sh` regenerates the primary telemetry from lab 18a (falling back to the committed copy if that fails, and restoring the committed copy when it exits), then checks: the naive rule misses every source (primary + the five variant spellings), the robust rule catches all six, the robust rule is silent on the benign corpus, and — the lesson — the naive rule *false-positives* on the benign scanner that probed `/config.bak` (404) then `/admin/flag` (401).

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| `[warn] capture failed; using committed attack_access.jsonl` | lab 18a missing or its server failed to start | fine for this lab; check `../attack-chain-flag/` exists if you want fresh telemetry |
| your rule still misses `/config.bak?cb=1734` | used equality, `endswith ".bak"`, or a regex anchored with `$` only | normalize first with `path\|urldecode\|pathnorm\|re` (drops the query before the regex runs), or allow a query string after the suffix: `(\?\|$)` |
| `json.decoder.JSONDecodeError` loading your rule | single backslashes in the regex | in JSON write `\\.` and `\\?` |
| robust rule fires on `192.0.2.99` | no `status: 200` on one of the steps | require 200 on both |
| fires on `192.0.2.60` or `192.0.2.80` | single-event rule, or `condition` instead of `sequence` | keep the two-step sequence keyed on `src_ip` |
| `evade.py` says MISSED although your rule printed an alert | alert has no `key` (single-event rule) or keyed on something other than the IP | use a `sequence` with `by: "src_ip..."` |
| `RuleError: sequence step 'x' is not a selection` | a step name doesn't match a key under `detection` | spell the step names exactly as the selections |

## 8. Check your understanding

1. The naive rule both misses the attack and fires on benign traffic. Explain each in one sentence.
<details><summary>Answer</summary>
It misses because <code>/config.bak?cb=1734</code> isn't equal to <code>/config.bak</code>, so step 1 never matches; it fires on the scanner because nothing requires the requests to have succeeded, so a 404 and a 401 look like a completed chain.
</details>

2. Why isn't "any 200 on a backup-suffixed path" enough as the paging rule?
<details><summary>Answer</summary>
Legitimate backup and config downloads exist (<code>/reports/export.backup</code>, <code>/templates/app.config</code>): Step 6 showed two false positives. It's a good low-severity hunting signal; the page-worthy alert is the sequence "backup 200 then admin 200 from the same client".
</details>

3. Red changes the exploit to fetch `/config.bak;x` or `/config.bak%3Fx`. Does the robust rule fire?
<details><summary>Answer</summary>
Yes. The backup step normalizes the path with <code>urldecode</code> then <code>pathnorm</code> before matching: <code>%3F</code> decodes to <code>?</code>, then the query and <code>;params</code> are dropped, so both collapse to <code>/config.bak</code> and match. These spellings live in <code>exploit/attack_variants.jsonl</code> and the test asserts they alert. <code>//config.bak</code> and <code>/./config.bak</code> match too, since they still end in <code>.bak</code>. What still evades is the same trick on the admin step (<code>//admin/flag</code>, <code>/./admin/flag</code> fail <code>startswith: /admin/</code>); that needs full path canonicalization at ingest, added as a lab-16c fixture first.
</details>

4. Why does `evade.py` only count an alert whose `key` is the attacker IP?
<details><summary>Answer</summary>
It scores the correlation, not a lucky single event: the detection must tie both steps to the same client. A single-event alert has no join key and doesn't prove the chain was recognised.
</details>

5. The attacker reads the backup from `198.51.100.23` and calls `/admin/flag` from `203.0.113.9`. What second detection would you write?
<details><summary>Answer</summary>
Alert on use of the static admin token (or any admin session) from an IP that hasn't used it before, or correlate on the credential instead of the IP. Better still, apply lab 18a's fix: if bearer tokens aren't accepted, there's nothing to use from the second IP.
</details>
