# Lab 18c — Purple team: turn the attack chain into a detection

**Difficulty:** ★★☆☆ · **Time:** 60–90 min · **Runs:** offline, Python 3 stdlib

> Red finds the path (lab 18a). Blue has to **see** it. Purple team is the loop
> that closes the gap: run the attack, look at exactly what it leaves in your
> telemetry, write a detection that fires on it, and prove the detection is
> *precise* — it must not drown the SOC in false positives on normal traffic.
> This lab replays lab 18a's real access log through a copy of the Module 16
> mini-Sigma engine.

> **How "vulnerable / patched / exploit" maps onto a detection lab**
>
> | Directory | In an AppSec lab | Here |
> |---|---|---|
> | `vulnerable/rules/` | vulnerable code | a **naive rule** copied from one event (exact `/config.bak`, case-sensitive, no status check). It *misses* the real chain AND *false-positives* on a benign 404 scanner |
> | `patched/rules/` | fixed code | a **robust rule**: path normalized (URL-decode, drop query/`;params`/trailing slash), regex on backup suffixes incl. `~`/`.swp`, `200`-only, normalized join key |
> | `exploit/` | the attack | `capture.py` (runs 18a to emit `attack_access.jsonl`) + `attack_variants.jsonl` (equivalent backup-path spellings) + `evade.py` (did every source alert?) |
> | "exploit succeeds" | you got in | **the attack produced no alert** |

## Goal

1. Capture the telemetry lab 18a's exploit produces (`capture.py` runs the 18a
   vulnerable server with `ACCESS_LOG` on and fires the exploit at it).
2. Understand why the **naive** rule misses it even though the attack is plainly
   in the log.
3. Keep the **robust** rule firing on the attack while staying silent on the
   `data/benign_access.jsonl` corpus (the precision test).

## The telemetry

The chain is two `200`s from one client IP (the exploit sends
`X-Forwarded-For: 198.51.100.23`, as apps log behind a load balancer):

```
 ts0    src=198.51.100.23  GET /config.bak?cb=1734  200   (backup disclosure)
 ts0+   src=198.51.100.23  GET /admin/flag          200   (admin API with stolen token)
        └──────── same src_ip, < 600 s apart, backup THEN admin ────────┘  ==> ALERT
```

## Setup

```bash
cd modules/18-offensive-ops-red-team/labs/purple-team
python3 exploit/capture.py                                  # regenerate attack_access.jsonl from 18a
python3 engine.py --rules patched/rules --logs exploit/attack_access.jsonl | python3 -m json.tool
python3 engine.py --rules patched/rules --logs data/benign_access.jsonl    # must print nothing
bash test.sh
```

## Steps

1. Run the naive rule over the attack log:
   `python3 engine.py --rules vulnerable/rules --logs exploit/attack_access.jsonl`.
   No output. Why?
2. Compare `vulnerable/rules/backup_then_admin.json` with the log line. The rule
   matches `path` **exactly** against `/config.bak`; the attacker fetched
   `/config.bak?cb=1734`. Same resource, different string — the step never fires,
   so the sequence never starts. (The admin step is pinned to the exact
   `/admin/flag` too, and both use `|cased`.) Now run the **same naive rule over
   the benign corpus**: it *does* fire, on the scanner that probed `/config.bak`
   (404) then `/admin/flag` (401) — because it never checks the status. A rule
   that both misses the real attack and pages on a 404 scan is worse than nothing.
3. Study `patched/rules/backup_then_admin.json`: the backup path is normalized
   (`path|urldecode|pathnorm|re`) — URL-decoded, with the query, `;params` and a
   trailing slash stripped — then matched against a regex of backup suffixes
   (`.bak/.old/.bkp/.backup/.save/.config`, vim `.swp/.swo`, and trailing-`~`).
   Both steps require `status: 200`, admin uses a `/admin/` prefix, and the join
   key is normalized. Confirm it catches the attack and every variant.
4. Run `python3 engine.py --rules patched/rules --logs exploit/attack_variants.jsonl`
   to see the equivalent spellings (`/config.bak;`, `/config.bak%3Fx`,
   `/config.bak/`, `/settings.php~`, `/.config.swp`) all alert. Then run the robust
   rule over the **benign** corpus and make sure it's silent.
5. `bash test.sh`.

<details><summary>Hint 1 — equivalent URLs</summary>
<code>/config.bak</code>, <code>/config.bak?cb=1734</code>, <code>/config.bak;</code>,
<code>//config.bak</code> and <code>/./config.bak</code> can all fetch the same file.
A rule that hard-codes one spelling is trivially evaded. Match the <i>suffix</i>
with a regex and strip the query, exactly as you'd normalize before an equality
check in code.
</details>

<details><summary>Hint 2 — precision comes from the sequence</summary>
The benign corpus contains admin traffic (<code>/admin/health</code>,
<code>/admin/flag</code> by a real admin), backup downloads
(<code>/reports/export.backup</code>, <code>/templates/app.config</code>) and a
scanner that probes <code>/config.bak</code> (but gets <b>404</b>). None of them
is <i>a backup 200 followed by an admin 200 from the same IP</i>. The sequence —
not any single event — is what separates attack from noise.
</details>

<details><summary>Solution</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

Why the naive rule misses the real chain: `path|cased: "/config.bak"` can't match
`/config.bak?cb=1734`. And because it has no `status` requirement, it *also*
false-positives on the benign scanner (`/config.bak` 404 → `/admin/flag` 401 from
one IP). `test.sh` asserts that false positive as part of the lesson. The robust
rule normalizes the path and pins both steps to `200`.

The robust `backup_read` selection:

```json
"backup_read": { "path|urldecode|pathnorm|re": "(?i)/[^?;]*(\\.(bak|old|bkp|backup|save|swp|swo|config)|~)$", "status": 200 },
"admin_access": { "path|startswith": "/admin/", "status": 200 },
"sequence": { "steps": ["backup_read","admin_access"], "by": "src_ip|strip|lower",
              "within_seconds": 600, "timestamp": "ts" }
```

Each precision feature, tied to a benign event that would otherwise fire:

| Benign event | Stays silent because |
|---|---|
| scanner `GET /config.bak` → **404** (naive rule's false positive) | `backup_read` requires `status: 200` |
| scanner `GET /admin/flag` → **401** | `admin_access` requires `status: 200` |
| ops `GET /admin/health` ×3 → 200 | no preceding backup `200` from that IP |
| real admin `GET /admin/flag` → 200 | no preceding backup `200` from that IP |
| backup service `GET /reports/export.backup` → 200 | matches step 1, but that IP never hits `/admin/` |
| editor `GET /templates/app.config` → 200 | same: backup read alone, no admin follow-up |

</details>

## Why the patch works

The robust rule matches the **meaning** of each step (a successfully served
backup; a successful admin call) and binds them into an ordered, time-bounded,
same-principal **sequence**. Its precision is structural (outcome `200`, order,
join key, window), not a brittle string literal — the same lesson as Module 16's
MFA→CreateAccessKey rule, applied to web access logs. Normalizing the path
(URL-decode, drop query/`;params`/trailing slash) before the regex means the
equivalent spellings in `attack_variants.jsonl` — `/config.bak;`, `/config.bak%3Fx`,
`/config.bak/`, `/settings.php~`, `/.config.swp` — all collapse to the same
resource and fire the same rule.

**What it does not cover:**

- An attacker who reads the backup from one IP and uses the token from another
  (correlate on the token/session, or on a short global window, as a second rule).
- A chain with no served backup (secret leaked via logs, Git history, or an SSRF
  to the metadata service). Each source needs its own detection.
- Telemetry gaps: if the proxy doesn't log the query string, or drops
  `X-Forwarded-For`, the join and the evasion both change. Normalize at ingest.

## Detection idea (meta)

Normalize URLs **at ingest** (strip the query for the match field but keep it in
a raw field, lower-case, resolve `.`/`//`) so every rule sees one spelling. Then
this becomes a two-line sequence rule. Also run a standalone high-signal rule:
**any `200` to a backup-suffixed path** is worth a look on its own.

## Stretch goals

1. Add benign traffic that *should* be allowlisted (a public `/exports/*.backup`
   endpoint used by a partner) and add the allowlist as a `not filter` selection.
2. Add a third step — first write action by the admin session (e.g.
   `POST /admin/*` 200) — to raise severity from "recon succeeded" to "acting on
   objectives".
3. Translate the rule to real Sigma YAML for a web-proxy/WAF log source and run
   it through pySigma. Compare how each backend handles the regex and the query
   string.
