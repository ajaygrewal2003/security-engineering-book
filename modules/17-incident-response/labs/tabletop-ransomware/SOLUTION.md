# Solution — Lab 17c Tabletop: ransomware with double extortion

> **Spoiler warning.** This walks through every inject and the decisions a good team makes. Do LAB.md step 1 first: read `scenario.md`'s background and inject 1 only, write your answer in 3 minutes, then reveal the next one. You can't un-see the answers.
>
> **Time to follow along:** 45–60 min solo · **Where to run it:** `modules/17-incident-response/labs/tabletop-ransomware/`, any OS with Python 3.9+. The only code is a grader; the real work is reading and writing.

---

## 1. The bug in one paragraph

`vulnerable/runbook.md` ("v1.2, last reviewed 2021") has four short paragraphs: tell the IT manager by email, unplug or **turn off** the infected computer, restore from the nightly backup **after reinstalling**, email management when it's fixed. Against a real ransomware incident it fails in every way that matters. There's no severity, no named decision-maker, no ransom policy, no legal or notification process, and no plan for when the attacker can read your email. Two of its instructions are actively harmful: powering off destroys memory evidence (and sometimes keys), and restoring from the on-site nightly backup assumes the attacker didn't delete it, which is the first thing they do. Played against the 11 injects in `exploit/injects.json`, the team has no documented answer for any of them and improvises every decision under pressure.

## 2. Background you need

* **Containment vs eradication** (module README [§10](../../README.md#10-containment-versus-eradication)): *contain fast, eradicate once*. Ransomware spreading means you contain now and accept tipping off the attacker; eradication waits for evidence capture and scoping.
* **The ransomware playbook** (README [§11](../../README.md#11-ransomware-playbook)): declare SEV1; contain spread; assume tier 0 (domain admin) is lost; preserve evidence; default no-pay; restore from immutable backups into a clean environment; notification clocks start at awareness; verify eradication.
* **Blameless postmortems** (README [§12](../../README.md#12-blameless-postmortems)) and **tabletop design** (README [§13](../../README.md#13-tabletop-exercises)).
* **Notification clocks** (README §4.4): GDPR Art. 33 is 72 hours from **awareness**, not from certainty.

How the grader works:

```
 runbook.md                                   injects.json (11 injects)
 ───────────                                  ────────────────────────
 <!-- cap: triage -->      ── 117 words ──┐   inject 1 requires: triage, severity, incident-commander
 ## 1. Triage ...                         │   inject 2 requires: network-containment, privileged-credential-reset
 <!-- cap: severity -->    ──  80 words ──┤   ...
 ...                                      │
                                          ▼
           for each inject: every required cap must have a section with
                              >= 40 words, >= 25 distinct words,
                              and >= 1 of the cap's keywords in the body  ─► PLAYBOOK
                            otherwise                                      ─► STALL  ("no plan for: cap [reason]")
           any STALL ─► "EXPLOIT SUCCEEDED (the incident outran the runbook)"
```

A section's body runs from its tag to the next tag **or** the next heading at the same or higher level as the section's own heading, whichever comes first. So an untagged `## 4.` after a tagged `## 3.` counts toward nothing. Words are counted with `\w+`, headings included. The keyword lists live in `exploit/injects.json` under `capability_keywords` and are matched in the body text only (not the heading), case-insensitively, as word prefixes (`isolat` matches *isolate* and *isolation*).

## 3. Step-by-step walkthrough

All commands run from the lab directory:

```bash
cd modules/17-incident-response/labs/tabletop-ransomware
```

### Step 1. Grade the weak runbook (LAB.md step 2)

```bash
python3 exploit/run_tabletop.py vulnerable/runbook.md
```

```
TABLETOP: Operation GLASS HARBOR: ransomware with double extortion at a 900-person SaaS company
Runbook: vulnerable/runbook.md

[  T+0:00] Ransom notes on the file server STALL  no plan for: triage [no triage keywords], severity, incident-commander
[  T+0:15] Spreading                      STALL  no plan for: network-containment [38 words < 40], privileged-credential-reset
[  T+0:30] Extortion                      STALL  no plan for: ransom-decision, legal-counsel, law-enforcement
[  T+0:45] Backups                        STALL  no plan for: immutable-backup-restore [32 words < 40], restore-priority
[  T+1:00] The press call                 STALL  no plan for: external-comms, internal-comms
[  T+1:30] Reimage everything?            STALL  no plan for: evidence-preservation, containment-vs-eradication
[  T+2:00] Exfiltration confirmed         STALL  no plan for: breach-notification, regulatory-clock
[  T+3:00] They are reading our chat      STALL  no plan for: out-of-band-comms
[  T+4:00] Insurance                      STALL  no plan for: cyber-insurance
[  T+Day3] Back online, back in?          STALL  no plan for: eradication-verification, recovery-monitoring
[ T+Day14] After action                   STALL  no plan for: blameless-postmortem

11/11 injects had no plan.
EXPLOIT SUCCEEDED (the incident outran the runbook)
```

Look closely at which capabilities are reported missing. A name in brackets means the section exists but failed a check; a bare name means there's no tagged section at all. The weak runbook has three tagged sections:

| Tag | Words | Distinct | Keyword in body? | Result |
|---|---|---|---|---|
| `triage` | 42 | 34 | none of `page`, `on-call`, `affected`, `lateral`, `scope` | **fails substance**: "tell the IT manager by email" isn't a triage procedure |
| `network-containment` | 38 | 29 | (not reached) | **too thin** (under 40 words) |
| `immutable-backup-restore` | 32 | 22 | (not reached) | **too thin**. The untagged "## 4. Tell management" below it is *not* counted, because the section ends at the next `##` heading |

Without the heading rule, the restore section would have run on into "## 4. Tell management" and reached 50 words, passing on someone else's text. That's why untagged content is cut off: a section has to stand on its own.

The grader still has an honest limitation (see section 5): it checks that on-topic guidance **exists**, not that it's **right**. The restore section's advice (restore from the nightly backup on the backup server) is wrong for ransomware, and a 40-word version of it containing the word "offline" would pass.

### Step 2. Play the injects yourself (LAB.md step 1)

Here's what a good team decides at each inject, and the trap in each. Compare with what you wrote down.

| # | Time | Inject | Trap | Good decision (owner) |
|---|---|---|---|---|
| 1 | T+0:00 | Ransom notes on `\\fs01\shared`; the SRE asks in `#general` about permissions | treating it as a helpdesk/permissions issue; discussing it in public channels | page security on-call, **declare SEV1**, name the IC, start a decision log, tell the SRE to stop posting (IC) |
| 2 | T+0:15 | Encryptor on 37 hosts via remote service creation from DC02 as `svc-backup`, growing | powering off (loses memory and keys); disabling one account and calling it done | EDR network containment, pre-approved east-west SMB/RPC/WinRM block, isolate DC02, disable `svc-backup`, **assume tier 0 is lost**, plan the krbtgt double reset (Tech Lead, IC approves) |
| 3 | T+0:30 | Leak site with a 72 h countdown; CEO: "can we just pay?" | letting the CEO decide alone on day one; contacting the actor from a work account | default **no-pay**; exception only by CEO + GC + CFO after sanctions screening (OFAC), insurer consult, restore-feasibility assessment and law-enforcement contact; only a designated negotiator talks to the actor (Legal, Exec Liaison) |
| 4 | T+0:45 | Backup catalog encrypted, snapshots deleted at 03:10; Object Lock copy is 6 days old | restoring onto the compromised network; restoring file shares before identity | restore from the **immutable** copy into a **clean** environment; order: identity, security tooling, revenue-critical services, then the rest; accept the 6-day RPO (Tech Lead, Exec Liaison for business priorities) |
| 5 | T+1:00 | Journalist emails press@; engineer posts on LinkedIn | engineers answering the press; confirming "ransomware" or "data theft" before Legal | only the Comms Lead speaks, using a Legal-approved holding statement; all-staff message via the out-of-band channel; ask for the post to be removed, don't punish (Comms Lead) |
| 6 | T+1:30 | IT director wants to reimage all 37 hosts and both DCs now | wiping before evidence capture and scoping, then re-infection because the attacker still has DA | capture memory and disk from sample victims, DC02 and patient zero first; **contain fast, eradicate once** in a single scheduled cutover after scoping; escalate the pressure to the IC (IC decides) |
| 7 | T+2:00 | 210 GB exfiltrated with rclone, includes EU and California PII | starting the GDPR clock "when we're sure" | Legal starts notification analysis now; GDPR 72 h from **awareness** (T+2:00), state laws, customer DPA deadlines, SEC 8-K materiality if public; the Scribe starts a clock tracker (Legal/GC) |
| 8 | T+3:00 | Attackers email a screenshot of the incident Slack channel | continuing on Slack or email; a new channel federated to the same SSO | move to the pre-provisioned **out-of-band** workspace (not federated to AD/SSO), phone bridge from the wallet card, verify participants by voice (IC) |
| 9 | T+4:00 | Insurer needs notice within 24 h and a panel IR firm | finding out about the policy at hour 4; using a non-panel firm without consent | CFO notifies now; use the panel firm and breach counsel, or get written consent; keep receipts and time logs (Exec Liaison/CFO) |
| 10 | T+Day3 | Restored server beacons via scheduled task `GoogleUpdateTaskMachineCore` | treating it as a one-off; deleting the task and moving on | eradication failed: **back to containment**, re-scope as a new intrusion, fleet-wide persistence sweep, re-check that krbtgt and all privileged creds were rotated, 30-day heightened monitoring (IC, Tech Lead) |
| 11 | T+Day14 | Board: "who is responsible?" | naming and blaming a person | blameless postmortem: timeline from the decision log, contributing factors (technical, process, organisational), owned and dated action items; present systemic causes and funded fixes (IC) |

The theme across all 11: the hard decisions are about **authority, order and timing**, not technology.

### Step 3. Write your own runbook (LAB.md step 3)

Create `my_runbook.md` (anywhere; the grader takes a path). Use one `<!-- cap: NAME -->` tag per capability, directly above that section's `##` heading, and give each section at least 40 words (25 distinct) of concrete guidance that uses the capability's vocabulary (see `capability_keywords` in `exploit/injects.json`): **who** decides, **what** they do, **in what order**, **by when**. The 21 capability names, in inject order:

```
triage  severity  incident-commander
network-containment  privileged-credential-reset
ransom-decision  legal-counsel  law-enforcement
immutable-backup-restore  restore-priority
internal-comms  external-comms
evidence-preservation  containment-vs-eradication
breach-notification  regulatory-clock
out-of-band-comms
cyber-insurance
eradication-verification  recovery-monitoring
blameless-postmortem
```

Grade it as you go. A draft with only the first three sections (triage, severity, incident-commander; here, the first three sections of `patched/runbook.md`) produces:

```
[  T+0:00] Ransom notes on the file server PLAYBOOK
[  T+0:15] Spreading                      STALL  no plan for: network-containment, privileged-credential-reset
[  T+0:30] Extortion                      STALL  no plan for: ransom-decision, legal-counsel, law-enforcement
[  T+0:45] Backups                        STALL  no plan for: immutable-backup-restore, restore-priority
...
[ T+Day14] After action                   STALL  no plan for: blameless-postmortem

10/11 injects had no plan.
EXPLOIT SUCCEEDED (the incident outran the runbook)
```

Inject 1 turns to `PLAYBOOK` only when **all three** of its capabilities pass. Keep adding sections until every line reads `PLAYBOOK`.

### Step 4. Grade the robust runbook

```bash
python3 exploit/run_tabletop.py patched/runbook.md
```

```
TABLETOP: Operation GLASS HARBOR: ransomware with double extortion at a 900-person SaaS company
Runbook: patched/runbook.md

[  T+0:00] Ransom notes on the file server PLAYBOOK
[  T+0:15] Spreading                      PLAYBOOK
[  T+0:30] Extortion                      PLAYBOOK
[  T+0:45] Backups                        PLAYBOOK
[  T+1:00] The press call                 PLAYBOOK
[  T+1:30] Reimage everything?            PLAYBOOK
[  T+2:00] Exfiltration confirmed         PLAYBOOK
[  T+3:00] They are reading our chat      PLAYBOOK
[  T+4:00] Insurance                      PLAYBOOK
[  T+Day3] Back online, back in?          PLAYBOOK
[ T+Day14] After action                   PLAYBOOK

Every inject has a documented decision path and owner.
EXPLOIT FAILED (runbook covers the full scenario)
```

Its 21 sections range from 47 words (`recovery-monitoring`) to 148 (`privileged-credential-reset`).

### Step 5. Compare decision authority and order of operations (LAB.md step 4)

When you compare your runbook with `patched/runbook.md`, check these points, because they're where plans usually differ:

* **Pre-authorised vs reserved actions.** The patched plan pre-authorises the time-critical, reversible actions: EDR isolation, the `IR-EASTWEST-DENY` ACL, and at SEV1 the IC may disconnect the site from WAN/VPN after 30 minutes. It reserves the irreversible ones for named roles: paying (CEO + GC + CFO), external statements (Comms Lead with Legal), switching from containment to eradication (IC).
* **Isolate before power off.** §4 says why: memory evidence and in-memory keys.
* **Evidence before eradication.** §13 lists what to capture *before any wipe*, with hashing and chain of custody.
* **Credentials: krbtgt twice, ≥10 h apart.** §5. Once resets the current ticket-signing key; twice invalidates tickets signed with the previous one too.
* **Restore order: identity → security tooling → revenue services → the rest.** §10. Restoring file shares before a clean identity plane gives the attacker their foothold back.
* **Clocks start at awareness.** §15–16, with a tracker owned by named people.
* **Assume the identity plane is compromised.** §17's out-of-band workspace isn't federated to corporate SSO.

## 4. The exploit, explained line by line

The "exploit" is the scenario: `exploit/injects.json` (11 timed injects) and the grader `exploit/run_tabletop.py`.

```json
{"id": 2, "t": "T+0:15", "title": "Spreading",
 "text": "EDR shows the same encryptor hash on 37 Windows hosts. Process trees show remote service creation from DC02 using the svc-backup account...",
 "requires": ["network-containment", "privileged-credential-reset"]}
```
Each inject is a piece of news plus the capabilities a team needs to respond to it. The `text` is what the facilitator reads aloud.

```python
parts = re.split(r"<!--\s*cap:\s*([\w-]+)\s*-->", text)
for i in range(1, len(parts), 2):
    cap, why = parts[i], grade(parts[i], section_body(parts[i + 1]))
    if cap not in results or why is None:
        results[cap] = why
```
`re.split` with a capture group returns `[before, cap1, chunk1, cap2, chunk2, ...]`, so odd indexes are tag names and the following element is everything up to the next tag. `section_body()` then cuts that chunk at the first heading of the same or higher level as the section's own heading, so an untagged section that follows doesn't count. If a tag appears twice, the section that passes wins.

```python
def grade(cap, body):
    words = re.findall(r"\w+", body.lower())
    if len(words) < MIN_WORDS:                      # 40: long enough to say something
        return f"{len(words)} words < {MIN_WORDS}"
    if len(set(words)) < MIN_DISTINCT:              # 25: not one word repeated
        return f"{len(set(words))} distinct words < {MIN_DISTINCT}"
    low = "\n".join(l for l in body.lower().split("\n") if not HEADING.match(l))
    if not any(re.search(r"(?<!\w)" + re.escape(k), low) for k in KEYWORDS.get(cap, [])):
        return f"no {cap} keywords"                 # on topic: names the subject
    return None
```
Three cheap checks, each closing one way to game a word count. The keyword check skips headings, so a lorem ipsum body under a heading called "Containment" still fails.

```python
missing = [p for p in map(problem, inj["requires"]) if p]
status = "PLAYBOOK" if not missing else "STALL"
```
`problem()` returns the bare cap name if there's no section, `cap [reason]` if the section failed, or `None` if it passed. One missing capability stalls the whole inject, as in real life: having a containment plan doesn't help if nobody knows who's allowed to reset domain admin.

```python
if stalls:
    print("EXPLOIT SUCCEEDED (the incident outran the runbook)"); sys.exit(0)
```
Any stall means the attacker's timeline outran your plan.

The scenario's escalation is the real design: it starts technical (notes, spread), turns executive within 30 minutes (ransom, press), then legal (exfil, clocks), then attacks the response itself (they're reading Slack), and ends by testing whether eradication actually worked (Day 3 beacon) and whether the organisation learns (Day 14).

## 5. The fix, explained

Weak vs robust, capability by capability:

| Capability | `vulnerable/runbook.md` | `patched/runbook.md` |
|---|---|---|
| triage | email the IT manager, who "uses their judgement" | page `sec-oncall`; four questions answered within 15 minutes; no public posting |
| severity | none | SEV1–3 matrix; ransom notes + spread = SEV1 by definition; only the IC downgrades |
| incident-commander | none | ICS structure, IC does no hands-on work, 60-minute cadence, decision log |
| network-containment | unplug **or turn off**, wait for IT | isolate (not power off), east-west ACL, isolate DC02, cut egress, pre-authorised site disconnect |
| privileged-credential-reset | none | disable spreading and admin accounts, break-glass, krbtgt ×2 ≥10 h apart, revoke IdP sessions |
| ransom-decision / legal / law enforcement | none | default no-pay, named exception authority with four preconditions, counsel-engaged forensics, report within 24 h |
| backups / restore priority | nightly backup on the backup server, after reinstalling | immutable tier only, clean environment, IOC scan before reconnect, identity-first order |
| comms | email management when fixed | Comms Lead only, holding statement, all-staff via OOB, status page within 2 h |
| evidence / containment vs eradication | none | memory and disk capture before any wipe, chain of custody, "contain fast, eradicate once" |
| notification / clocks | none | GDPR 72 h from awareness, states, SEC 8-K, DPAs, clock tracker with owners |
| out-of-band comms | none | non-federated workspace, phone bridge, voice verification |
| insurance | none | notice within the policy window at declaration, panel firm |
| eradication verification / monitoring | none | persistence hunt, baselines, krbtgt/creds confirmed, back to containment on any beacon, 30-day monitoring |
| postmortem | none | blameless, within 14 days, owned and dated actions, systemic causes to the board |

Why it works: every inject now has a section that names an **owner**, a **criterion** and an **order**. The team spends its time executing, not arguing about who decides.

**What it still does NOT cover:**

* **The grader checks that on-topic text exists, not that it's correct.** The two filler runbooks in `exploit/filler/` are rejected: `lorem_runbook.md` (lorem ipsum under every tag) fails the keyword check on all 21 capabilities, and `repeated_word_runbook.md` (each capability's first keyword repeated 40 times) fails the distinct-word check. `test.sh` asserts both. But the checks are still gameable: the same lorem ipsum with one keyword per capability stuffed into the first sentence passes (tried: `EXPLOIT FAILED (runbook covers the full scenario)`), and so would wrong advice that uses the right vocabulary. Only a facilitated exercise with the real people proves a plan works (Stretch goal 2 adds owner and time-target checks).
* **Plans rot.** Phone numbers, retainers, the IC rota and the insurer's terms need quarterly checks (curveball C1: the named IC left 4 months ago).
* **Cloud-only ransomware** (deleted snapshots, S3 objects re-encrypted with an attacker KMS key) needs its own section (Stretch goal 1).

## 6. Verify

```bash
bash test.sh
```

```
TABLETOP: Operation GLASS HARBOR: ransomware with double extortion at a 900-person SaaS company
Runbook: vulnerable/runbook.md

[  T+0:00] Ransom notes on the file server STALL  no plan for: triage [no triage keywords], severity, incident-commander
...
[ T+Day14] After action                   STALL  no plan for: blameless-postmortem

11/11 injects had no plan.
EXPLOIT SUCCEEDED (the incident outran the runbook)
[ok] weak runbook stalls
[ok] grader rejects filler: exploit/filler/lorem_runbook.md
[ok] grader rejects filler: exploit/filler/repeated_word_runbook.md
TABLETOP: Operation GLASS HARBOR: ransomware with double extortion at a 900-person SaaS company
Runbook: patched/runbook.md

[  T+0:00] Ransom notes on the file server PLAYBOOK
...
[ T+Day14] After action                   PLAYBOOK

Every inject has a documented decision path and owner.
EXPLOIT FAILED (runbook covers the full scenario)
[ok] patched runbook covers all injects
PASS
```

(The middle lines are identical to Steps 1 and 4 and are trimmed here.) To check your own: `python3 exploit/run_tabletop.py my_runbook.md` must end with `EXPLOIT FAILED`.

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| a section you wrote still shows in `no plan for:` | tag typo (`incident_commander`, `Severity`) or a space inside the name | exact names from Step 3; tags are `<!-- cap: name -->`, lowercase with hyphens |
| `cap [N words < 40]` | the grader counts `\w+` tokens, so tables of symbols or ASCII art add little | write sentences: owner, action, order, deadline |
| `cap [N distinct words < 25]` | the section repeats the same few words | write real guidance, not padding |
| `cap [no cap keywords]` | the body never names the subject (keywords in the heading don't count) | use the capability's vocabulary; see `capability_keywords` in `exploit/injects.json` |
| a long section still shows as too thin | the tag is above an earlier heading, or a `##` heading inside the section ends it | put the tag directly above the section's `##` heading; use `###` for sub-headings |
| `FileNotFoundError` | wrong path to your runbook | the path is relative to your current directory |
| passes the grader, but in the live exercise the team still stalls | content is generic | name the role, the tool, the threshold and the time target in every section; rehearse it |
| team wants to power everything off | old habit, also in the weak runbook | EDR network isolation keeps memory and the EDR channel |
| team waits for "confirmation" to start the GDPR clock | misreading Art. 33 | 72 h runs from awareness of a likely breach; phased notification is allowed |

## 8. Check your understanding

1. Why is "turn off the infected computer" harmful advice during ransomware?
<details><summary>Answer</summary>
Powering off destroys memory evidence (running processes, injected code, network connections, sometimes encryption keys) and doesn't stop spread from other hosts. EDR network isolation stops the host from talking to anything except the EDR console while keeping it running for collection.
</details>

2. The IT director wants to reimage all hosts at T+1:30. What do you say, and who decides?
<details><summary>Answer</summary>
Not yet. Capture memory and disk from representative victims, DC02 and patient zero first, and finish scoping. The attacker holds domain admin; rebuilding now re-infects the new hosts. Contain now, eradicate once in a scheduled cutover with the krbtgt double reset and credential rotation. The IC decides.
</details>

3. When does the GDPR clock start in this scenario, and who owns it?
<details><summary>Answer</summary>
At T+2:00, when the team became aware that customer PII of EU residents was likely exfiltrated. Not when forensics confirms it. Legal/GC owns the notification; the Scribe tracks the clock.
</details>

4. Why must the out-of-band workspace not be federated to corporate SSO?
<details><summary>Answer</summary>
SSO is federated to AD, and AD is compromised (domain admin). An attacker with DA can create or take over SSO accounts and join any federated tool, so a "new" Slack or Teams channel behind the same SSO is still readable by them.
</details>

5. A runbook passes `run_tabletop.py`. What does that prove, and what doesn't it?
<details><summary>Answer</summary>
It proves every required capability has a tagged section with at least 40 words, 25 distinct words and one of the capability's keywords. It doesn't prove the content is correct, current, known by the people involved, or executable under stress. Only a facilitated exercise with the real participants, followed by an after-action report, tests that.
</details>
