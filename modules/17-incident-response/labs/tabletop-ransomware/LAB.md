# Lab 17c — Tabletop: ransomware with double extortion

**Difficulty:** ★★☆☆ · **Time:** 90 min solo, 3 h as a team exercise · **Runs:** offline, Python 3 stdlib

> **Mapping for this tabletop lab**
>
> | Directory | Meaning here |
> |---|---|
> | `vulnerable/runbook.md` | a **weak IR plan**: four vague paragraphs from 2021 |
> | `patched/runbook.md` | a **robust ransomware playbook**: roles, severity, containment, credentials, ransom decision, legal, notification clocks, out-of-band comms, evidence, recovery, postmortem |
> | `exploit/injects.json` + `run_tabletop.py` | the **scenario**: 11 timed injects, each needing specific capabilities. "Exploit succeeds" means at least one inject finds no documented plan, so the incident outran the runbook |
> | `scenario.md` | the full facilitator package: objectives, roles, inject schedule with prompts and expected decisions, curveballs, scoring, hot wash |

## Goal

Learn to run, and to write a plan that survives, the decisions that dominate real ransomware incidents. Those decisions are rarely technical: *Who's in charge? Do we pay? Do we wipe now? Who calls the regulator, and by when? Where do we talk once the attacker can read Slack?*

## Steps

1. Read `scenario.md` background and inject 1 **only**. Write down, in 3 minutes, what you'd do. Then reveal the next inject. Repeat through all 11.
2. Run `python3 exploit/run_tabletop.py vulnerable/runbook.md`. Note that even the three sections the weak runbook *has* count as stalls, and the grader says why in brackets:
   * `network-containment` is too thin: 38 words, under the 40-word minimum.
   * `immutable-backup-restore` is 32 words. The untagged "## 4. Tell management" paragraph below it doesn't count: a section ends at its tag's next sibling heading, so untagged text can't pad a tagged one.
   * `triage` has 42 words but fails the **substance** check: it never mentions paging, on-call, scope or what's affected ("tell the IT manager by email").

   The grader requires, per section, ≥ 40 words, ≥ 25 *distinct* words (so `word word word …` padding fails), and at least one of the capability's keywords from `exploit/injects.json` in the body (so lorem ipsum fails). `exploit/filler/` holds two filler runbooks that `test.sh` checks are rejected.
3. Before you open `patched/runbook.md`, write your own `my_runbook.md` with `<!-- cap: name -->` tags (one tag directly above each `##` heading) and iterate until `run_tabletop.py my_runbook.md` reports `EXPLOIT FAILED`.
4. Compare yours with `patched/runbook.md`. Where do they differ in **decision authority** and **order of operations**?
5. If you can, run it for real with 4–6 colleagues using `scenario.md`, and write the after-action report.

<details><summary>Hint: the decisions people get wrong</summary>

- Powering hosts off (destroys memory) versus EDR network isolation.
- Reimaging before evidence capture and scoping, then getting re-infected because the attacker still has domain admin.
- Restoring onto the compromised network, or from online backups the attacker touched.
- Starting the GDPR 72-hour clock at *certainty* instead of *awareness*.
- Continuing to coordinate in Slack/email after identity compromise.
- Letting an engineer, not counsel, engage the forensics firm (privilege).
- Paying without sanctions screening.
</details>

<details><summary>Solution</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

See `patched/runbook.md`. The capability-to-section map is:

| Inject | Capabilities | Runbook § |
|---|---|---|
| 1 | triage, severity, incident-commander | 1, 2, 3 |
| 2 | network-containment, privileged-credential-reset | 4, 5 |
| 3 | ransom-decision, legal-counsel, law-enforcement | 6, 7, 8 |
| 4 | immutable-backup-restore, restore-priority | 9, 10 |
| 5 | internal-comms, external-comms | 11, 12 |
| 6 | evidence-preservation, containment-vs-eradication | 13, 14 |
| 7 | breach-notification, regulatory-clock | 15, 16 |
| 8 | out-of-band-comms | 17 |
| 9 | cyber-insurance | 18 |
| 10 | eradication-verification, recovery-monitoring | 19, 20 |
| 11 | blameless-postmortem | 21 |
</details>

## Why the patch works

A plan works under stress when every likely decision has a **pre-agreed owner, criterion and order of operations**, and when it's been exercised. The robust runbook pre-authorises the time-critical actions (isolation, an east-west block, site disconnect at SEV1), reserves irreversible decisions (paying, wiping, public statements) for named roles with explicit criteria, and assumes the identity plane is compromised.

**What it doesn't cover:** a length, variety and keyword grader proves a section *exists and is on topic*, not that it's *right* or that people know it. Lorem ipsum with one keyword per section stuffed in still passes. Only exercising it with the real people proves that. Plans also rot. Phone numbers, retainers and the IC rota need quarterly checks (see curveball C1).

## Detection idea

Every inject is also a detection requirement. Inject 2 maps to alerts on remote service creation from a DC, and on mass file renames. Inject 4 maps to alerts on backup snapshot deletion and backup-admin logins. Inject 7 maps to egress volume anomalies and rclone or cloud-sync tool execution. After the tabletop, file each one into the Module 16 detection lifecycle.

## Stretch goals

1. Add an inject for a **cloud-only** variant: an attacker with stolen AWS keys deletes snapshots and encrypts S3 objects with an attacker-controlled KMS key (SSE-C or cross-account KMS). Write the runbook section.
2. Extend `run_tabletop.py` to check **owner** and **time target** fields per capability, not just length, variety and keywords.
3. Write the after-action report for your run, using the template in `scenario.md`.
