# Module 18 Project — `pathfinder`: an attack-path & purple-team toolkit

## Problem statement

Defenders drown in individual findings while attackers think in **paths**. A
medium "backup file served" plus a low "API trusts a static token" is a critical
chain (lab 18a), but neither shows up as critical on a scanner's leaderboard.
Meanwhile, every technique a red team runs *should* produce telemetry a detection
can catch, yet most detections are written from one example event and are trivially
evaded (lab 18c). Build a toolkit that (1) models an estate as an attack **graph**
and finds the shortest paths to crown jewels, and (2) runs a **purple-team loop**
that executes safe technique analogues, checks detection coverage, and reports the
gaps — all against local, synthetic, authorized targets only.

## Requirements

**Must have**

1. **`pathfinder scope`**: parse and enforce an engagement definition — an
   allowlist of in-scope assets (hosts/URLs/accounts), out-of-scope landmines, a
   time window, and allowed/denied technique IDs. Every other command refuses to
   act on anything not in scope, and logs an engagement record (who authorized,
   window, source identity) for deconfliction.
2. **`pathfinder graph`**: build a directed attack graph from inventory files
   (principals, resources, and "can-authenticate/assume/admin" edges, including
   cloud IAM exports from Module 13 and a synthetic AD export), then compute and
   rank shortest paths from a given foothold to tagged crown-jewel nodes. Output
   the edges to cut to break the top paths.
3. **`pathfinder chain`**: a safe chain-runner that composes individual checks
   (from the Module 06–12 lab families) into an ordered attack chain against a
   local target, á la lab 18a — proving a path with the least-privilege PoC and
   stopping at proof. No weaponization; read-only/benign actions only.
4. **`pathfinder purple`**: the lab 18c loop generalized — run a catalogue of safe
   technique executions (local analogues or Atomic-Red-Team-style tagged actions),
   collect the telemetry each produces, run it through the Module 16 engine, and
   report per-technique **prevented / detected / robustly-detected / missed**
   against the ATT&CK matrix.
5. **`pathfinder report`**: generate a findings report (per-finding: title,
   risk-based severity, assets, reproduction, business impact, root-cause
   remediation, CWE/ATT&CK refs) plus an executive summary and an attack-path
   narrative that shows how low+medium findings chain into critical.

**Should have**

- An **ATT&CK coverage heatmap** (Navigator-layer JSON) produced from the purple
  run, so blue can see their matrix coverage at a glance.
- A **detection-robustness check**: for each rule, auto-generate benign-equivalent
  variations of the attack (query-string, case, encoding) and confirm the rule
  still fires — the lab 18c lesson as a regression test.
- A **credential-hygiene scanner** for the synthetic estate: kerberoastable
  service accounts (weak pw + SPN), reused local-admin passwords (no LAPS),
  long-lived cloud keys — flagging the fuel for lateral movement.

**Could have**

- Egress-beacon detection over a synthetic connection log (periodicity/jitter
  analysis) feeding a Module 16 rule.
- A bug-bounty-style scope checker that, given a program policy, classifies a
  target URL as in/out of scope before any request is made.
- Import of BloodHound-style data for the graph command.

## Architecture sketch

```
            ┌───────────────────────────── pathfinder (CLI) ──────────────────────────────┐
 engagement►│ scope  ─► enforced allowlist + engagement.log (deconfliction record)          │
 inventory ►│ graph  ─► attack_graph.json ─► shortest paths ─► edges-to-cut                  │
 target    ►│ chain  ─► proof-of-path (ordered, least-priv, stop-at-proof)                   │
 catalogue ►│ purple ─► run technique ─► telemetry ─► M16 engine ─► coverage.json (ATT&CK)   │
            │ report ─► findings.md + exec summary + attack-path narrative                   │
            └───────────────────────────────────────────────────────────────────────────────┘
                 every command checks scope first; nothing acts out of scope
```

## Milestones

1. **Week 1**: `scope` + engagement record, and `graph` on a synthetic estate
   (reuse the Module 13 IAM evaluator's data shape). Compute shortest paths to a
   crown-jewel node and the minimal edge cut.
2. **Week 2**: `chain` against the Module 18 labs (18a as the first composed
   chain), and `report` generating a real findings doc from a chain run.
3. **Week 3**: `purple` — wire the Module 16 engine in, catalogue 8–10 safe
   technique analogues, and produce an ATT&CK coverage layer with the robustness
   regression check.
4. **Week 4**: credential-hygiene scanner, docs, and a written walkthrough of one
   end-to-end "path found → chained → detected → reported → fixed" story.

## What a great version looks like

- **Scope is unbypassable.** Every action is gated on the allowlist, and there's a
  tamper-evident engagement log an auditor or IR team can reconcile against SOC
  alerts. The tool makes it *hard* to act out of scope by accident.
- **The graph tells a story.** It doesn't just list findings; it says "cut these
  three edges and the attacker can no longer reach the crown jewels from a
  phished laptop", with the paths ranked by length and likelihood.
- **Purple output is actionable and honest.** Coverage distinguishes "detected" from
  "*robustly* detected" (survives the obvious evasion), and every "missed" links to
  a concrete Module 16 rule to write. Precision is tested against benign traffic;
  no rule ships that pages on normal activity.
- **Reports get fixed.** Severity is risk-based and in business language, every
  finding proposes the root-cause (and systemic/paved-road) fix, and the narrative
  makes the chain obvious to a non-specialist.
- **Nothing is weaponized.** The whole toolkit operates on local, synthetic,
  authorized targets, contains no malware/C2/evasion, and refuses to run outside a
  declared engagement.

## How to talk about it in an interview

Lead with the thesis: *"attackers think in paths, so I built a tool that makes the
defender think in paths too, and then closes the loop to detection."* Walk one
end-to-end story — a foothold, the graph's shortest path to the crown jewels, the
chain that proves it, the telemetry it produced, the naive detection that missed
it, the robust detection that caught it (and survived the evasion variation), and
the risk-based report that got it fixed. Emphasize the **discipline**: scope
enforcement and a deconfliction record built into the tool, precision-tested
detections, and root-cause reporting. That demonstrates you understand offensive
work as a means to a **defensive** end — exactly the purple/AppSec mindset the
role wants — and that you can be trusted with offensive capability because you
treat authorization and harm-minimization as non-negotiable.
