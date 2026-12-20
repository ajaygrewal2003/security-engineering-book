# Module 17 Project — `irkit`: an incident-response triage and investigation toolkit

## Problem statement

In the first hours of an incident, responders lose time to the same tasks: collecting volatile state from Linux hosts, hunting persistence, pivoting through cloud audit logs, building a timeline, and keeping a defensible decision log and chain of custody. Build a toolkit that does those tasks consistently, produces evidence-grade output, and runs on a laptop against images or exported logs.

## Requirements

**Must have**

1. **`irkit collect`**: a Linux live-response collector, a single static-friendly Python script, that captures `/proc`-derived process listings (exe, cmdline, cwd, environ LD_* vars, deleted executables), sockets from `/proc/net/*`, users and auth artifacts, and persistence files. It writes to an output directory with a `manifest.json` of SHA-256 hashes and a UTC collection log of every command run.
2. **`irkit hunt`**: the lab 17a hunter extended with PAM, sudoers, UID-0, SUID, kernel module and timer checks, and a `--timeline` mode using mtime/ctime/crtime with backdating detection (mtime < ctime − threshold).
3. **`irkit cloudtrail`**: the lab 17b investigation, reading CloudTrail from local files **or** Athena, with fixed-point credential pivoting, data-event exfil scoping, denied-action intent, detection of attacker-created principals, and a containment checklist.
4. **`irkit timeline`**: merge host artifacts, auth logs and CloudTrail into one UTC timeline (CSV and JSONL), each row tagged with its source and a confidence value.
5. **`irkit case`**: case management basics: a decision log (`irkit case log "isolated web-03" --by alice`), evidence registration with hashes and chain-of-custody transfers, and a Markdown report generator.

**Should have**

- Velociraptor or osquery integration for fleet-scale hunts, and stack counting across hosts.
- AWS containment helpers that are **dry-run by default**: revoke role sessions, quarantine the security group, snapshot volumes to a forensic account.
- Output of the timeline as OCSF events for the Module 16 engine.

**Could have**

- A Volatility 3 wrapper that runs a standard triage plugin set on a Linux memory image and diffs `pslist` vs `pidhashtable`.
- A tabletop runner (lab 17c) that tracks scores and decisions per inject during a live exercise.

## Architecture sketch

```
            ┌────────────────────────────── irkit (CLI) ───────────────────────────────┐
 host ─────►│ collect ─► evidence/<case>/<host>/ (+manifest.json, collection.log)       │
 image ────►│ hunt     ─► findings.json  (baseline.json from golden image)              │
 CloudTrail►│ cloudtrail ─► report.json (keys, IPs, exfil, intent, containment)          │
            │ timeline ─► timeline.csv / .jsonl (UTC, source, confidence)                │
            │ case     ─► decisions.jsonl, custody.jsonl ─► report.md                     │
            └───────────────────────────────────────────────────────────────────────────┘
```

## Milestones

1. **Week 1**: `collect` and `hunt` on a VM you compromise yourself (plant persistence from lab 17a by hand), with hash manifests.
2. **Week 2**: `cloudtrail` against a sandbox AWS account. Use Stratus Red Team (`aws.credential-access.ec2-steal-instance-credentials`, `aws.exfiltration.s3-backdoor-bucket-policy`) to generate real trails.
3. **Week 3**: `timeline` and `case`, then a full mock incident report.
4. **Week 4**: documentation, a demo video, and a write-up of one investigation with the timeline.

## What a great version looks like

- Every output is reproducible and hash-verified. Re-running the analysis on the evidence directory gives identical results.
- The collector never writes to the target's filesystem except where explicitly configured, and documents its own footprint.
- The cloud investigation finds attacker-created persistence (new users, keys, trust-policy edits) and recommends revocations in the right order.
- Clear "what this tool can't see" documentation: rootkits, unlogged data events, other regions.

## How to talk about it in an interview

- Lead with method: *"credential-centric pivoting to a fixed point"* and *"baseline plus heuristics for persistence"*, and why each beats grep.
- Show one timeline you built and explain the backdated-mtime/ctime catch.
- Discuss evidence integrity (hashes, custody, read-only analysis) and why it matters legally.
- Be candid about limits: live response can be lied to, so image-based analysis and memory forensics are the backstops.
