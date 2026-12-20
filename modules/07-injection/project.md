# Project 07 — `injectlab`: an injection-hunting harness with differential payload testing

## Problem statement
Injection bugs are found two ways: by reading code (sources → sinks) and by sending payloads and watching the interpreter react. Most scanners do the second badly: they fire thousands of payloads and grep for errors. Build a focused tool that, given an HTTP endpoint and a parameter, **fingerprints which interpreter is behind it** (SQL dialect, shell, template engine, XML parser, deserializer) using *differential* probes, then confirms exploitability with a minimal, non-destructive proof.

## Requirements
**Must have**
1. Target spec: URL, method, parameter location (query/form/JSON/header/cookie), baseline value, optional auth.
2. Baseline modelling: send the baseline value N times and record status, length, timing distribution and a normalized-body hash, so noise isn't mistaken for signal.
3. Differential probes per class:
   - SQL: `'` vs `''` (error vs no error), `x' AND '1'='1` vs `x' AND '1'='2` (boolean oracle), dialect-specific concatenation (`'a'||'b'` vs `CONCAT`), time-based with statistical confirmation (repeat, compare against the baseline distribution).
   - Shell: `;sleep 2` vs `;sleep 0`, `$(echo 7777)` reflection.
   - Template: `{{7*7}}`, `{{7*'7'}}`, `${7*7}`, `<%= 7*7 %>`, and a decision tree that names the engine.
   - XML: DOCTYPE with an internal entity (DTD processing on?), then an external entity to a local canary file you control.
   - Deserialization: detect formats in cookies/bodies by magic bytes (pickle, Java `rO0`, PHP `O:`) and report them. *Don't* send gadget payloads by default.
4. Proof mode: for confirmed SQLi, extract `version()` only; for SSTI, evaluate arithmetic only; for command injection, `echo` a random token. Never destructive.
5. Report: Markdown + JSON with request/response evidence, timing statistics, confidence level and a fix recommendation for that interpreter.
6. Test suite: run against the five labs in this module (vulnerable → findings; patched → none). That's your ground truth.

**Nice to have**
- A tiny source-code companion: given a repo path, list the sinks per class (reuse Module 12's taint checker) and correlate with dynamic findings.
- An OOB listener (DNS/HTTP on localhost) for blind XXE and blind command injection confirmation.
- Rate limiting and a `--safe` profile that refuses time-based probes on production hosts.

## Architecture sketch
```
 target.yaml ─► planner ─► probe families (sql, shell, template, xml, deser)
                                │ each yields (payload, expected-signal)
                                ▼
                         http engine ──► response recorder (status, len, hash, timing)
                                │
                                ▼
                  oracle: compare against baseline model
                  (boolean diff / reflection / timing t-test)
                                │
                                ▼
                  decision tree → interpreter fingerprint → proof step → report
```

## Milestones
1. Baseline modelling + the boolean SQLi oracle, validated against Lab 07.1.
2. Timing oracle with statistics (Welch's t-test or Mann-Whitney over ≥10 samples), validated with an artificial delay endpoint.
3. Template engine decision tree (Jinja2/Twig/ERB/Freemarker). Build small fixture servers for each.
4. XML and deserialization detectors; OOB listener.
5. Reporting, CI mode, and a write-up comparing your results with sqlmap/tplmap on the labs.

## What a great version looks like
- Finds every lab vulnerability with zero false positives on the patched versions, and the evidence makes the finding obvious to a developer.
- The timing oracle is statistically sound and explains its confidence ("p < 0.001 over 15 samples; mean delta 2.01 s").
- Safety by design: non-destructive proofs, rate limits, explicit scope file, and a refusal to run without one.
- A clear README explaining *why* differential probing beats error-grepping.

## How to talk about it in an interview
- "I built a scanner that models the baseline and uses differential probes, so it can tell a real boolean oracle from page noise, and it fingerprints the interpreter before choosing payloads."
- Discuss false positives versus negatives, the statistics behind time-based detection, why proofs are non-destructive, and how you validated it against vulnerable and patched ground truth.
- Tie back to root cause: "every probe family is a way of asking 'does this byte cross from data into code?'"
