# <Tool name>: technical specification

## 1. Problem
Who is hurt today, how, and why existing tools don't solve it (be specific and fair to alternatives).

## 2. Users & use cases
Primary persona (e.g. a platform engineer deploying MCP servers for 200 developers), 3–5 user stories.

## 3. Threat model
Assets · attackers (prompt-injected agent, malicious MCP server, malicious user, compromised gateway host)
· trust boundaries (diagram) · in-scope threats · **explicit non-goals** (what this tool will never stop).

## 4. Architecture
Diagram. Components. Data flow per request. Where decisions are made (PDP) vs enforced (PEP).
Failure behaviour (fail-closed vs fail-open, per mode), performance budget (e.g. < 5 ms p99 overhead).

## 5. Policy model
Language/format, evaluation order, defaults, examples, testing story (policy unit tests), versioning,
shadow/monitor mode, how policies are distributed and signed.

## 6. Interfaces
CLI, config, APIs, log/audit schema (versioned JSON schema), integrations (OTel, SIEM, OPA/Cedar).

## 7. Security of the tool itself
Its own attack surface (parser differentials, ReDoS in policy regexes, audit tampering, secrets it holds),
supply chain (signed releases, SBOM, pinned deps), vulnerability disclosure.

## 8. Evaluation
How you prove it works: attack corpus blocked, benign corpus allowed (false-positive rate), overhead benchmark.

## 9. Roadmap & non-goals
v0.1 (MVP), v0.2, v1.0, with explicit non-goals.
