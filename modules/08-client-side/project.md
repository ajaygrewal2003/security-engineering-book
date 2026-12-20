# Project 08 — `sinkwatch`: a DOM XSS and client-side security harness

## Problem statement
Server-side scanners miss most modern XSS because it lives in client-side JavaScript: URL fragments into `innerHTML`, `postMessage` handlers, prototype-pollution gadgets. Build a tool that instruments a page's JavaScript sinks at runtime, feeds tainted markers through the sources, and reports source → sink flows. Ship a companion "policy kit" (CSP + Trusted Types + CSRF middleware) that a team can drop in to fix what the tool finds.

## Requirements
**Must have**
1. **Instrumentation script** (injected before page scripts, e.g. via a headless browser's `addInitScript`, or a proxy that rewrites HTML) that wraps sinks: `innerHTML`/`outerHTML` setters, `insertAdjacentHTML`, `document.write`, `eval`, `Function`, `setTimeout(string)`, `location` assignments, `src`/`href` setters, jQuery `html()`. Each call is checked for marker strings and reported with a stack trace.
2. **Source seeding**: put unique markers in `location.hash`, query params, `window.name`, `document.referrer`, `localStorage`, and send `postMessage` from a cross-origin frame. Record which marker reaches which sink.
3. **postMessage auditor**: enumerate `message` listeners and report whether each checks `event.origin` (static heuristics plus dynamic tests with hostile origins).
4. **Prototype pollution probe**: try `?__proto__[marker]=1`, `#constructor[prototype][marker]=1` and JSON bodies; detect pollution via `({}).marker`.
5. **Report**: JSON + HTML with flow, sink, stack trace, and a minimal reproducing URL.
6. **Policy kit** (Python or Node middleware): strict nonce CSP with `require-trusted-types-for 'script'` in report-only mode, a CSP report collector endpoint, a Fetch Metadata resource-isolation policy, and CSRF tokens. Include tests using this module's labs.

**Nice to have**
- Headless mode with Playwright (if available) that crawls same-origin links.
- An exploitability step that confirms execution by switching markers to a payload that calls a reporting function.
- A Trusted Types migration helper that groups violation reports by call site and suggests a policy.

## Architecture sketch
```
             ┌──────────── headless browser / proxy ────────────┐
 targets ──► │ init script: sink hooks + marker registry          │
             │ source seeder: hash/query/name/storage/postMessage │
             └──────────────┬────────────────────────────────────┘
                            ▼ (sink, value, stack, marker-source)
                   flow collector ──► dedupe by call site ──► reports
                                                       │
              policy kit ◄───── recommendations ◄──────┘
   (CSP/TT report-only → collector → enforce)
```

## Milestones
1. Sink hooks + marker matching on a fixture page with 5 planted DOM XSS bugs (fragment → innerHTML, query → href, postMessage → innerHTML, and so on).
2. Source seeding and postMessage auditing; ground truth: find all 5, with zero false positives on the fixed fixture.
3. Prototype-pollution probe (server and client); validate with Lab 08.3.
4. Policy kit middleware plus a CSP/Trusted Types report collector with grouping.
5. Write-up: a case study migrating the fixture app to enforced Trusted Types.

## What a great version looks like
- Every finding has a one-click repro URL and a stack trace pointing at the exact line.
- The policy kit can take an app from "no CSP" to "enforced strict CSP + Trusted Types" with report-only phases and a dashboard of remaining violations.
- Clear documentation of what's *not* covered (server-side XSS, logic bugs), plus tests for both the tool and the middleware.

## How to talk about it in an interview
- "I built runtime taint tracking for DOM XSS by hooking sinks and seeding sources with unique markers, so we get exact source-to-sink flows with stack traces. Then I built the remediation path: CSP plus Trusted Types rolled out in report-only mode."
- Be ready to discuss why DOM XSS evades server tools, mXSS, how Trusted Types changes the audit surface, and the false-positive and false-negative tradeoffs of dynamic analysis.
