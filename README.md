# Security Engineering: From Software Engineer to AI Security Engineer

A hands-on study book that takes a working software engineer from "I know a little security" to someone who can **break, fix, detect and design** security for modern systems, including LLM apps and autonomous agents.

Every module pairs deep mechanics with **runnable labs**. You exploit a vulnerable implementation, patch it, prove the patch with an automated test, and write a detection for it. Each module ends with a portfolio project and interview questions with model answers.

```
                         ┌───────────────────────────────────────────────┐
                         │ PART VI  Architecture & Career (26–27)        │
                         │  paved roads · design review · capstones      │
                         └───────────────────────▲───────────────────────┘
        ┌────────────────────────────────────────┼─────────────────────────────────────┐
┌───────┴──────────────┐ ┌───────────────────────┴──────┐ ┌────────────────────────────┴──┐
│ PART IV Detect & Resp│ │ PART V  AI & Agent Security  │ │ PART III Cloud & Infra        │
│ (16–18) logs, Sigma, │ │ (19–25) prompt injection,    │ │ (13–15) IAM, K8s, workload    │
│ IR, red team         │ │ agents, MCP, model supply    │ │ identity, secrets             │
└───────▲──────────────┘ └───────────────▲──────────────┘ └──────────────▲────────────────┘
        └────────────────────────────────┼───────────────────────────────┘
                         ┌───────────────┴──────────────────────┐
                         │ PART II  Application Security (6–12) │
                         │ web, injection, authn/z, SSRF, APIs, │
                         │ secure SDLC & supply chain           │
                         └───────────────▲──────────────────────┘
                         ┌───────────────┴──────────────────────┐
                         │ PART I  Foundations (1–5)            │
                         │ threat modeling, networking, OS,     │
                         │ memory corruption, cryptography      │
                         └──────────────────────────────────────┘
```

## How to use this book

1. **Set up the lab environment first:** [`00-setup/README.md`](00-setup/README.md). **On a Mac?** Use [`00-setup/macos.md`](00-setup/macos.md): a Linux VM, plus a one-command x86-64 lab container (`make lab-shell`). You learn everything, Linux included.
2. **Go in order through Parts I and II.** Everything after depends on them. Parts III, IV and V can run in parallel once Part II is done. If you're aiming at AI security, start Part V right after Module 12.
3. **For each module, work through this loop:**
   ```
   read the section ──► run vulnerable lab ──► write exploit yourself (hints only)
        ▲                                               │
        │                                               ▼
   answer interview Qs ◄── write detection ◄── patch it, run test.sh until green
   ```
   Try every exploit **before** you open the solution. The struggle is where the learning happens.
   Every lab also has a **`SOLUTION.md`**: a full step-by-step walkthrough with real command output, the exploit explained line by line, the fix explained, and a troubleshooting table. Use it when you're stuck or to check your work.
4. **Build the module project.** Each `project.md` is sized for a portfolio or GitHub repo you can talk through in an interview.
5. **Check yourself:** `make test-labs` runs every lab's automated vulnerable-versus-patched check. `make test-labs M=07` runs a single module.
6. **Review with the cheat sheets:** [`cheatsheets/`](cheatsheets/README.md) has plain-English notes for each module: every key idea, number, command and lab answer in one place, for revising without rereading the whole chapter.

## Table of contents

### Part I: Foundations
| # | Module | You will be able to… |
|---|---|---|
| 01 | [Security mindset & threat modeling](modules/01-threat-modeling/README.md) | Threat-model any system with STRIDE, DFDs and attack trees |
| 02 | [Networking deep dive](modules/02-networking/README.md) | Read packets, explain TLS byte-by-byte, spoof and scan in a lab |
| 03 | [Linux & OS internals](modules/03-linux-os-internals/README.md) | Escalate privileges, explain namespaces/cgroups/capabilities, harden hosts |
| 04 | [Memory corruption](modules/04-memory-corruption/README.md) | Exploit stack, heap and format-string bugs and explain every mitigation |
| 05 | [Applied cryptography](modules/05-applied-cryptography/README.md) | Spot and exploit crypto misuse, design key management |

### Part II: Application Security
| # | Module | You will be able to… |
|---|---|---|
| 06 | [Web fundamentals for attackers](modules/06-web-fundamentals/README.md) | Reason precisely about SOP, CORS, cookies and CSP |
| 07 | [Injection](modules/07-injection/README.md) | Exploit and fix SQLi, command injection, SSTI, deserialization and XXE |
| 08 | [Client-side attacks](modules/08-client-side/README.md) | Exploit XSS, CSRF, clickjacking and prototype pollution |
| 09 | [Authentication & authorization](modules/09-authn-authz/README.md) | Break JWTs, OAuth and IDOR, and design sound auth |
| 10 | [Server-side attacks](modules/10-server-side/README.md) | Exploit SSRF, path traversal, uploads and race conditions |
| 11 | [API & microservice security](modules/11-api-microservices/README.md) | Secure GraphQL, gRPC and service-to-service traffic |
| 12 | [Secure SDLC & supply chain](modules/12-secure-sdlc-supply-chain/README.md) | Write Semgrep rules, sign artifacts, and harden CI/CD |

### Part III: Cloud & Infrastructure
| # | Module | You will be able to… |
|---|---|---|
| 13 | [Cloud security](modules/13-cloud-security/README.md) | Evaluate IAM policies like the engine does and find privilege-escalation paths |
| 14 | [Containers & Kubernetes](modules/14-containers-kubernetes/README.md) | Escape misconfigured containers and lock down clusters |
| 15 | [Identity at scale](modules/15-identity-at-scale/README.md) | Design zero-trust, workload identity and secrets management |

### Part IV: Detection & Response
| # | Module | You will be able to… |
|---|---|---|
| 16 | [Detection engineering](modules/16-detection-engineering/README.md) | Write, test and tune detections as code |
| 17 | [Incident response & forensics](modules/17-incident-response/README.md) | Run an incident end to end and triage hosts and cloud |
| 18 | [Offensive ops & red teaming](modules/18-offensive-ops-red-team/README.md) | Plan and run an attack chain and turn it into purple-team detections |

### Part V: AI & Agent Security
| # | Module | You will be able to… |
|---|---|---|
| 19 | [ML/LLM fundamentals for security](modules/19-ml-llm-fundamentals/README.md) | Explain tokens, RAG, tool calling, agents and MCP as attack surface |
| 20 | [Prompt injection](modules/20-prompt-injection/README.md) | Run direct and indirect injection and explain why filters don't fix it |
| 21 | [Agent & tool security](modules/21-agent-tool-security/README.md) | Stop exfiltration, confused-deputy and excessive-agency attacks by design |
| 22 | [Agent identity & authorization](modules/22-agent-identity-authz/README.md) | Design delegated, scoped and auditable credentials for agents |
| 23 | [Model supply chain & data](modules/23-model-supply-chain/README.md) | Exploit pickle models and poisoning, and build provenance |
| 24 | [Adversarial ML & privacy](modules/24-adversarial-ml-privacy/README.md) | Run evasion, membership inference and extraction attacks |
| 25 | [AI guardrails & runtime defense](modules/25-ai-guardrails-runtime/README.md) | Build guardrails, evals and AI-specific monitoring |

### Part VI: Architecture & Career
| # | Module | You will be able to… |
|---|---|---|
| 26 | [Security architecture at scale](modules/26-security-architecture/README.md) | Run design reviews, build paved roads and measure a security program |
| 27 | [Capstones](modules/27-capstones/README.md) | Ship three portfolio-defining projects |

### Appendices
- [Cheat sheets: plain-English notes for each module](cheatsheets/README.md)
- [Roadmap: week-by-week schedule](appendix/roadmap.md)
- [Interview preparation: AppSec, ProdSec, AI Security](appendix/interview-prep.md)
- [AI security startup gaps & wedges](appendix/startup-gaps.md)
- [Resources: books, papers, CTFs, practice ranges](appendix/resources.md)
- [Glossary](appendix/glossary.md)
- [macOS security (bonus): fleet, detection and IR skills for Mac-heavy companies](appendix/macos-security.md)

## Repository conventions
See [`CONVENTIONS.md`](CONVENTIONS.md). AI labs use [`shared/llm.py`](shared/llm.py). Its deterministic, deliberately gullible `MockLLM` makes the attacks reproducible, and it forces every defense to sit **outside** the model, which is the lesson.

## Ethics
Every technique here is for systems you own or are explicitly authorized to test. All labs bind to `127.0.0.1`. Unauthorized access is illegal in almost every jurisdiction (e.g. the CFAA in the US, the Computer Misuse Act in the UK). Bug bounty programs and CTFs are the legal way to practice on real targets.
