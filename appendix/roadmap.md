# Roadmap: a week-by-week schedule

> This schedule takes a working software engineer to job-ready for AppSec, ProdSec or AI security roles. The
> **standard track** is 36 weeks at roughly 25–30 hours a week ("full-time-ish": evenings plus weekends, or a
> sabbatical at a sustainable pace). The **compressed track** is 16 weeks at 40+ hours a week, for people
> between jobs or with prior security exposure. Both end with a portfolio, a public footprint and
> interview readiness, not just knowledge.

## How to read this

```
  Phase 1          Phase 2              Phase 3            Phase 4             Phase 5           Phase 6
  Foundations ───► AppSec core ───────► Cloud & infra ───► Detect & respond ─► AI & agents ────► Architecture,
  wk 1–6           wk 7–15              wk 16–21           wk 22–25            wk 26–32          capstones, job
  (Mod 00–05)      (Mod 06–12)          (Mod 13–15)        (Mod 16–18)         (Mod 19–25)       wk 33–36 (26–27)
                                                                                                 + capstone work
                                                                                                 threaded from wk 20
```

Each week has: **Read** (modules/sections), **Do** (labs, practice platforms), **Ship** (something public or
portfolio-visible), and a **Check** (how you know you're done). If you fall behind, cut practice-platform
volume, never the labs or the "Ship" items.

**Weekly rhythm (≈ 28 h):** 8 h reading and notes · 10 h labs · 6 h external practice (PortSwigger, HTB,
etc.) · 3 h writing (blog/notes) · 1 h interview questions out loud.

**Role focus:** the schedule is common to all three target roles until week 22. After that, shift effort with
the "Role weighting" table at the end.

---

## Standard track (36 weeks)

> **Week 0 (Mac users):** follow [00-setup/macos.md](../00-setup/macos.md). Install OrbStack, create the Ubuntu VM, run `make lab-image` and get `make test-labs` green in the VM and `make test-labs M=04` green in the x86 container. Allow about 2 hours. Then start Week 1.

### Phase 1: Foundations (weeks 1–6)

| Wk | Read | Do | Ship | Check |
|---|---|---|---|---|
| 1 | 00-setup; Module 01 §1–3 | Full lab setup; `make test-labs` runs; threat-model your own side project (DFD + STRIDE) | GitHub repo "security-journey" with your notes structure; first blog post: "Threat modeling my own app" | You can draw a DFD with trust boundaries in 10 minutes |
| 2 | Module 01 (rest); Module 02 §1–4 | Module 01 labs; Wireshark the TLS handshake of a site you own; OverTheWire **Bandit** 0–15 | Notes: annotated pcap of a TLS 1.3 handshake | You can explain every packet from DNS to the first HTTP byte |
| 3 | Module 02 (rest); Module 03 §1–4 | Module 02 labs; Bandit 16–34 | Blog: "What actually happens when you type a URL" (security angle) | `make test-labs M=02` green with your own patches |
| 4 | Module 03 (rest) | Module 03 labs (privesc, namespaces); **pwn.college** Linux Luminarium or Program Misuse | Write-up of one privesc path | You can escape a misconfigured container in the lab without hints |
| 5 | Module 04 §1–5 | Module 04 stack labs; pwn.college memory errors / intro ROP | Notes: annotated stack diagram of your exploit | You can explain canaries, NX, ASLR, PIE, RELRO and how each is bypassed |
| 6 | Module 04 (rest); Module 05 | Module 04 heap/format-string labs; Module 05 labs; **CryptoHack** intro + "Symmetric" | Blog: "Five crypto mistakes I exploited this week" | Can explain GCM nonce reuse and padding oracles from memory |

**Milestone M1 (end of week 6):** Parts I labs all green with your own patches; 3 blog posts; Bandit done.
*Compressed-track readers who already know systems can skim Modules 03–04 (do the labs, skip deep heap work).*

### Phase 2: Application security core (weeks 7–15)

| Wk | Read | Do | Ship | Check |
|---|---|---|---|---|
| 7 | Module 06 | Module 06 labs; **PortSwigger Web Security Academy** (WSA) Apprentice labs: SOP/CORS, access control | WSA progress tracker in your repo | Explain why CORS doesn't protect against CSRF |
| 8 | Module 07 §SQLi, command injection | Module 07 labs; WSA SQLi (all), OS command injection | Personal cheat sheet: SQLi by DB engine | Blind time-based SQLi without sqlmap |
| 9 | Module 07 (SSTI, deserialization, XXE) | Module 07 labs; WSA SSTI, XXE, insecure deserialization | Blog: "SSTI from detection to RCE in 3 engines" | |
| 10 | Module 08 | Module 08 labs; WSA XSS (all apprentice + practitioner), CSRF, clickjacking, DOM-based | A CSP you wrote for one of your own apps, with reasoning | Bypass a weak CSP in the lab |
| 11 | Module 09 | Module 09 labs; WSA authentication, OAuth, JWT, access control (practitioner) | Blog: "Breaking JWTs: 4 bugs I keep seeing" | Explain PKCE and why the implicit flow is deprecated |
| 12 | Module 10 | Module 10 labs; WSA SSRF, path traversal, file upload, race conditions | | Exploit a race condition and explain the single-packet attack |
| 13 | Module 11 | Module 11 labs; WSA API testing, GraphQL; **crAPI** or **VAmPI** locally | Write-up: GraphQL authz bug in a lab app | |
| 14 | Module 12 | Module 12 labs; write 5 Semgrep rules for bugs you've exploited; sign a container with cosign | Open-source: publish your Semgrep rules repo with tests | Rules have tests; CI runs them |
| 15 | Review + **secure code review practice** | 10 code-review exercises from `appendix/interview-prep.md` and OWASP benchmarks; first **HackerOne/Bugcrowd** program: read scope, recon only | Blog: "My secure code review checklist" | 5 snippets reviewed in < 10 min each with all bugs found |

**Milestone M2 (end of week 15):** all Part II labs green; ≥ 120 WSA labs solved (most Apprentice + Practitioner
in core topics); Semgrep rules repo public. *Decision point:* if you're aiming at BSCP, schedule it for weeks 16–18.

### Phase 3: Cloud & infrastructure (weeks 16–21)

| Wk | Read | Do | Ship | Check |
|---|---|---|---|---|
| 16 | Module 13 §IAM | Module 13 labs; **flAWS** (levels 1–6) | AWS sandbox with budgets (00-setup §9) | Evaluate an IAM policy (with SCP + boundary + resource policy) by hand |
| 17 | Module 13 (rest) | **flAWS 2** (attacker + defender paths); **CloudGoat** 3 scenarios | Blog: "IAM privilege-escalation paths, explained like a policy engine" | |
| 18 | Module 14 | Module 14 labs; kind cluster; **Kubernetes Goat**; kube-bench | Write-up: container escape + the PodSecurity/RBAC fix | |
| 19 | Module 15 | Module 15 labs; set up SPIRE or cloud workload identity in the sandbox | Diagram: zero-trust architecture for a 3-service app | Explain token exchange and workload identity federation |
| 20 | Capstone C kickoff (Module 27) | Terraform range: trail + log pipeline; first Stratus technique detonated | Capstone C repo public (work in progress is fine) | Athena query returns your detonation |
| 21 | Review | CloudGoat remaining scenarios; Capstone C: 4 techniques + rules | | Explain each CloudGoat path end to end |

**Milestone M3 (end of week 21):** Part III labs green; flAWS 1+2 done; Capstone C at 50%. *Decision point:* AWS
Security Specialty or CKS, if you want one (see the certs section).

### Phase 4: Detection & response (weeks 22–25)

| Wk | Read | Do | Ship | Check |
|---|---|---|---|---|
| 22 | Module 16 | Module 16 labs; write 5 Sigma rules with TP/benign tests; Capstone C: 8 techniques | | Rules have tests, ATT&CK tags and FP notes |
| 23 | Module 17 | Module 17 labs; a **Blue Team Labs Online** or **CyberDefenders** investigation; Capstone C live CI loop | Blog: "Proving detections fire: CI for detection engineering" | |
| 24 | Module 18 | Module 18 labs; HTB **Starting Point** + 3 easy machines | Purple-team report from your own lab chain | |
| 25 | Review | Capstone C: custom chain + runbooks; finish | **Capstone C done** + write-up | Coverage matrix published |

**Milestone M4 (end of week 25):** Part IV labs green; Capstone C shipped.

### Phase 5: AI & agent security (weeks 26–32)

| Wk | Read | Do | Ship | Check |
|---|---|---|---|---|
| 26 | Module 19 | Module 19 labs; run Ollama models; build a tiny RAG app | | Explain tokens, embeddings, tool calling and MCP as attack surface |
| 27 | Module 20 | Module 20 labs; **Gandalf** (Lakera) all levels; **HackAPrompt** dataset/challenges; **Prompt Airlines** (Wiz) | Blog: "Why prompt-injection filters don't fix prompt injection" | Explain direct vs. indirect injection and the lethal trifecta |
| 28 | Module 21 | Module 21 labs; Capstone B kickoff from `labs/mcp-gateway-starter` | Capstone B SPEC.md public | |
| 29 | Module 22 | Module 22 labs; Capstone B: transports + strict codec | | Design delegated, scoped credentials for an agent on a whiteboard |
| 30 | Module 23 | Module 23 labs; scan model files with a pickle scanner; Capstone B: policy v2 | | Exploit a pickle model in the lab and explain safetensors |
| 31 | Module 24 | Module 24 labs; Capstone A kickoff (threat model + VULNS.md) | | |
| 32 | Module 25 | Module 25 labs; Capstone B: docs, benchmark, **launch** | **Capstone B launched** + blog post | Eval with CIs in CI |

**Milestone M5 (end of week 32):** Part V labs green; Capstone B public with docs and at least one external user.

### Phase 6: Architecture, Capstone A and the job search (weeks 33–36, then ongoing)

| Wk | Read | Do | Ship | Check |
|---|---|---|---|---|
| 33 | Module 26 | Labs 26.A and 26.B; Capstone A vulnerable build | | Design-review lab: all criticals found |
| 34 | Module 27; `appendix/interview-prep.md` | Capstone A attacks + evals; 2 mock interviews (code review, threat modeling) | | |
| 35 | Interview prep | Capstone A hardening; 2 mock interviews (system design, behavioural); apply to 10 roles | Updated résumé + portfolio page | |
| 36 | — | Capstone A write-up; submit a talk CFP (local BSides/OWASP chapter); keep applying | **Capstone A done**; talk submitted | Can present each capstone in 5, 20 and 45 minutes |

**Milestone M6:** all modules done, 3 capstones (or 2 + strong bug bounty results), 12+ blog posts, applications out.

---

## Compressed track (16 weeks, 40–50 h/week)

For people with prior exposure (CTFs, some web security) or who can study full time. Skip or skim what you
already know, but **do every lab's `test.sh`** as a self-check.

| Wk | Focus | Key outputs |
|---|---|---|
| 1 | Setup; Modules 01–02 | Labs green; DFD of your own app |
| 2 | Modules 03–05 (skim 04 heap) | Labs green; CryptoHack basics |
| 3 | Modules 06–07 | WSA: SQLi, SSTI, XXE, deserialization |
| 4 | Modules 08–09 | WSA: XSS, CSRF, OAuth, JWT, access control |
| 5 | Modules 10–11 | WSA: SSRF, races, file upload, API; crAPI |
| 6 | Module 12 + code review drills | Semgrep rules repo public |
| 7 | Modules 13–14 | flAWS 1+2, 2 CloudGoat scenarios, Kubernetes Goat |
| 8 | Modules 15–16 | 5 Sigma rules with tests; Capstone C starts |
| 9 | Modules 17–18 | Capstone C live CI loop; HTB Starting Point |
| 10 | Modules 19–20 | Gandalf, Prompt Airlines; injection blog post |
| 11 | Modules 21–22 | Capstone B spec + build |
| 12 | Modules 23–25 | Capstone B launch |
| 13 | Module 26 | Labs 26.A/B; Capstone A vulnerable build |
| 14 | Capstone A | Attacks + evals + hardening |
| 15 | Interview prep | 6 mock interviews; applications |
| 16 | Buffer + talk + write-ups | Capstone A write-up; CFP submitted |

In the compressed track, do Capstone C at reduced scope (4 techniques) and pick **one** of Capstones A or B to
complete fully.

---

## Role weighting (from week 22 on)

| Target role | Extra emphasis | Can lighten |
|---|---|---|
| **AppSec** | More WSA Expert labs, code review drills (OWASP Benchmark, real CVE diffs), Semgrep/CodeQL depth, bug bounty | Module 24, Capstone C scope |
| **ProdSec** | Module 26 design reviews (do 5 more on public designs), threat modeling, system-design interviews, Capstone A | Module 04 depth, HTB volume |
| **AI security** | Modules 19–25 at full depth, Capstones A and B, AI CTFs, reading papers (resources.md, Part V) | Module 04 heap, Capstone C scope |
| **Detection / D&R** | Modules 16–18 at full depth, Capstone C extended, BTLO/CyberDefenders, Splunk/Elastic query fluency | Modules 23–24 |

---

## Certifications: which are worth it (candid)

Hiring managers at big tech and AI labs mostly hire on **demonstrated skill** (interviews, portfolio, public
work). Certifications help most in three situations: getting past résumé filters at companies that use them
(government, consultancies, some enterprises), giving structure to your study, and signalling commitment when
you have no security job history. They rarely decide offers at top tech companies.

| Cert | What it proves | Cost/effort | Verdict for AppSec / ProdSec / AI security |
|---|---|---|---|
| **BSCP** (Burp Suite Certified Practitioner) | Practical web exploitation under time pressure | Low cost; comes naturally after WSA | **Worth it for AppSec.** Cheap, practical, respected by web-security people. Do it after Phase 2. |
| **OSWE** (OffSec Web Expert) | White-box code review to exploit chains | Expensive; hard; 48h exam | **Worth it for AppSec/ProdSec if someone else pays** or you want the structure. The skill (source → exploit chain) is exactly what code review interviews test. |
| **OSCP** (OffSec Certified Professional) | Network pentesting, privesc, AD basics | Expensive; time-consuming | **Mostly not** for AppSec/ProdSec/AI security. It's valued for pentest and red-team roles and HR filters. If your target is product security, the time is better spent on OSWE/BSCP-level web skills and a capstone. |
| **AWS Security Specialty** | Breadth of AWS security services | Moderate | **Useful for cloud-heavy ProdSec/InfraSec** and as a résumé keyword. It doesn't prove you can find IAM escalation paths, but flAWS/CloudGoat write-ups do. Optional. |
| **CKS** (Certified Kubernetes Security Specialist) | Hands-on K8s hardening (requires CKA) | Moderate; requires CKA first | **Worth it for InfraSec/platform security**, less so for AppSec/AI. Hands-on exam, so it reflects real skill. |
| **GIAC** (GWAPT, GCIH, GCLD, GCPN, ...) | Varies; open-book exams after SANS courses | Very expensive (SANS training) | **Only if your employer pays.** SANS courses are good, but the price-to-signal ratio is poor for self-funded candidates. GCIH/GCFA are valued in D&R. |
| **CISSP** | Broad management/GRC knowledge | Moderate; needs 5 years' experience | **Not for engineering roles** early on. Useful later for leadership and GRC, and in government contexts. |
| **Security+ / CEH** | Entry-level vocabulary | Low–moderate | **Skip** for these roles (except where a US government role requires Security+). CEH in particular carries little weight with technical hiring managers. |
| **AI-specific certs** (various new AI security/red-teaming certs) | Varies widely | Varies | **Too new to carry signal** as of late 2026. Public AI-security work (Capstones A/B, CTF results, write-ups, disclosed bugs) is far stronger. Re-evaluate as the field matures. |

**Recommended paths:**
- *AppSec:* BSCP (week ~16) → optionally OSWE (after the job offer, or employer-funded).
- *ProdSec (cloud-heavy):* BSCP → optionally AWS Security Specialty or CKS.
- *AI security:* no cert. Ship Capstones A and B, do AI CTFs, publish.
- *Detection:* optional GCIH/GCFA if funded; otherwise Capstone C plus BTLO/CyberDefenders write-ups.

---

## Practice platforms by phase

| Phase | Platform | Why | Suggested volume |
|---|---|---|---|
| 1 | **OverTheWire** Bandit (then Natas for web, Narnia/Behemoth for binary) | Linux fluency, classic exploitation | Bandit complete; Natas 0–20 |
| 1 | **pwn.college** | The best structured path for Linux and binary exploitation (ASU, free) | Program misuse, memory errors, intro ROP |
| 1 | **CryptoHack** | Applied crypto attacks, gamified | Intro + Symmetric + RSA basics |
| 2 | **PortSwigger Web Security Academy** | The single best web-security curriculum; free | All Apprentice + Practitioner in core topics (~150+ labs) |
| 2 | **crAPI, VAmPI, Juice Shop** (local) | Realistic vulnerable APIs/apps you run yourself | One full pass of Juice Shop's 3–4-star challenges |
| 2 | **HackerOne Hacktivity, Pentester Land write-ups** | Learn from real reports | Read 3 reports/week |
| 2+ | **Bug bounty** (HackerOne, Bugcrowd, Intigriti, YesWeHack) | Real targets, legally, within scope | Start with programs with wide scope and VDPs; expect weeks before a first valid finding |
| 3 | **flAWS, flAWS 2** | AWS misconfigurations from both sides | Complete both |
| 3 | **CloudGoat** (Rhino) | Deployable vulnerable AWS scenarios | 5+ scenarios (in your sandbox; destroy after) |
| 3 | **Kubernetes Goat**, **Bust-a-Kube**-style labs | K8s attack scenarios | Complete Kubernetes Goat |
| 3 | **Wiz cloud CTFs** (e.g. The Big IAM Challenge, EKS Cluster Games) | Short, sharp cloud challenges | Complete the available ones |
| 4 | **Blue Team Labs Online**, **CyberDefenders**, **Splunk Boss of the SOC** datasets | Investigation and detection practice | 5 investigations |
| 4 | **HackTheBox** (Starting Point, easy/medium boxes), **TryHackMe** | Offensive end-to-end practice; HTB Academy modules are good | 10 boxes (more if targeting red team) |
| 5 | **Gandalf** (Lakera) | Prompt-injection intuition | All levels, including the "adventure" variants |
| 5 | **Prompt Airlines** (Wiz) and other AI CTFs (e.g. DEF CON AI Village challenges, vendor-run LLM CTFs) | Injection against agent-like apps | Complete available ones |
| 5 | **HackAPrompt** (competition and dataset) | A large corpus of real injection attempts; study what worked | Analyze the dataset; build evals from it |
| 5 | **Damn Vulnerable LLM Agent**, **AgentDojo**, **garak**, **PyRIT**, **promptfoo** | Agent-injection benchmarks and red-teaming tools | Run each against your Capstone A |
| 6 | **Mock interviews** (peers, communities) | Interview performance is a separate skill | 6+ mocks across formats |

---

## Building public credibility

Hiring managers look for proof you can do the job. In rough order of signal per hour invested:

1. **Capstones with write-ups** (Module 27). One excellent, well-explained project beats ten shallow ones.
2. **Disclosed vulnerabilities / CVEs.** Pick open-source projects you use (especially AI/agent frameworks and
   MCP servers, which are young and under-reviewed), review their code with your Module 12 tooling, and report
   via SECURITY.md. A CVE with a clear advisory is strong evidence of code-review skill. Never test live
   deployments you don't own; review source and test locally.
3. **Bug bounty results.** Even a few valid medium/high findings show real-world skill. Write up disclosed ones
   (with program permission).
4. **Open-source contributions** to security tools (Semgrep rules, Sigma rules, Nuclei templates, garak probes,
   detections for SigmaHQ). Merged PRs to known projects are visible and verifiable.
5. **Blogging.** One solid post every 2–3 weeks. The best formats: "I tried to break X, here's what happened",
   deep explanations of a mechanism, and tool releases. Post on your own domain and cross-post.
6. **Conference talks.** Start local (OWASP chapter, BSides, meetups), then aim for larger venues (OWASP Global
   AppSec, fwd:cloudsec, DEF CON villages, Black Hat Arsenal for tools). A recorded talk is a durable asset.
7. **CTF results.** Team placements and write-ups. Especially valuable early, when you have no other track record.
8. **Community presence.** Answer questions thoughtfully (Discords, forums) and build a network. Many security
   hires come through referrals.

**A realistic public footprint by week 36:** 12+ blog posts, 3 capstone repos, 1 tool with users, 1–3 disclosed
bugs (CVE or bounty), 1 talk submitted or given, and an active GitHub. That puts you ahead of most applicants
for mid-level AppSec/ProdSec roles, and of many for AI security roles, where the field is new enough that
public work is the main differentiator.

---

## Milestone checklist (print this)

- [ ] M1 (wk 6): Part I labs green · Bandit complete · 3 posts
- [ ] M2 (wk 15): Part II labs green · ~150 WSA labs · Semgrep rules repo · (BSCP booked)
- [ ] M3 (wk 21): Part III labs green · flAWS 1+2 · CloudGoat ×5 · Capstone C 50%
- [ ] M4 (wk 25): Part IV labs green · Capstone C shipped
- [ ] M5 (wk 32): Part V labs green · AI CTFs · Capstone B launched
- [ ] M6 (wk 36): Module 26 labs · Capstone A shipped · 6 mock interviews · talk submitted · applications out
