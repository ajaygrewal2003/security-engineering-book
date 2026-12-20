# Resources

> Curated, not exhaustive. Prefer primary sources (specs, RFCs, papers, official docs) and practice over
> passive reading. Items marked ★ are the ones to do or read first if you're short on time. Links change, so
> search by title if one moves. Courses and platforms change their content and pricing often. Check current details.

## Contents
- [General (all modules)](#general-all-modules)
- [Part I: Foundations (01–05)](#part-i-foundations-0105)
- [Part II: Application security (06–12)](#part-ii-application-security-0612)
- [Part III: Cloud & infrastructure (13–15)](#part-iii-cloud--infrastructure-1315)
- [Part IV: Detection & response (16–18)](#part-iv-detection--response-1618)
- [Part V: AI & agent security (19–25)](#part-v-ai--agent-security-1925)
- [Part VI: Architecture & career (26–27)](#part-vi-architecture--career-2627)
- [Newsletters, podcasts, communities](#newsletters-podcasts-communities)
- [CTFs and practice ranges (master list)](#ctfs-and-practice-ranges-master-list)

---

## General (all modules)

**Books**
- ★ Ross Anderson, *Security Engineering* (3rd ed., 2020): the field's encyclopedia; earlier editions are free online.
- Google, *Building Secure and Reliable Systems* (O'Reilly, 2020): free online.
- Bruce Schneier, *Secrets and Lies*: the mindset.
- Michal Zalewski, *The Tangled Web* and *Silence on the Wire*.

**Standards & frameworks**
- OWASP Top 10 (Web), OWASP API Security Top 10, OWASP ASVS (verification standard), OWASP Cheat Sheet Series ★.
- MITRE ATT&CK (Enterprise, Cloud, Containers), MITRE CWE (and the CWE Top 25), MITRE CAPEC.
- NIST SP 800-53 (controls), NIST CSF 2.0, NIST SSDF (SP 800-218).

---

## Part I: Foundations (01–05)

### 01 Threat modeling
- ★ Adam Shostack, *Threat Modeling: Designing for Security* (2014) and *Threats: What Every Engineer Should Learn from Star Wars* (2023).
- The Threat Modeling Manifesto (threatmodelingmanifesto.org).
- OWASP Threat Dragon; Microsoft Threat Modeling Tool; pytm (threat models as code).
- Bruce Schneier, "Attack Trees" (Dr. Dobb's, 1999).
- LINDDUN (privacy threat modeling).

### 02 Networking
- ★ W. Richard Stevens, *TCP/IP Illustrated, Vol. 1* (2nd ed.).
- RFC 8446 (TLS 1.3) ★, RFC 9000 (QUIC), RFC 9110–9114 (HTTP semantics, HTTP/1.1, /2, /3), RFC 1034/1035 (DNS), RFC 9250 (DoQ).
- "The Illustrated TLS 1.3 Connection" (tls13.xargs.org): byte-by-byte.
- Wireshark User's Guide; *Practical Packet Analysis* (Chris Sanders).
- Nmap Network Scanning (Gordon Lyon), free online.

### 03 Linux & OS internals
- ★ Michael Kerrisk, *The Linux Programming Interface*.
- `man 7 namespaces`, `man 7 cgroups`, `man 7 capabilities`, `man 2 seccomp` (Kerrisk's man pages are excellent).
- GTFOBins (privesc via binaries); HackTricks Linux privilege escalation pages.
- ★ pwn.college (Linux Luminarium, program misuse).

### 04 Memory corruption
- ★ pwn.college (memory errors, ROP, heap).
- Aleph One, "Smashing the Stack for Fun and Profit" (Phrack 49, 1996): historical but foundational.
- Hovav Shacham, "The Geometry of Innocent Flesh on the Bone" (CCS 2007): ROP.
- how2heap (shellphish): heap exploitation techniques by glibc version.
- *Hacking: The Art of Exploitation* (Jon Erickson).
- LiveOverflow binary exploitation videos; Nightmare (guyinatuxedo's CTF course).
- Microsoft/Google memory-safety reports; CISA "The Case for Memory Safe Roadmaps".

### 05 Applied cryptography
- ★ Jean-Philippe Aumasson, *Serious Cryptography* (2nd ed., 2024).
- Dan Boneh and Victor Shoup, *A Graduate Course in Applied Cryptography* (free online).
- ★ CryptoHack (hands-on); Cryptopals challenges.
- Latacora, "Cryptographic Right Answers" (and its updates).
- RFC 5869 (HKDF), RFC 8439 (ChaCha20-Poly1305), RFC 9106 (Argon2), NIST SP 800-38D (GCM), NIST FIPS 203/204/205 (post-quantum).
- Google Tink and libsodium documentation (misuse-resistant APIs).

---

## Part II: Application security (06–12)

### 06 Web fundamentals
- ★ PortSwigger Web Security Academy (all topic pages: the free textbook of web security).
- MDN Web Docs: Same-origin policy, CORS, cookies, CSP.
- WHATWG HTML and Fetch standards (origin, CORS algorithm).
- RFC 6265bis (cookies), RFC 6454 (origin).
- *The Tangled Web* (Zalewski).

### 07 Injection
- ★ Web Security Academy: SQLi, OS command injection, SSTI, XXE, insecure deserialization.
- OWASP SQL Injection Prevention and Deserialization cheat sheets.
- James Kettle, "Server-Side Template Injection" (PortSwigger research, 2015).
- ysoserial (Java deserialization gadgets) and its write-ups; Python `pickle` docs (the warning box).
- sqlmap docs (to understand automation, not replace skill).

### 08 Client-side attacks
- ★ Web Security Academy: XSS, CSRF, clickjacking, DOM-based, prototype pollution.
- Google, "Trusted Types" and "Strict CSP" (web.dev); CSP Evaluator.
- Gareth Heyes, *JavaScript for Hackers*.
- Research on DOM clobbering and prototype pollution gadgets (PortSwigger, and academic papers on gadget discovery).

### 09 Authentication & authorization
- ★ RFC 6749 (OAuth 2.0), RFC 7636 (PKCE), RFC 9700 (OAuth 2.0 Security BCP), OAuth 2.1 draft, OpenID Connect Core.
- RFC 7519 (JWT), RFC 8725 (JWT BCP).
- WebAuthn Level 2/3 (W3C) and FIDO2 passkey guidance.
- OWASP Authentication, Session Management and Authorization cheat sheets.
- ★ "Zanzibar: Google's Consistent, Global Authorization System" (USENIX ATC 2019).
- *OAuth 2 in Action* (Richer and Sanso).

### 10 Server-side attacks
- ★ Web Security Academy: SSRF, path traversal, file upload, race conditions, request smuggling, web cache poisoning/deception.
- James Kettle's PortSwigger research ("HTTP Desync Attacks", "Smashing the State Machine" (races)).
- Orange Tsai, "A New Era of SSRF" (Black Hat 2017).
- AWS IMDSv2 documentation.

### 11 API & microservice security
- ★ OWASP API Security Top 10 (2023).
- crAPI, VAmPI, DVGA (Damn Vulnerable GraphQL Application).
- GraphQL security cheat sheet; gRPC authentication docs.
- *Hacking APIs* (Corey Ball).
- SPIFFE/SPIRE docs; Istio/Linkerd mTLS and authorization policy docs.

### 12 Secure SDLC & supply chain
- ★ SLSA specification (slsa.dev); Sigstore (cosign, Fulcio, Rekor) docs; in-toto.
- OpenSSF Scorecard; OpenSSF Secure Supply Chain Consumption Framework.
- NIST SSDF (SP 800-218); CISA Secure by Design.
- ★ Semgrep docs and rule-writing tutorial; CodeQL docs and "variant analysis" guides.
- Alex Birsan, "Dependency Confusion" (2021).
- GitHub Actions security hardening guide; "Keeping your GitHub Actions and workflows secure" (GitHub Security Lab series).
- OWASP SAMM; BSIMM reports.

---

## Part III: Cloud & infrastructure (13–15)

### 13 Cloud security
- ★ AWS IAM User Guide: "Policy evaluation logic" (read it until you can execute it in your head).
- ★ flAWS and flAWS 2 (Scott Piper); CloudGoat (Rhino Security Labs); Wiz cloud security CTFs.
- Rhino Security Labs, "AWS IAM Privilege Escalation Methods"; Pacu.
- *Hacking the Cloud* (hackingthe.cloud): technique encyclopedia.
- fwd:cloudsec conference talks (YouTube).
- Scott Piper's "AWS Security Maturity Roadmap".
- GCP and Azure security best-practice docs (IAM, organization policies).

### 14 Containers & Kubernetes
- ★ Kubernetes docs: Pod Security Standards, RBAC, NetworkPolicy, audit logging.
- *Container Security* (Liz Rice); *Hacking Kubernetes* (Andrew Martin and Michael Hausenblas).
- Kubernetes Goat; kube-bench (CIS benchmark); kube-hunter.
- gVisor and Firecracker design docs; NSA/CISA Kubernetes Hardening Guide.
- Microsoft's "Threat Matrix for Kubernetes".

### 15 Identity at scale
- ★ Google BeyondCorp papers (2014–2017); NIST SP 800-207 (Zero Trust Architecture).
- RFC 8693 (Token Exchange), RFC 8705 (mTLS-bound tokens), RFC 9449 (DPoP).
- SPIFFE standard; AWS/GCP/Azure workload identity federation docs.
- HashiCorp Vault docs (dynamic secrets, auth methods); cloud secrets managers' docs.
- Okta/Entra conditional access docs (as examples of policy-driven access).

---

## Part IV: Detection & response (16–18)

### 16 Detection engineering
- ★ Sigma specification and SigmaHQ rules repo; pySigma.
- Palantir, "Alerting and Detection Strategy Framework" (blog).
- SpecterOps blog (detection engineering, "Capability Abstraction").
- Florian Roth's and Jared Atkinson's writing on detection engineering.
- OCSF schema; Elastic Common Schema (ECS).
- ★ Stratus Red Team; Atomic Red Team (Red Canary).
- Red Canary Threat Detection Report (annual).

### 17 Incident response & forensics
- ★ NIST SP 800-61 (Incident Handling Guide; Rev. 3, 2025).
- *Intelligence-Driven Incident Response* (Roberts and Brown).
- *The Art of Memory Forensics* (Ligh et al.); Volatility docs.
- AWS Security Incident Response Guide; Invictus IR cloud IR resources.
- SANS DFIR posters and cheat sheets; CyberDefenders and Blue Team Labs Online.
- Public postmortems (vendor incident reports and government after-action reports) and the DFIR Report.

### 18 Offensive ops & red teaming
- *Red Team Development and Operations* (Joe Vest and James Tubberville).
- MITRE ATT&CK and the Center for Threat-Informed Defense's adversary emulation plans.
- HackTheBox Pro Labs; TryHackMe red team paths.
- SpecterOps blog (BloodHound, AD attacks); *The Hacker Playbook* series.
- Purple-team guides: "Purple Team Exercise Framework" (SCYTHE).

---

## Part V: AI & agent security (19–25)

### 19 ML/LLM fundamentals for security
- ★ Andrej Karpathy, "Neural Networks: Zero to Hero" and "Intro to Large Language Models" (video).
- Jay Alammar, "The Illustrated Transformer".
- Vaswani et al., "Attention Is All You Need" (2017).
- Lewis et al., "Retrieval-Augmented Generation for Knowledge-Intensive NLP Tasks" (2020).
- ★ Model Context Protocol specification (modelcontextprotocol.io), including the Authorization and Security Best Practices pages.
- Anthropic, "Building effective agents" (2024); OpenAI and Anthropic tool-use / function-calling docs.

### 20 Prompt injection
- ★ Greshake et al., "Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection" (2023).
- ★ Simon Willison's prompt injection series (simonwillison.net), including "The lethal trifecta" and "The Dual LLM pattern".
- Perez and Ribeiro, "Ignore Previous Prompt: Attack Techniques for Language Models" (2022).
- Zou et al., "Universal and Transferable Adversarial Attacks on Aligned Language Models" (GCG, 2023).
- Schulhoff et al., "Ignore This Title and HackAPrompt" (EMNLP 2023) and the HackAPrompt dataset.
- Wallace et al., "The Instruction Hierarchy" (2024).
- ★ Gandalf (Lakera); Prompt Airlines (Wiz); HackAPrompt challenges.

### 21 Agent & tool security
- ★ Debenedetti et al., "AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents" (2024).
- ★ Debenedetti et al., "Defeating Prompt Injections by Design" (CaMeL, 2025).
- Beurer-Kellner et al., "Design Patterns for Securing LLM Agents against Prompt Injections" (2025).
- OWASP Top 10 for LLM Applications (2025 edition) ★ and OWASP "Agentic AI: Threats and Mitigations".
- Invariant Labs research on MCP tool poisoning and "rug pulls"; Embrace The Red (Johann Rehberger) blog: many real-world agent/exfil bugs ★.
- Zhan et al., "InjecAgent" (2024).
- Damn Vulnerable LLM Agent; DVMCP-style vulnerable MCP labs.

### 22 Agent identity & authorization
- RFC 8693 (Token Exchange: `act` and `may_act` claims) ★; OAuth 2.1 draft; RFC 9396 (Rich Authorization Requests).
- MCP Authorization specification ★.
- IETF OAuth working group drafts on AI agents and delegation (track the current drafts).
- Macaroons (Birgisson et al., NDSS 2014) and Biscuit tokens (attenuable capabilities).
- AWS Cedar docs and the paper "Cedar: A New Language for Expressive, Fast, Safe, and Analyzable Authorization" (2024).
- Open Policy Agent docs.

### 23 Model supply chain & data
- ★ Hugging Face docs on pickle security and safetensors; picklescan / ModelScan.
- OpenSSF model signing (Sigstore-based) project.
- Carlini et al., "Poisoning Web-Scale Training Datasets is Practical" (2023).
- Gu et al., "BadNets" (2017); Hubinger et al., "Sleeper Agents" (2024).
- CycloneDX ML-BOM / SPDX AI profiles.
- RAND, "Securing AI Model Weights" (2024) ★ (for AI lab security).

### 24 Adversarial ML & privacy
- Goodfellow et al., "Explaining and Harnessing Adversarial Examples" (FGSM, 2014); Madry et al., "Towards Deep Learning Models Resistant to Adversarial Attacks" (PGD, 2017).
- Shokri et al., "Membership Inference Attacks against Machine Learning Models" (2017).
- Tramèr et al., "Stealing Machine Learning Models via Prediction APIs" (2016); Carlini et al., "Stealing Part of a Production Language Model" (2024).
- Carlini et al., "Extracting Training Data from Large Language Models" (2021).
- Dwork and Roth, *The Algorithmic Foundations of Differential Privacy* (free).
- NIST AI 100-2, "Adversarial Machine Learning: A Taxonomy and Terminology" ★.
- MITRE ATLAS ★; Adversarial Robustness Toolbox (IBM).

### 25 AI guardrails & runtime defense
- ★ NIST AI RMF 1.0 and the Generative AI Profile (NIST AI 600-1).
- garak (LLM vulnerability scanner), PyRIT (Microsoft), promptfoo (evals/red teaming), Inspect (UK AI Security Institute) ★.
- Llama Guard / Prompt Guard papers and model cards; NeMo Guardrails docs.
- OpenTelemetry GenAI semantic conventions (observability for LLM apps).
- Published system cards and model cards from major labs (read them for how evals and red-teaming are reported).
- ISO/IEC 42001 (AI management systems), as context for governance.

---

## Part VI: Architecture & career (26–27)

### 26 Security architecture at scale
- ★ *Building Secure and Reliable Systems* (Google), chapters on least privilege, design for understandability and safe libraries.
- Christoph Kern, "Securing the Tangled Web" (CACM 2014); Google's "Secure by Design at Google" (2024) ★.
- Netflix Tech Blog: paved road and AppSec posts.
- FIRST CVSS v4.0 spec, EPSS docs; CISA KEV catalog; CISA/SEI SSVC guide ★.
- RFC 9116 (security.txt); disclose.io; ISO/IEC 29147 and 30111.
- BSIMM reports; OWASP SAMM.
- Ryan McGeehan's writing on risk measurement and security program design ★.
- Phil Venables' blog on security leadership and programs.
- Mitchell et al., "Model Cards for Model Reporting" (2019).

### 27 Capstones
- MCP spec and SDKs; Stratus Red Team; Sigma/pySigma; Terraform AWS provider docs.
- Write-ups to emulate: Embrace The Red (agent exploit chains), Wiz Research and Datadog Security Labs (cloud), Trail of Bits blog (tooling and audits), Project Zero blog (depth and rigor).
- `appendix/startup-gaps.md` for problems worth building tools for.

### Career
- ★ `appendix/roadmap.md` and `appendix/interview-prep.md` (this book).
- tl;dr sec's career and "getting into security" posts; practitioners' public write-ups on moving from SWE to AppSec.
- Bug bounty: HackerOne Hacktivity; Pentester Land write-ups list; *Real-World Bug Hunting* (Peter Yaworski) ★.
- Conference CFPs: BSides (local), OWASP Global AppSec, fwd:cloudsec, DEF CON villages (AI Village, Cloud Village), Black Hat Arsenal.

---

## Newsletters, podcasts, communities

**Newsletters**
- ★ tl;dr sec (Clint Gibler): the best weekly digest for AppSec, cloud and AI security.
- Risky Business News (Catalin Cimpanu).
- Unsupervised Learning (Daniel Miessler).
- Simon Willison's newsletter and blog (LLMs and prompt injection).
- CloudSecList (Marco Lancini).
- Detection Engineering Weekly (Zack Allen).
- Import AI (Jack Clark) for AI developments generally.

**Podcasts**
- Risky Business; Darknet Diaries (stories); Cloud Security Podcast; Absolute AppSec; The Cyberwire Daily.

**Communities**
- OWASP local chapters and the OWASP Slack; BSides events; DEF CON groups.
- Cloud Security Forum Slack; detection engineering Discords/Slacks.
- AI Village (DEF CON) community; OWASP GenAI Security Project.
- Bug bounty platform forums/Discords.
- r/netsec (high-signal links), r/AskNetsec.

---

## CTFs and practice ranges (master list)

| Platform | Focus | Cost | Module(s) |
|---|---|---|---|
| ★ OverTheWire (Bandit, Natas, Narnia, ...) | Linux, web, binary basics | Free | 03, 04, 06 |
| ★ pwn.college | Linux, binary exploitation, kernel | Free | 03, 04 |
| CryptoHack, Cryptopals | Applied crypto | Free | 05 |
| ★ PortSwigger Web Security Academy | Web | Free | 06–11 |
| OWASP Juice Shop, crAPI, VAmPI, DVGA | Web/API (local) | Free | 06–11 |
| HackTheBox (Academy, Starting Point, labs, Pro Labs) | Offensive end to end | Freemium | 03, 10, 18 |
| TryHackMe | Guided offensive and defensive paths | Freemium | All |
| picoCTF; CTFtime.org (calendar of live CTFs) | Mixed | Free | All |
| ★ flAWS, flAWS 2 | AWS | Free | 13 |
| CloudGoat | AWS (deploy in your sandbox) | Free (cloud costs) | 13 |
| Wiz cloud CTFs (IAM, EKS challenges) | Cloud, K8s | Free | 13, 14 |
| Kubernetes Goat | K8s | Free | 14 |
| Blue Team Labs Online, CyberDefenders, LetsDefend | Investigation/detection | Freemium | 16, 17 |
| Splunk Boss of the SOC datasets | Detection, hunting | Free | 16 |
| Stratus Red Team, Atomic Red Team | Adversary emulation (your sandbox) | Free | 16, 18, 27 |
| ★ Gandalf (Lakera) | Prompt injection | Free | 20 |
| ★ Prompt Airlines (Wiz) | Injection against an agent-like app | Free | 20, 21 |
| HackAPrompt (competitions and dataset) | Prompt injection | Free | 20, 25 |
| AgentDojo, Damn Vulnerable LLM Agent, vulnerable MCP labs | Agent security (local) | Free | 21, 22 |
| DEF CON AI Village CTF / generative red-team events | AI red teaming | Free (event) | 20–25 |
| Crucible (Dreadnode) and other AI-security CTF platforms | Adversarial ML and LLM challenges | Freemium | 20, 24 |
| Bug bounty programs (HackerOne, Bugcrowd, Intigriti, YesWeHack) | Real targets, in scope | Free (pays you) | All |
