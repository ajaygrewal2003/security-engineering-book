# Module 12 cheat sheet: Secure SDLC and Supply Chain

> Plain-English notes for [Module 12](../modules/12-secure-sdlc-supply-chain/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every important idea, number, setting, command and lab lesson is here, explained simply.
>
> **Spoiler note:** the lab answers (part 4) are written out in full. Exploit code and attack payloads are not reproduced here; for hands-on steps, follow each lab's `SOLUTION.md` and `exploit/` folder (linked in part 4).

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [The software factory (README §1)](#31-the-software-factory-readme-1)
   - [Security across the SDLC (README §2)](#32-security-across-the-sdlc-readme-2)
   - [Secure code review (README §3)](#33-secure-code-review-readme-3)
   - [How SAST works (README §4)](#34-how-sast-works-readme-4)
   - [DAST, SCA, reachability and secrets scanning (README §5)](#35-dast-sca-reachability-and-secrets-scanning-readme-5)
   - [SBOM, VEX, SLSA, Sigstore and in-toto (README §6)](#36-sbom-vex-slsa-sigstore-and-in-toto-readme-6)
   - [Supply-chain attack classes (README §7)](#37-supply-chain-attack-classes-readme-7)
   - [CI/CD security (README §8)](#38-cicd-security-readme-8)
   - [Lockfiles and reproducible builds (README §9)](#39-lockfiles-and-reproducible-builds-readme-9)
   - [Ethics and legal note](#310-ethics-and-legal-note)
4. [Labs, with full answers](#4-labs-with-full-answers)
   - [Lab 12.1: Taint checker](#lab-121-taint-checker)
   - [Lab 12.2: GitHub Actions injection linter](#lab-122-github-actions-injection-linter)
   - [Lab 12.3: Dependency confusion](#lab-123-dependency-confusion)
   - [Project 12: pipeguard](#project-12-portfolio-pipeguard)
5. [Commands to remember](#5-commands-to-remember)
6. [Defense in depth](#6-defense-in-depth)
7. [Common mistakes](#7-common-mistakes)
8. [Interview questions, with short answers](#8-interview-questions-with-short-answers)
9. [If you remember nothing else](#9-if-you-remember-nothing-else)

---

## 1. What this module is about

Modules 06 to 11 were about bugs in **your** code. This module is about two other things:

- the **factory** that turns your code into running software (your build pipeline, or "CI"), and
- the **parts** your software is built from (libraries, base images, build tools, CI actions).

A modern service is about **5% code your team wrote and 95% other people's code**: dependencies, container base images, build tools, CI actions and cloud credentials. A pipeline puts it all together automatically on every push, and often a stranger can trigger that pipeline (by opening a pull request or an issue).

Attackers love this. One poisoned dependency or one injectable CI workflow reaches **thousands of victims at once**. Real examples covered in the module: SolarWinds, Codecov, xz-utils, tj-actions.

The module answers at two levels:

1. **Locally:** how to review code for security, how scanners (SAST, SCA, secret scanners) actually work inside, and how to write rules for them.
2. **Systemically:** how to make the build itself trustworthy and checkable: lockfiles, least-privilege CI, signed provenance, SBOMs, and a policy check at deploy time.

> **The one big idea:** **verify, don't trust the channel.** "We downloaded it over HTTPS from the official site" only proves the site served it. Tie trust to the **content** (hashes, signatures) and the **process** (provenance), and check it at the moment you use it. And treat every automation (every CI job) as a **privileged user**, because it is one.

**Before this module:** Module 01 (threat modeling), Module 07 (injection: the taint lab finds exactly those bugs), Module 05 (hashes and signatures). You need Python 3.10+ and `bash`. All three labs use only the Python standard library and need no network.

**Optional real tools** (to follow along): `semgrep`, `gitleaks`, `syft`, `grype`, `cosign` (see `00-setup`). Install them from their release pages and **verify the checksums** (practising what the module preaches).

**After this module you should be able to:**
- Say which security activity fits each phase of building software, and which ones give a small team the best return.
- Review a pull request for security with a repeatable method and checklist, and write findings developers act on.
- Explain how SAST works inside (trees, dataflow, taint tracking, sources, sinks, sanitizers) and build a small taint analyzer.
- Write Semgrep rules (simple pattern and taint mode) with tests, and compare Semgrep with CodeQL.
- Explain DAST, SCA, reachability analysis and secret scanning, and design layered secret protection (pre-commit, push protection, CI).
- Explain SBOMs (CycloneDX, SPDX), VEX, SLSA build levels, Sigstore (cosign, Fulcio, Rekor) and in-toto attestations, and design a "verify before deploy" pipeline.
- Exploit dependency confusion in a simulated package manager and fix it with registry pinning, lockfiles and integrity hashes.
- Detect GitHub Actions expression injection, `pull_request_target` misuse, over-powered tokens and unpinned actions with a linter you write.
- Analyze real supply-chain attacks (event-stream, SolarWinds, Codecov, ua-parser-js, xz-utils, tj-actions/changed-files) and name the control that would have stopped or contained each.

---

## 2. Key terms

| Term | Plain meaning |
|---|---|
| **SDLC** | Software Development Life Cycle: the phases of building software (requirements, design, code, test, release, deploy, operate). |
| **Supply chain** | Everything that goes into your running software that your team didn't write or doesn't directly control: libraries, tools, images, CI services, registries. |
| **CI / CD** | Continuous Integration / Continuous Delivery: the automated system that builds, tests and ships code on every push. The **pipeline**. |
| **Runner** | The computer that executes a CI job. **GitHub-hosted** runners are fresh virtual machines per job. **Self-hosted** runners are your own machines, often long-lived. |
| **Workflow** | A GitHub Actions YAML file in `.github/workflows/` that says what CI does and when (its **triggers**). |
| **Action** | A reusable step written by someone else, used with `uses: owner/name@ref`. Other people's code running in your CI. |
| **`GITHUB_TOKEN`** | A token GitHub creates automatically for every job, so it can talk to the GitHub API (read code, comment, push). Its powers come from the `permissions:` key. |
| **Secret** | A password, API key or token. In CI, stored in the platform and handed to jobs (`${{ secrets.NAME }}`). |
| **Shift left / shield right** | Find problems early, when they're cheap to fix / assume some will escape and make production resilient and observable. |
| **Paved road** | A safe-by-default library or framework that makes the secure way the easy way (e.g. a query API that's always parameterized). |
| **Bug bar** | A table that maps finding types to severity and a fix deadline (SLA), agreed before scanning starts. |
| **SLA** | Service Level Agreement; here, the deadline to fix a finding (e.g. critical in 7 days). |
| **PR** | Pull request: a proposed change, reviewed before it's merged. |
| **CODEOWNERS** | A GitHub file that says which people must review changes to which paths. |
| **SAST** | Static Application Security Testing: scanning **source code** without running it. |
| **DAST** | Dynamic Application Security Testing: attacking a **running** app from the outside. |
| **IAST / RASP** | Interactive testing / Runtime Application Self-Protection: an agent **inside** the running app watches data flow. |
| **SCA** | Software Composition Analysis: listing your dependencies and matching them against known-vulnerability databases. |
| **AST** | Abstract Syntax Tree: code parsed into a tree of its structure (a call, its function, its arguments), ignoring formatting. |
| **CFG** | Control-Flow Graph: a map of which statement can run after which (branches, loops). |
| **IR** | Intermediate Representation: a simplified internal form of the program that analyzers work on. |
| **Taint analysis** | Tracking untrusted ("tainted") data from where it enters to where it's dangerous. |
| **Source** | Where attacker data enters (e.g. `request.args`). |
| **Sink** | Where data is interpreted as code or used with power (e.g. the SQL text in `execute()`, a shell command). |
| **Sanitizer** | An operation that makes data safe **for one specific kind of sink** (e.g. `int()` for SQL). |
| **Propagator** | An operation that carries taint from input to output (string joining, f-strings, `.strip()`). |
| **False positive / false negative** | The tool reports a bug that isn't real / the tool misses a real bug. |
| **Sound / precise** | A sound analysis misses nothing (but cries wolf a lot). A precise one rarely cries wolf (but misses some). Practical tools pick precision. |
| **Intraprocedural / interprocedural** | Analysis that stays inside one function / follows data across function calls and files. |
| **Strong update** | When a variable is overwritten with a safe value, the analyzer forgets it was tainted. |
| **Metavariable** | In Semgrep, a placeholder like `$METHOD` that matches any name or expression. |
| **SARIF** | Static Analysis Results Interchange Format: the standard JSON format for scanner results, understood by GitHub code scanning and others. |
| **CVE** | Common Vulnerabilities and Exposures: an ID for a publicly known vulnerability (e.g. CVE-2024-3094). |
| **CWE** | Common Weakness Enumeration: a category of bug (e.g. CWE-89 SQL injection, CWE-78 OS command injection). |
| **KEV** | CISA's Known Exploited Vulnerabilities catalog: bugs attackers are **actually exploiting**. |
| **EPSS** | Exploit Prediction Scoring System: the probability a bug will be exploited in the next 30 days. |
| **Reachability** | Whether your code can actually run the vulnerable function inside a dependency. |
| **SBOM** | Software Bill of Materials: the ingredients list of an artifact (components, versions, hashes). |
| **purl** | Package URL: a standard ID for a package, e.g. `pkg:npm/left-pad@1.3.0`. |
| **CycloneDX / SPDX** | The two main SBOM formats (OWASP's / the Linux Foundation's). |
| **VEX** | Vulnerability Exploitability eXchange: a machine-readable "this CVE does / doesn't affect this product, and here's why". |
| **Artifact** | A built thing you ship: a container image, a package, a binary. |
| **Digest** | A hash that identifies exact content, e.g. `sha256:9f86d0…`. Can't be changed without changing the content. |
| **Tag** | A human name that **points** to content, e.g. `:v1.2` or `@v4`. Can be moved to point somewhere else. |
| **Provenance** | A record of how, where and from what source an artifact was built. |
| **Attestation** | A signed claim about an artifact (its provenance, its SBOM, its scan results). |
| **in-toto** | A standard envelope for attestations. |
| **DSSE** | Dead Simple Signing Envelope: the signature wrapper in-toto uses. |
| **SLSA** | Supply-chain Levels for Software Artifacts (say "salsa"): a ladder of build-integrity levels L0 to L3. |
| **Sigstore** | A free public signing system: **cosign** (the tool), **Fulcio** (issues short-lived certificates), **Rekor** (the public log). |
| **Transparency log** | A public, append-only log (built as a Merkle tree, a hash tree that makes tampering detectable). Anyone can check what was added. |
| **OIDC** | OpenID Connect: a way for one system to issue a signed identity token (a JWT) that another system trusts. |
| **STS** | Security Token Service: the cloud service that swaps a trusted token for short-lived cloud credentials. |
| **Admission controller** | A Kubernetes gatekeeper that checks every workload before it's allowed to run (e.g. "is this image signed by our CI?"). |
| **Registry** | A server that stores packages or images (npm, PyPI, a private Artifactory, ghcr.io). |
| **Scope** | An npm namespace like `@acme/`. Can be pinned to one registry. |
| **Manifest** | The file stating which dependencies you want (`package.json`, `pyproject.toml`), usually as version ranges. |
| **Lockfile** | The file recording the **exact** resolved version, source URL and hash of every dependency (`package-lock.json`). |
| **Integrity hash** | The hash stored in the lockfile (e.g. `sha512-…`) that the installed bytes must match. |
| **Frozen install** | An install mode that fails if anything differs from the lockfile (`npm ci`, `pip --require-hashes`). |
| **TOFU** | Trust On First Use: you trust whatever you got the first time. A lockfile is TOFU. |
| **Dependency confusion** | Tricking a package manager into installing a **public** package instead of your **internal** one with the same name. |
| **Typosquatting / combosquatting** | Publishing a package with a name that looks like a popular one (`reqeusts`) / that adds a word to it (`lodash-utils`). |
| **Slopsquatting** | Registering package names that AI coding assistants make up ("hallucinate"). |
| **Install script** | Code a package runs automatically when it's installed (npm `postinstall`, Python `setup.py`). |
| **Maintainer takeover** | An attacker becomes, or impersonates, a package's legitimate publisher. |
| **Trusted publishing** | Publishing to npm/PyPI with an OIDC identity from CI instead of a long-lived token. |
| **Cooldown** | Waiting a set time (days) before adopting a newly published version, since most malicious releases are caught within days. |
| **PPE** | Poisoned Pipeline Execution: getting your code to run inside someone else's CI pipeline. |
| **Expression injection** | Attacker text placed inside `${{ }}` in a workflow's `run:` script becomes shell code. |
| **Reproducible build** | Anyone building the same source the same way gets a **bit-for-bit identical** result. |
| **Hermetic build** | A build where every input is declared and fetched by digest, with no network during the build. |
| **IDOR** | Insecure Direct Object Reference: reading someone else's object by changing an ID, because ownership isn't checked (Module 09). |
| **TOCTOU** | Time-Of-Check to Time-Of-Use: a race where something changes between when you checked it and when you used it. |
| **Pre-commit hook** | A script that runs on the developer's laptop before each commit (e.g. a secret scanner). |
| **Push protection** | The git server (GitHub/GitLab) refusing a push that contains a known secret format. |
| **Entropy** | How random a string looks. Secret scanners flag high-entropy strings as possible keys. |

---

## 3. Topic by topic

### 3.1 The software factory (README §1)

**One-line idea:** your product is everything that can change what ends up running in production, not just the code you wrote.

**Analogy:** a restaurant. The food is only as safe as the farm, the delivery truck, the kitchen, the cooks and the waiter. Poison at any step reaches the customer.

**How it works.** Ask: *which parties can change what runs in production, and through which path?* Draw the factory left to right and mark every edge where something other than your reviewed source can inject bytes:

`developer laptop → source repo (git, PRs) → build (CI runner: checkout, install deps, build, test, sign, publish) → artifact store (registry) → deploy/runtime (Kubernetes, VM, serverless)`, with **dependencies** (npm, PyPI, actions, base images) feeding into the build.

| Edge | What goes wrong there | Real example | Control family |
|---|---|---|---|
| **A. developer → source** | Stolen laptop, malicious IDE extension, leaked secrets | Leaked AWS keys in a commit; malicious VS Code extensions | Secret scanning, pre-commit hooks, signed commits, hardware-backed SSO |
| **B. source integrity** | Malicious PR, compromised maintainer, force-push to `main` | xz-utils maintainer takeover; unreviewed push to `main` | Branch protection, required reviews, CODEOWNERS, two-person rule |
| **C. build integrity** | Poisoned pipeline, injectable workflow, CI secrets stolen, runner backdoored | SolarWinds (build-server implant); Ultralytics (CI injection) | Hardened, ephemeral, isolated builders; least-privilege CI; SLSA Build L3 |
| **D. dependencies** | Poisoned package or action | event-stream, ua-parser-js, dependency confusion, tj-actions | Lockfiles + hashes, pinning, scoped registries, SCA, cooldowns, review of new deps |
| **E. artifact integrity** | Tampered artifact, mutable tag overwritten | Codecov (modified script served from its storage bucket) | Signing (Sigstore), digests not tags, provenance attestations |
| **F. deploy** | Running an unverified image | Running whatever `:latest` points to today | Admission policy: verify signature + provenance + SBOM/vulnerability policy |

**Two ideas that run through the whole module:**
1. **Verify, don't trust the channel.** Codecov's site served a backdoored script over perfectly good TLS. HTTPS proves *who served it*, not *that it's the right content*. Bind integrity to content (hashes, signatures) and process (provenance), and check at the point of use.
2. **Every automation is a privileged principal** (a "principal" is anything that can act). A CI job that holds a deploy key and runs code from a PR title is effectively an **unauthenticated remote-code-execution endpoint into your cloud account**. Threat-model pipelines like production services, because they are production services.

> **Interview tip:** asked "how would you secure our supply chain?", don't list tools. Walk the diagram left to right, name the attacker at each edge, and pick the one or two best-value controls per edge.

---

### 3.2 Security across the SDLC (README §2)

**One-line idea:** do a small number of security things in **every** phase, and prefer the ones that remove whole bug classes.

**Analogy:** building a house. Checking the plans is cheap; fixing a crooked foundation after the roof is on is expensive. But you still install smoke alarms (detection) in case something slips through.

**"Shift left"** = find problems early, when they're cheap. **"Shield right"** = assume some escape; make production resilient and observable.

| Phase | Security activity | Output / gate | Cheap version for a small team |
|---|---|---|---|
| Requirements | Abuse cases, data classification, compliance needs | Security requirements per feature | A "security questions" section in the design template |
| Design | Threat modeling (Module 01), architecture review | DFD + threats + mitigations, sign-off | A **45-minute** STRIDE session for anything crossing a trust boundary |
| Implement | Paved roads, secure code review, IDE linting | Merged code that passed review | Semgrep in pre-commit and CI, a review checklist |
| Verify | SAST, SCA, secret scanning, DAST, fuzzing, pen tests | Findings with SLAs; block only on high-confidence rules | Diff-aware scanners posting PR comments |
| Release | Signed artifacts, provenance, SBOM, release approval | Signed image + attestation in the registry | `cosign sign` keyless in CI + SBOM upload |
| Deploy | Admission policy, IaC (infrastructure-as-code) scanning, environment protection | Only verified artifacts run | Kyverno / Gatekeeper / Binary Authorization: "must be signed by our CI" |
| Operate | Monitoring, detection (Module 16), vuln management, incident response (Module 17), bug bounty | Patched within SLA; incidents learned from | Dependabot/Renovate + a weekly triage rotation |

**What actually moves the needle**, best return first:
1. **Paved roads.** A framework whose default query API is parameterized, whose templates auto-escape, and whose HTTP client blocks internal addresses removes whole bug classes for every team at once. **Scanners only find instances; paved roads remove classes** (Module 26).
2. **Dependency hygiene.** Lockfiles, automated update PRs, a policy on adding new dependencies.
3. **CI least privilege.** Read-only tokens, OIDC, pinned actions, no secrets on untrusted triggers.
4. **Targeted review** of security-sensitive changes (auth, crypto, deserialization, file paths, new endpoints), routed by CODEOWNERS to people who know what to look for.
5. **Scanners tuned for precision.** A noisy scanner trains engineers to click "dismiss".

> **In production:** agree a **bug bar** with engineering leadership *before* the first scan, e.g. **critical: fix in 7 days, high: 30 days**, and so on. Without it, every finding becomes a negotiation.

---

### 3.3 Secure code review (README §3)

**One-line idea:** tools find patterns; humans find **logic** bugs (missing authorization, races, business rules bypassed by calling endpoints in a different order). No scanner knows what your code is *supposed* to do.

**Analogy:** a spell-checker vs. an editor. The spell-checker catches typos; only the editor notices the argument doesn't make sense.

#### How to review a PR for security (§3.1)

Ten steps, in order:
1. **Context.** What does the change do? Which service, which data, who calls it? Read the description, ticket and design doc; run it if you can.
2. **Attack surface.** New or changed entry points: routes, handlers, message consumers, CLI flags, cron jobs, webhooks, deserializers, file uploads, CI workflow triggers.
3. **Trust boundary.** For each entry point: who can reach it (anonymous? a tenant's user? internal only?) and what identity does the code act as afterwards?
4. **Sources → sinks.** Follow each untrusted input to where it's interpreted: SQL, shell, template, file path, URL fetch, redirect, HTML, log, `eval`, deserialize (Modules 07 to 10).
5. **AuthN/AuthZ.** Is every object access checked against the **caller** (IDOR)? On every path, including error paths, bulk endpoints and GraphQL resolvers (Module 09)?
6. **State and time.** Races (check-then-use), idempotency, replay, retries, partial failure.
7. **Secrets/crypto.** New secrets? Where stored? Crypto choices (Module 05), randomness.
8. **Dependencies/CI.** New packages (who maintains it? install scripts? is it even needed?), workflow edits.
9. **Failure and logs.** Fails closed? Do errors leak internals? Are security events logged, without secrets or personal data?
10. **Write it up.** Each finding = impact + exploit sketch + exact fix + a test. Separate **blockers** from **nits**.

**Key rule:** work **from the entry points inward**, not top to bottom through the diff. The diff shows what changed; the bug is often in what the change *interacts with*, such as an existing helper the new endpoint calls **without** the auth decorator every other endpoint uses.

#### The checklist (§3.2)

| Area | Questions to ask |
|---|---|
| Input handling | Is every external input validated (type, length, range, allowlist) at the boundary? Parsed once, with a strict parser? |
| Injection | Any SQL/shell/template/LDAP/XPath/regex built from strings? Any `shell=True`, `eval`, `pickle`, `yaml.load`, `innerHTML`, `dangerouslySetInnerHTML`, `\|safe`? |
| Authorization | Does each handler check the caller may act on **this** object? Server-side, deny-by-default, in one place? Mass assignment of `role`, `owner_id`, `is_admin`? |
| Authentication | Session/JWT validation (alg, aud, exp, issuer)? Password reset, MFA and login rate-limited? Constant-time comparison for secrets? |
| Files and URLs | Paths normalized and confined? Uploads type-checked, renamed, stored outside the web root? Outbound fetches guarded against SSRF (Module 10)? |
| Data exposure | Whole ORM objects returned? Secrets/personal data in logs, errors, analytics, URLs? Caching keyed per user? |
| Crypto and secrets | No hard-coded secrets; KMS/secret manager used; modern primitives; `secrets`/CSPRNG for tokens; TLS verification left on |
| Concurrency | Check-then-act on balances, quotas, coupons; idempotency keys on payments; TOCTOU on files |
| Error handling | Fails closed (an exception in the auth check means **deny**)? No stack traces to clients? |
| Dependencies | New dependency justified, maintained, licence OK, no install scripts, pinned in the lockfile? |
| CI/IaC | Workflow triggers, `permissions:`, secrets exposure, `${{ }}` inside `run:`; IaC public buckets, `0.0.0.0/0`, wildcard IAM |
| Tests | Is there a test for the **negative** case ("user B can't read user A's invoice")? |

#### Example: one diff, three findings (§3.3)

A PR adds `GET /api/invoices/<invoice_id>/export`. It loads the invoice by ID, takes a `format` query parameter, builds a `/tmp/exports/<id>.<format>` path, runs a render command through a shell with `shell=True`, and sends the file back.

| # | Severity | Bug | How it breaks | Fix |
|---|---|---|---|---|
| 1 | **Blocker** | **IDOR** | Any logged-in user changes the ID and exports **any tenant's** invoice. | Look up by ID **and** `org_id=current_user.org_id`, return 404 otherwise; add a test where user B asks for user A's invoice and gets 404. |
| 2 | **Blocker** | **Command injection** | `format` is pasted into a shell command, so shell characters in it (like `;` followed by another command) run as commands. | Map `format` through a fixed dict (`{"pdf": "pdf", "csv": "csv"}`) and call the program with an **argument list, no shell**, with `--` before the ID. |
| 3 | Should fix | Predictable shared `/tmp` path | Another request or local user can race or pre-create the file. | `tempfile.NamedTemporaryFile(dir=EXPORT_DIR, delete=False)`, delete it after sending. |

A good review comment is **specific, shows impact, and gives the fix**.

> **Pitfall:** reviewing only the lines in the diff. Bug 1 exists because this endpoint *doesn't* call `authorize_invoice()`, which every other invoice endpoint calls. You only see that by grepping for how **sibling endpoints** do it.

> **Interview tip:** describe the method (entry points → trust boundaries → sources/sinks → authz → state → secrets → deps), then how you **scale** it: CODEOWNERS for sensitive paths, a checklist in the PR template, SAST for pattern bugs, so humans spend their time on logic and authorization.

---

### 3.4 How SAST works (README §4)

**One-line idea:** a SAST tool turns code into a tree, follows untrusted data through it, and reports when that data reaches a dangerous place without being made safe.

**Analogy:** tracking a dye. Put red dye in the water where strangers pour it in, follow the pipes, and raise an alarm if red water reaches the drinking tap without passing through a filter made for that tap.

#### From text to a tree (§4.1)

A SAST engine never "reads" code as text. It:
1. **Parses** code into an **AST** (abstract syntax tree).
2. Usually **lowers** it to an intermediate representation with a **control-flow graph** (CFG), sometimes plus a call graph and type information.
3. Matches **rules** against those structures.

Example: `sql = "SELECT * FROM t WHERE a = '" + term + "'"` then `db.execute(sql)` becomes:
- an `Assign` to `sql` whose value is a `BinOp` (two `+` joins) of a constant, the name `term`, and another constant;
- an `Expr` holding a `Call` whose function is the `Attribute` `db.execute` and whose first argument is the name `sql`.

**Why `grep "execute("` isn't SAST:**
- It can't tell `execute(sql)` with a tainted `sql` from `execute("SELECT 1")`.
- It can't see through `q = sql; execute(q)`.
- It's confused by comments, strings and line breaks.

Matching on trees removes formatting noise; **dataflow** adds *meaning*.

#### Dataflow and taint tracking (§4.2)

**The one question taint analysis answers:** *can data from an untrusted **source** reach a dangerous **sink** without passing through a **sanitizer**?*

Three paths from the same input, `request.args["q"]` → `term`:
1. `term` → joined into a string → `sql` → copied to `q` → `db.execute(q)`: **finding**.
2. `int(term)` → `n` → `db.execute(f"..{n}")`: **safe** (sanitized; an integer can't carry SQL).
3. `db.execute("... = ?", (term,))`: **safe** (`term` is in the parameters, not in a sink position).

| Concept | Meaning | Examples |
|---|---|---|
| **Source** | Where attacker data enters | `request.args`, `request.body`, headers, `input()`, `sys.argv`, message-queue payloads, **DB reads** (for second-order bugs) |
| **Sink** | Where data is interpreted as code or used with authority | `cursor.execute(arg0)`, `os.system`, `subprocess(..., shell=True)`, `eval`, `render_template_string`, `open(path)`, `requests.get(url)`, `redirect(url)` |
| **Sanitizer** | Makes data safe **for a specific sink** | `int()`, allowlist lookup, `shlex.quote` (shell only), `html.escape` (HTML only), `os.path.realpath` + prefix check (paths only) |
| **Propagator** | Moves taint from input to output | string concat, f-strings, `.format`, `.strip()`, putting it in a list/dict, `json.loads` |

**Trade-offs every engine makes:**
- **Intraprocedural vs interprocedural.** Following taint through function calls (and across files) finds bugs separated by layers, but costs time and precision. Engines use **function summaries** ("parameter 1 flows to the return value").
- **Flow-sensitive or not.** Does `x = input(); x = "safe"; sink(x)` give a finding? A flow-sensitive engine with **strong updates** says no.
- **Path sensitivity.** Does `if x in ALLOWED: sink(x)` count as sanitized? Few engines model guards well, so they ask you to declare them.
- **Soundness vs precision.** A sound analysis misses nothing but drowns you in false positives. Practical tools are **deliberately unsound** so people actually read the results.
- **Sanitizers are sink-specific.** `html.escape` doesn't make a value safe for SQL. `shlex.quote` doesn't make it safe as a program **option**: a value like `--output=/etc/x` survives quoting and is still read as an option. A good rule pack models sanitizers per sink type.

Lab 12.1 builds a roughly 300-line (315 lines) taint analyzer with exactly these mechanics. It finds the 5 planted bugs and reports 0 on the patched code.

#### Semgrep vs CodeQL (§4.3)

| | **Semgrep** | **CodeQL** |
|---|---|---|
| Model | Patterns that look like code, matched on a generic AST; taint mode on top | Extracts a **database** of the program (AST, CFG, dataflow, types); you query it in **QL**, a Datalog-like language |
| Build needed? | **No.** Works on source, even code that doesn't compile | **Yes** for compiled languages (it watches the compiler); no for interpreted ones |
| Writing a rule | **Minutes.** YAML any developer can read | **Hours to days.** Powerful, but a real language to learn |
| Dataflow depth | Intraprocedural taint in the free engine; cross-function and cross-file in the commercial engine | Global (interprocedural, cross-file) dataflow, with modelled libraries |
| Speed | Seconds to minutes; good for pre-commit and PR diffs | Minutes to an hour; usually on PRs + nightly |
| Best for | Org-specific rules ("never call our `legacy_query()`"), banning APIs, fast feedback, enforcing paved roads | Deep variant analysis ("every path from any HTTP handler to any SQL sink across the monorepo") |
| Licence | Free engine (LGPL) + commercial rules/engine | Free for open-source repos and research; GitHub Advanced Security for private code |

**Use both where you can:** Semgrep for fast, cheap, custom guardrails; CodeQL (or another deep engine) for broad vulnerability-class coverage.

#### Writing Semgrep rules (§4.4)

A rule is a few lines of YAML: an `id`, `languages`, `severity`, a `message`, and a pattern.

**1. Pattern rule (ban an API):** `requests.$METHOD(..., verify=False, ...)` flags any `requests` call with TLS checking switched off.
- `$METHOD` is a **metavariable**: matches any name (`get`, `post`…).
- `...` matches any sequence of arguments.
- Because it matches the tree, it also catches the call split across lines with odd spacing, and `from requests import get; get(url, verify=False)`, because Semgrep resolves imports.

**2. Narrowing a rule:**
- `pattern-not`: exclude the safe form (e.g. `shell=True` with a **constant string** command is fine).
- `pattern-inside`: only match inside some context.
- `metavariable-regex`: the metavariable must match a regex.
- `paths: exclude: ["tests/", "*_test.py"]`: scope a rule to some paths.

**3. Taint-mode rule** (`mode: taint`), the same model as Lab 12.1's analyzer:
- `pattern-sources`: `flask.request.$ATTR`, `input(...)`.
- `pattern-sanitizers`: `int(...)`.
- `pattern-sinks`: `$CUR.$SINK($QUERY, ...)` where `$SINK` matches `^(execute|executemany|executescript)$`, plus **`focus-metavariable: $QUERY`**, which says only the **first argument** (the SQL text) is a sink; the parameters tuple is not.
- Result: string-joined `LIKE '%" + term + "%'` is flagged; `LIKE ?` with the value in the tuple is not.

**Test your rules like code.** Put a fixture file next to the rule with comments `# ruleid: <id>` above lines that must match and `# ok: <id>` above lines that must not, then run `semgrep --test`.

> **Pitfall:** writing a rule against the one bug you just found, without the safe variants your codebase actually uses. Run every new rule over the **whole repo** before enabling it. If it fires 200 times and 190 are false positives, add sanitizers or `pattern-not` clauses until it's precise.

#### SAST in production (§4.5)

- **Diff-aware, in the PR.** Report only findings the change introduced, as inline comments with the dataflow trace. Full-repo findings go to a backlog with SLAs, not into the PR.
- **Block only on high-confidence rules.** Everything else is advisory. Measure each rule's true-positive rate from triage, and **retire rules that stay below about 50%**.
- **Model your own sanitizers** (`company_lib.safe_sql()`, `validate_tenant()`) instead of suppressing findings one by one.
- **Suppressions need a reason** (e.g. `# nosemgrep: python-sqli-taint -- value comes from SORT_COLUMNS allowlist`), and suppressions are reviewed too.
- **Output SARIF** so results land in GitHub code scanning, GitLab or DefectDojo with deduplication.

**What SAST doesn't cover:** business logic, authorization, configuration and runtime behaviour. **How to detect the bugs it misses:** code review, DAST, and runtime signals (Module 07 detections).

---

### 3.5 DAST, SCA, reachability and secrets scanning (README §5)

#### DAST (§5.1)

**One-line idea:** attack the **running** app from outside and watch what happens.

**Analogy:** SAST reads the blueprints; DAST rattles the doors of the finished building.

**How it works:** crawl the app, fuzz parameters, check headers and TLS, replay logged-in flows. Tools: **OWASP ZAP, Burp Suite, Nuclei** templates.

**Strengths:** sees the **deployed** behaviour (config, WAF, framework defaults) that SAST can't.
**Weaknesses:** only tests what it can reach; struggles with login and multi-step flows; can't point to a line of code.

| | SAST | DAST | IAST / RASP |
|---|---|---|---|
| Needs | Source | Running app | Agent inside the running app |
| Finds | Code patterns, taint flows | Exploitable behaviour, misconfig | Taint observed at runtime |
| Misses | Config, runtime behaviour | Unreached code, logic bugs | Code paths tests don't exercise |
| False positives | Medium-high | Low (it saw it happen) | Low |

> **In production:** run DAST against **staging** seeded with test accounts for **each role**, from CI after deploy, with an **authenticated** scan profile. Unauthenticated DAST of a modern single-page app mostly tests the login page.

#### SCA and reachability analysis (§5.2)

**One-line idea:** list your dependencies, match them against vulnerability databases, then ask which matches actually matter.

**Analogy:** a food-recall list. Having a recalled brand of flour in your pantry matters much less if you never bake with it.

**How SCA works:** it inventories dependencies from lockfiles, manifests, or binaries and images, and matches them against **OSV**, the **GitHub Advisory Database**, and **NVD**. Tools: Dependabot, Renovate + OSV-Scanner, Grype, Trivy, Snyk.

**The problem is volume.** A medium service has hundreds of transitive dependencies (dependencies of dependencies) and dozens of open CVEs; most don't matter.

**Reachability analysis** asks: *can your code actually run the vulnerable function?* README example: your app calls only `yaml.safe_load`. The advisory for PyYAML 5.3 is about `full_load` (remote code execution). `full_load` is never reached. Verdict: **present, not reachable → lower priority** (still upgrade, but no fire drill).

Levels of reachability, weakest evidence to strongest:
1. **Package present** in the lockfile (what most SCA tools report by default).
2. **Package imported** by your code.
3. **Vulnerable function reachable** in the static call graph (Go's `govulncheck` does this well, using symbol-level advisories).
4. **Vulnerable function executed** at runtime (seen by an agent or code coverage).

**Prioritize** by combining reachability with **exploit likelihood** (CISA **KEV**, **EPSS** score) and **exposure** (internet-facing?):
- A reachable, KEV-listed bug in an internet-facing service = **fire drill**.
- An unreachable medium in a batch job = waits for the next Renovate PR.

> **Pitfall:** treating "not reachable" as "not vulnerable". Static call graphs miss reflection, dynamic dispatch, deserialization gadgets and plugin loading. Use reachability to **order** the work, not to close tickets. Record your reasoning as a **VEX** statement (§3.6).

#### Secrets scanning and pre-commit hooks (§5.3)

**One-line idea:** catch credentials before they get into git, because once pushed they can never be truly removed.

**Why it matters:** once pushed, assume a secret is cloned, mirrored and scraped. **Bots scrape public GitHub for AWS keys within minutes.**

**How scanners work:**
- **Regexes for known formats:** AWS key IDs `AKIA[0-9A-Z]{16}`, GitHub tokens `ghp_[A-Za-z0-9]{36}`, Slack `xox[baprs]-...`, PEM private-key headers.
- **Entropy checks** for random-looking strings.
- **Verification** (better tools): ask the provider whether the key is live.

Tools: **gitleaks, TruffleHog, GitHub secret scanning and push protection, detect-secrets.**

**Layer them, because each catches what the one before missed:**

| Layer | Where | Strength | Weakness |
|---|---|---|---|
| 1. Pre-commit hook | Developer laptop | Fast; stops it before it exists in history | Easily bypassed (`git commit --no-verify`) |
| 2. Push protection | Git server (GitHub/GitLab) | Rejects pushes containing known token types | Only known formats |
| 3. CI scan of the diff | Pipeline | Blocks the merge | Secret is already pushed to a branch |
| 4. Full-history scan + provider partner programs | After the fact | Finds old leaks; providers auto-revoke leaked tokens | Damage may already be done |

The README's `.pre-commit-config.yaml` example runs **gitleaks** (`rev: v8.21.2`) and **semgrep** (`rev: v1.95.0`, with `--config p/secrets --config .semgrep/ --error`). **Pin hooks by commit SHA too**: they are code that runs on every laptop. `pre-commit autoupdate --freeze` writes the SHAs for you.

**When a secret leaks: rotate first, then clean.**
1. **Revoke and reissue** the credential.
2. **Check its usage logs** for abuse since the commit time.
3. *Then*, optionally, rewrite history (`git filter-repo`).

Rewriting history alone does **nothing**: forks, clones, CI caches and the platform's own caches still have it.

**Structural fix:** have fewer long-lived secrets at all: OIDC federation for CI (§3.8), workload identity in the cloud (Module 15), short-lived credentials everywhere.

---

### 3.6 SBOM, VEX, SLSA, Sigstore and in-toto (README §6)

These answer **four different questions**, and people mix them up:

| Thing | Question it answers | Analogy |
|---|---|---|
| **SBOM** | **What** is in this artifact? | The ingredients label |
| **VEX** | Does CVE-X actually **affect** it? | "Contains peanuts, but only in the sealed sauce packet you never open" |
| **SLSA / in-toto** | **How and where** was it built, from **what** source? | The factory inspection certificate |
| **Sigstore** | **Who** signed it, and can I check without managing keys? | A tamper-evident seal with a public register of every seal ever made |

#### SBOM: CycloneDX and SPDX (§6.1)

**One-line idea:** an ingredients list for software: components, ideally with **purls**, versions, hashes, licences and the dependency graph.

| | **CycloneDX** | **SPDX** |
|---|---|---|
| Steward | OWASP (also standardized as **ECMA-424**) | Linux Foundation (**ISO/IEC 5962:2021**) |
| Origin and focus | Security: vulnerabilities, VEX, services, ML models (ML-BOM) | Licence compliance; broad package/file metadata; **SPDX 3.0** adds security profiles |
| Formats | JSON, XML, Protobuf | JSON, YAML, RDF, tag-value |

The README's sample CycloneDX (`specVersion` 1.6) describes the application `acme-checkout` 3.1.0 with one component, `left-pad` 1.3.0, purl `pkg:npm/left-pad@1.3.0`, and a SHA-512 hash.

**How to do it right:** generate SBOMs **at build time, from the lockfile and the built image** (`syft`, `cdxgen`, `trivy sbom`), not by scanning a repo later. **Attach** them to the artifact as an attestation, so they travel with the image digest.

**The payoff** is the next Log4Shell: "which of our 400 services ship `log4j-core` 2.0 to 2.14?" becomes a **query** instead of a three-week fire drill.

> **Pitfall:** an SBOM is a **claim** by whoever made it, and only as complete as the tool's view. Commonly missing: vendored (copied-in) code, statically linked C libraries, and things installed with `curl | sh` in a Dockerfile. An unsigned SBOM from a supplier is a starting point, not evidence.

#### VEX (§6.2)

**One-line idea:** a machine-readable statement that a product **is or is not** affected by a specific vulnerability, and why.

It lets a supplier say "our image contains `libfoo` 1.2 with CVE-X, but the vulnerable function is never called", and lets your scanner **suppress** that finding automatically, with an auditable reason.

- **Statuses:** `not_affected`, `affected`, `fixed`, `under_investigation`.
- A `not_affected` must give a **justification**, one of: `component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary`, `inline_mitigations_already_exist`.
- **Formats:** OpenVEX, CycloneDX VEX, CSAF VEX.

The README's OpenVEX example (context `https://openvex.dev/ns/v0.2.0`) marks a CVE `not_affected` for the image `pkg:oci/checkout@sha256:…` with justification `vulnerable_code_not_in_execute_path` and an impact statement pointing to the evidence ("only `yaml.safe_load` is used", ticket SEC-1423). Note it names the product **by digest**.

#### SLSA build levels (§6.3)

**One-line idea:** a ladder of build-integrity requirements, from OpenSSF. **Version 1.0** defines a **Build track** (a Source track was added in later revisions).

| Level | Requirement | What it stops |
|---|---|---|
| **Build L0** | Nothing | Nothing |
| **Build L1** | **Provenance exists**: the build produces a document saying how it was built (builder, source, entry point) | Mistakes; gives you an inventory. **Easily forged.** |
| **Build L2** | A **hosted build platform** generates and **signs** the provenance | Tampering **after** the build; laptop builds pretending to be CI |
| **Build L3** | **Hardened builder**: builds are isolated from each other, and signing material is out of reach of user-defined build steps, so provenance is **unforgeable even by the build's own steps** | Compromised build steps forging provenance; cross-build contamination (cache poisoning, persistent runners) |

**What SLSA provenance does NOT tell you:** whether the **source** was good (xz-utils' malicious code came from the maintainer), or whether your **dependencies** were good. It answers "was this artifact built by **that** trusted builder from **that** commit?", which is exactly what SolarWinds' customers couldn't answer.

**On GitHub:** `actions/attest-build-provenance`, or the `slsa-framework/slsa-github-generator` reusable workflows. The reusable workflows run in a separate job the caller can't tamper with, so they're designed to meet **Build L3**.

#### Sigstore: cosign, Fulcio, Rekor (§6.4)

**One-line idea:** replace the long-lived signing key with an **identity**, and log **every signature publicly**.

**Why:** classic code signing fails on key management: long-lived private keys get leaked, lost or never rotated, and nobody checks signatures anyway.

**Analogy:** instead of owning a permanent rubber stamp (which can be stolen), you show your ID at a desk, get a stamp that dissolves in 10 minutes, use it once, and the desk writes every use in a public ledger.

**Signing (in a CI job), step by step:**
1. The job generates a **temporary key pair**.
2. It gets an **OIDC token from GitHub** describing who it is (e.g. `sub=repo:acme/shop:ref:refs/heads/main`, plus workflow, commit SHA…).
3. **Fulcio** (the certificate authority) checks the token and issues a **~10-minute X.509 certificate** binding the public key to that identity (the identity goes in the certificate's SAN/extensions).
4. The job **signs the artifact digest**.
5. It uploads {signature, certificate, digest} to **Rekor**.
6. Rekor appends it to its Merkle tree and returns an **inclusion proof** and a **signed timestamp (SET)**.
7. The job **throws the private key away**.

**Verifying (at deploy time)** with `cosign verify <image>@sha256:… --certificate-identity… --certificate-oidc-issuer https://token.actions.githubusercontent.com`. It checks:
- the certificate chains to Fulcio's root;
- the signature is valid;
- a Rekor entry exists, and its timestamp falls inside the certificate's 10-minute validity;
- the **identity matches your policy** (e.g. exactly `https://github.com/acme/shop/.github/workflows/release.yml@refs/heads/main`).

> **Note on the regex:** the README's example uses `--certificate-identity-regexp` with the dots escaped (`\.github`, `release\.yml`). In a regex an unescaped `.` matches **any** character, so always escape them, or use the exact `--certificate-identity` flag instead.

**What you now trust:** the OIDC provider (GitHub's token issuer), Fulcio's CA, and the transparency log. The log also lets anyone (you included) **monitor** for unexpected signatures made with your identity.

The same machinery backs **npm provenance** (`npm publish --provenance`, `npm audit signatures`), **PyPI attestations (PEP 740)** and Kubernetes release signing.

> **Pitfall:** `cosign verify` **without** `--certificate-identity` proves only that *someone* with *some* OIDC identity signed it, which includes any attacker with a GitHub account. **The identity policy IS the security.**

#### in-toto attestations (§6.5)

**One-line idea:** one standard envelope for every kind of signed claim about an artifact.

An **attestation** is a **DSSE-signed Statement** with three parts:
- **subject**: the artifact digests it's about (e.g. `ghcr.io/acme/shop` with its `sha256`);
- **`predicateType`**: what kind of claim (e.g. `https://slsa.dev/provenance/v1`);
- **predicate**: the claim itself.

SLSA provenance, SBOMs, vulnerability scan results and test results are all just different predicate types.

The README's SLSA provenance example records: the build type (GitHub Actions workflow), the **external parameters** (repository `acme/shop`, ref `refs/heads/main`, workflow path `.github/workflows/release.yml`), the **resolved dependencies** (the git commit), and the **builder ID** (`https://github.com/actions/runner/github-hosted`).

#### Putting it together: verify before deploy (§6.6)

1. **Build job** produces `image@sha256:X`.
2. It **signs** it with cosign (keyless) and **attests** SLSA provenance, a CycloneDX SBOM and scan results, all stored in the registry next to X.
3. At **deploy**, an **admission controller** (Kyverno, Sigstore policy-controller, or GCP Binary Authorization) checks:
   - signed by identity `release.yml@refs/heads/main` in `acme/shop`;
   - provenance: builder = GitHub-hosted, source repo = `acme/shop`, branch = `main`;
   - SBOM present; no KEV-listed critical vulnerabilities without a VEX `not_affected`.
4. **Otherwise: reject, and alert.**

**Deploy by digest, never by tag.** A tag is a mutable pointer. Verifying `:v1.2` and then pulling `:v1.2` again is a **TOCTOU race**: the tag could have moved in between.

---

### 3.7 Supply-chain attack classes (README §7)

The attacker's goal is to **get code into your build**. Two routes:

| Route | Classes |
|---|---|
| **Publish something new** | Dependency confusion (internal names); typosquatting / combosquatting (`reqeusts`, `crossenv`, `jeIlyfish`) |
| **Change something you already trust** | Maintainer takeover / social engineering (event-stream, ua-parser-js, xz); build/infra compromise (SolarWinds, Codecov); CI/CD injection (tj-actions, Ultralytics, Nx "s1ngularity") |
| **Delivery mechanism used by all of the above** | Malicious install scripts |

#### Dependency confusion (§7.1)

**One-line idea:** your build can fetch from both a private and a public registry, and for some names it lets the **public** one win.

**Analogy:** your office orders "Acme stationery" from two suppliers and always takes the one with the newest catalogue number. A stranger prints a fake "Acme" catalogue with a bigger number.

**How it breaks, step by step:**
1. Your build can see two registries. Either it **merges** results and picks the highest version (`pip --extra-index-url`, misconfigured "virtual" repositories), or the internal registry isn't configured on **every** machine that builds.
2. The attacker learns an **internal package name**: from a leaked `package.json`, JavaScript source maps, error messages, or a public Dockerfile.
3. They publish that name on the **public** registry with a version **inside your range** and higher than your internal one.
4. Your next install picks the attacker's package, and its install script runs on a laptop or CI runner.

**Real cases:** in **2021, Alex Birsan** ran code inside **Apple, Microsoft, PayPal, Shopify** and dozens more this way. In **December 2022**, **PyTorch** nightly builds pulled a malicious `torchtriton` from PyPI the same way.

**The fix and why it works:** every name must have **exactly one** authoritative source.
- **pip:** use a single `--index-url` pointing at **your proxy**, which serves internal names **only** from internal and proxies the rest, plus `--require-hashes -r requirements.txt`. Never `--extra-index-url` for internal packages.
- **npm:** put internal packages under a scope and pin the scope in `.npmrc`: `@acme:registry=https://npm.internal.acme.example/`. Also **register the `@acme` org on npmjs.com** so nobody else can.

**What it doesn't cover:** typosquats you install on purpose; a compromised internal registry. **Detect** by checking daily whether your internal names appear on public registries, and by watching proxy logs for internal names going to the public upstream. Lab 12.3 simulates this attack plus two others.

#### Typosquatting and combosquatting (§7.2)

**One-line idea:** publish a package whose name looks like a popular one and wait for typos.

**Examples:** `reqeusts`, `python3-dateutil`; **`crossenv`** (2017, stole environment variables from npm users who meant `cross-env`); **`jeIlyfish`** (2019, PyPI, capital I instead of lowercase l, stole SSH and GPG keys).

**Variants:**
- **Combosquatting:** add a word (`lodash-utils`).
- **Scope confusion:** `@types-node` instead of `@types/node`.
- **Slopsquatting:** register names AI coding assistants hallucinate.

**Defenses:**
- **Review new dependencies.** The moment of risk is `npm install <new-name>`, so make adding a dependency a reviewed change.
- Registry-side typosquat checks.
- Allowlists or a curated internal proxy.
- Tools that flag **young, low-download, name-similar** packages: Socket, OpenSSF Package Analysis, `guarddog`.

#### Malicious install scripts (§7.3)

**One-line idea:** package managers run code at **install** time, before anyone imports the package.

**Where:** npm `preinstall`/`install`/`postinstall`; Python `setup.py` for source distributions and PEP 517 build backends; Ruby gem extensions; Rust `build.rs`.

**Why it's so dangerous:** it runs with the developer's or CI runner's credentials (`~/.npmrc`, `~/.aws`, `GITHUB_TOKEN`, SSH keys), before any test or review. The README's example attacker package (`acme-billing-utils` 1.99.0) has a `postinstall` script that sends the whole environment to the attacker's server.

**Fixes:**
- `npm ci --ignore-scripts`, or `ignore-scripts=true` in `.npmrc`; allowlist the few packages that genuinely need scripts.
- **pnpm v10+** doesn't run dependency lifecycle scripts unless the package is listed in `onlyBuiltDependencies`.
- `pip install --only-binary=:all: --require-hashes -r requirements.txt`: wheels (pre-built packages) only, so no `setup.py` runs.

**What it doesn't cover:** code that runs at **import** time or during your build/test step. Scripts-off removes the cheapest execution point; it doesn't make a malicious package safe.

#### Maintainer takeover and social engineering (§7.4)

**One-line idea:** the attacker becomes, or impersonates, the real publisher, so the malicious version is **legitimately signed and published**.

**How:**
- phished or reused passwords on accounts without MFA;
- expired maintainer email domains re-registered by the attacker to receive password resets;
- stolen CI publish tokens;
- patient social engineering to be **handed** the project.

Every downstream lockfile update then pulls the attacker's version.

**Defenses, publisher side:** phishing-resistant MFA; **trusted publishing** (OIDC from CI instead of long-lived registry tokens, on both npm and PyPI); provenance attestations; more than one maintainer for releases.
**Defenses, consumer side:** lockfiles; **cooldown periods** before adopting new versions; diff review of dependency updates; monitoring for new install scripts or new network/file behaviour in updates.

#### Case studies (§7.5)

| Incident | What happened | Class | What would have stopped or contained it |
|---|---|---|---|
| **event-stream** (npm, Nov 2018) | The original maintainer handed the popular package to a volunteer, who added a dependency `flatmap-stream` with an encrypted payload. It decrypted **only inside the Copay bitcoin wallet's build** and stole wallet keys. | Maintainer handover | Diff review of dependency updates (a new transitive dep with minified code); cooldowns; for Copay, reproducible builds and dependency allowlists |
| **SolarWinds SUNBURST** (disclosed Dec 2020) | Malware on the build servers (**SUNSPOT**) swapped a source file **during compilation** of Orion. The backdoored DLL was signed with SolarWinds' **real certificate** and shipped to **~18,000 customers** as a normal update. | Build compromise | SLSA L3-style isolated, ephemeral builders; reproducible builds checked by an independent rebuilder; egress-restricted build networks |
| **Codecov** (Jan to Apr 2021) | Attackers used a credential leaked from Codecov's Docker image build to modify the **Bash Uploader** script in Codecov's storage. Customers' CI piped it into bash (`curl ... \| bash`), and it sent the CI environment (tokens, keys) to the attacker. Found when a customer **compared the script's hash** with the GitHub copy. | Artifact tampering | Verify downloaded scripts against a pinned hash or signature; no long-lived secrets in CI (OIDC); egress allowlists on runners |
| **ua-parser-js** (npm, Oct 2021) | The maintainer's npm account was hijacked. Versions **0.7.29, 0.8.0 and 1.0.0** shipped `preinstall` scripts dropping a cryptominer and, on Windows, a credential stealer. Millions of weekly downloads. | Account takeover + install scripts | Lockfiles (no silent upgrade), `--ignore-scripts`, publisher MFA, cooldowns |
| **xz-utils** (CVE-2024-3094, Mar 2024) | Over **~2 years**, "Jia Tan" earned co-maintainer trust (helped by sock-puppet pressure on the burned-out maintainer). The backdoor hid in binary **test files** plus a modified `build-to-host.m4` that existed **only in the release tarballs, not in git**. In 5.6.0/5.6.1, liblzma hooked OpenSSH's RSA key verification on distros that link sshd to libsystemd. **Andres Freund** caught it by investigating **~500 ms slower SSH logins**, before it reached most stable distros. | Maintainer social engineering + build-time injection | Build from git, not tarballs, and diff tarballs against git; reproducible builds; scrutiny of opaque test binaries and build-script changes; funding and supporting maintainers |
| **tj-actions/changed-files** (CVE-2025-30066, Mar 2025) | With a compromised bot token, an attacker repointed (almost) every version tag of this action, used by **~23,000 repos**, to a commit that dumped the runner's memory and printed secrets to the build log. **Public repos' logs exposed their secrets.** Linked to an earlier compromise of `reviewdog/action-setup`. | Mutable-reference CI dependency | Pin actions by full commit SHA; least-privilege `GITHUB_TOKEN`; no long-lived secrets (OIDC); egress monitoring (it was detected by StepSecurity's anomaly detection) |

**Also worth knowing:**
- **Ultralytics** (Dec 2024): a `pull_request_target` workflow injectable through a **branch name** → GitHub Actions **cache poisoning** → cryptominer-laden PyPI releases.
- **Nx "s1ngularity"** (Aug 2025): **PR-title** injection in a `pull_request_target` workflow leaked an npm publish token; the malicious versions used local AI command-line tools to hunt for secrets.
- **Shai-Hulud** (Sep 2025): a **self-propagating npm worm** that used stolen tokens to republish other packages it could reach.

> **Interview tip:** for each case, say in one sentence **which edge of the §1 diagram failed** and **the cheapest effective control**. E.g. "SolarWinds was build integrity (edge C). Signing didn't help because the signer was compromised. Reproducible builds and isolated builders would have."

---

### 3.8 CI/CD security (README §8)

#### Threat model of a pipeline (§8.1)

**One-line idea:** a runner is a computer that executes YAML, fed by untrusted triggers, holding your crown jewels.

| Untrusted inputs (triggers) | What runs inside the runner | Crown jewels it can reach |
|---|---|---|
| Fork PRs (that's **code**) | `${{ expressions }}` turned into shell scripts | `GITHUB_TOKEN` (can it write to the repo?) |
| PR titles, branch names | Third-party actions (other people's code, often by mutable tag) | Cloud deploy credentials |
| Issue and comment bodies | Dependency installs (install scripts) | Registry publish tokens |
| `workflow_run` artifacts | Caches shared across runs | Signing identity (OIDC); the self-hosted runner's network |

**Poisoned pipeline execution (PPE)** = getting your code or commands to run inside someone else's pipeline. Three kinds:
- **Direct:** you change the workflow file itself in a PR that triggers it.
- **Indirect:** you change files the workflow runs: `Makefile`, `package.json` scripts, test configs, local actions.
- **Public:** either of the above via a fork PR on a public repo.

#### `pull_request_target` (§8.2)

**One-line idea:** a trigger that runs **with secrets**; it's fine until you run the PR's code inside it.

| Trigger | Whose workflow file | Token | Secrets | Safe to run PR code? |
|---|---|---|---|---|
| `pull_request` (from a fork) | The PR's | **Read-only** | **None** | **Yes** |
| `pull_request_target` | The **base branch's** | **Write-capable** | **Yes** | **No**. Designed for labelling and commenting on PRs *without executing them* |

**How it breaks:**
1. The workflow triggers on `pull_request_target`.
2. It runs `actions/checkout` with `ref: ${{ github.event.pull_request.head.sha }}`, which puts the **attacker's code** on disk.
3. It runs `npm ci && npm test` with `NPM_TOKEN` from secrets in the environment.
4. The attacker's install scripts or test code run **with the secret and the write token**.

**The fix (split the workflow):**
1. Build and test untrusted code under **`on: pull_request`** with `permissions: { contents: read }`, actions **pinned by SHA**, `persist-credentials: false` on checkout, `npm ci --ignore-scripts && npm test`, then **upload results as an artifact** (`actions/upload-artifact`).
2. A **separate `on: workflow_run`** workflow holds the secrets, downloads only `results.json`, and treats it as **untrusted data**: validate it, never execute it, never unzip it over the workspace.

**Label gating** ("run CI when a maintainer adds `safe-to-test`") only helps if the workflow checks out **the exact SHA that was reviewed**. Otherwise the attacker pushes a new commit after the label is added.

#### Expression injection (§8.3)

**One-line idea:** `${{ }}` is pasted into the **text** of your script before bash runs it, so attacker text becomes shell code. It's **template injection** (Module 07) with a shell as the interpreter.

**Analogy:** a mail-merge that types a customer's "name" straight into a command you then read aloud to a robot. If the name says "…and then open the safe", the robot does it.

**How it breaks, step by step:**
1. A workflow step has `run: echo "New issue: ${{ github.event.issue.title }}"`.
2. An attacker opens an issue whose title contains a shell **command substitution** (`$( … )`) that, say, downloads and runs a script.
3. The runner replaces the expression with the title **as text**, writes the script, and hands it to bash.
4. Bash sees the `$( … )` as **syntax** and runs it, with this job's token and secrets.

**Quoting doesn't help:** the attacker controls raw characters, so they can just include the closing quote.

**The fix:** pass the value through the environment:
```yaml
- env:
    TITLE: ${{ github.event.issue.title }}
  run: echo "New issue: $TITLE"
```
**Why it works:** the value goes into the process **environment**, not the script text. Bash expands `"$TITLE"` **once**, as data, and never re-parses `$( )`, `;` or quotes inside it. Same idea as a bound SQL parameter.

**Attacker-controlled contexts** (anyone with a GitHub account can set them): issue / PR / comment / review / discussion **titles and bodies**; `github.head_ref` and `pull_request.head.ref` (**branch names can contain `$()`, backticks and `;`**); commit messages and author names; `workflow_run.head_branch`. The same applies to `actions/github-script`'s `script:` input (**JavaScript** injection).

**What it doesn't cover:** argument injection (a value starting with `-` read as an option) and scripts that later `eval` the variable. **Detect** with Lab 12.2's linter, zizmor, actionlint. Lab 12.2 also has a runner simulator that shows the payload executing.

#### Least-privilege `GITHUB_TOKEN` (§8.4)

**One-line idea:** declare exactly what each job's token may do; by default it may be far too much.

**How it works:** every job gets a freshly minted `GITHUB_TOKEN`. Its scopes come from the `permissions:` key, or from the repo/org default if there isn't one (**read-write for many older repositories and orgs**).

**The fix:**
- Top level: `permissions: {}` (nothing).
- Per job, only what's needed. A release job, for example: `contents: write` (create the release), `id-token: write` (request an OIDC token for cloud login or Sigstore signing), `attestations: write` (store build provenance).
- Set the **org default to read-only**.
- **Forbid Actions from approving PRs.**
- Use **`persist-credentials: false`** on `actions/checkout`, so the token isn't left in `.git/config` for every later step (and every dependency's install script) to read.

**What it doesn't cover:** theft of *other* secrets the job holds.

#### OIDC to cloud, no static keys (§8.5)

**One-line idea:** instead of storing a cloud key in CI, the job proves who it is with a short-lived signed token and gets temporary credentials.

**Analogy:** instead of giving the courier a permanent key to your building, the courier shows a one-day badge from a trusted agency, and reception checks the badge says "courier for *your* company, *today*, *this* door".

**Why:** a stored `AWS_ACCESS_KEY_ID` is long-lived and readable by any injected step (as Codecov showed).

**How it works:**
1. The job requests a short-lived **OIDC token** (a JWT) from GitHub's issuer `token.actions.githubusercontent.com`, with claims like `sub`, `aud`, `ref`, `workflow`, `sha`.
2. It presents it to the cloud's **STS** (AWS `sts:AssumeRoleWithWebIdentity`).
3. The cloud checks the signature and the role's **trust policy conditions**, then returns temporary credentials.

**The security is entirely in the trust policy's conditions.**

**How it breaks:** a trust policy that checks only `aud` = `sts.amazonaws.com` and has **no `sub` condition** lets **any repository on GitHub** assume the role. A wildcard like `repo:acme/*` lets **every repo in the org** (including a forgotten test repo with weak branch protection) deploy to production.

**The fix:** require both `aud` = `sts.amazonaws.com` **and** an exact `sub` = `repo:acme/shop:environment:production`. Bind it to a GitHub **environment** with required reviewers and branch restrictions, so the condition carries a **human approval**.

GCP (Workload Identity Federation) and Azure (federated credentials) work the same way and have the **same pitfall**: an attribute condition that is too broad or missing. Module 13 covers the IAM side.

**Detect:** cloud-side alerts on role assumptions with unexpected `sub` claims.

#### Pinning actions by SHA (§8.6)

**One-line idea:** refer to an action by its **commit SHA**, which can't change, not by a tag, which can.

**Analogy:** a tag is a signpost someone can turn around; a SHA is the GPS coordinates of the house.

**How it breaks:** `uses: owner/action@v4` resolves the **tag** at run time. Tags and branches are mutable; whoever controls the action's repo (or a stolen token for it) can repoint them. That's exactly what happened with tj-actions.

**The fix:** a full **40-character commit SHA**, with the tag in a comment for humans: `actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2`. Let **Dependabot or Renovate** update the SHAs (they understand the `# vX.Y.Z` comment), so pinning doesn't mean freezing.

**What it doesn't cover:**
- A pinned **composite** or **Docker** action can itself fetch unpinned things (`docker://image:latest`, `uses:` by tag, `curl | sh`). Review what you pin.
- A SHA from a **fork** can be reached through the parent repo's URL. Check the commit really belongs to the upstream repository.
- Malicious or vulnerable code **at** the pinned commit.

#### Self-hosted runners (§8.7)

**One-line idea:** a persistent machine inside your network that strangers' PRs might run code on.

**How it breaks:** GitHub-hosted runners are fresh VMs per job. A self-hosted runner is often **persistent and inside your network**. A malicious job can:
- leave a backdoor that captures the **next** job's secrets;
- read other jobs' caches and workspaces;
- use the machine's **cloud instance role**;
- pivot into the internal network.

On a public repo, **anyone can open a PR that runs on it** (subject to the "approve workflows from outside contributors" setting).

**Rules:**
- **Never** attach self-hosted runners to public repos.
- Make runners **ephemeral**: `--ephemeral`, Actions Runner Controller on Kubernetes, one VM per job.
- Isolate them in **runner groups per trust level**.
- Give them **no standing cloud role**.
- **Restrict their egress** (outbound network).

#### Detecting CI/CD abuse (§8.8)

- **Static:** `zizmor`, `actionlint`, **OpenSSF Scorecard** (checks Token-Permissions, Pinned-Dependencies, Dangerous-Workflow), Semgrep's GitHub Actions rules, Lab 12.2's linter. **Protect `.github/` with CODEOWNERS.**
- **Audit log:** workflow file changes on non-default branches, new self-hosted runner registrations, secrets accessed by runs triggered from forks, new deploy keys.
- **Runtime:** egress allowlists on runners (StepSecurity Harden-Runner style), alerts on `curl`/`wget` to unknown hosts during builds, cloud-side alerts on role assumptions with unexpected `sub` claims.

---

### 3.9 Lockfiles and reproducible builds (README §9)

#### Lockfiles (§9.1)

**One-line idea:** the manifest says what you *want* ("any 1.x"); the lockfile records exactly what you *got*: every transitive package, exact version, source URL and integrity hash.

**Analogy:** a shopping list says "a loaf of bread"; the receipt says "Brand X sourdough, batch 1234, from Shop Y". The lockfile is the receipt, and next time you insist on the same batch.

| Ecosystem | Lockfile | Install that enforces it |
|---|---|---|
| npm / pnpm / Yarn | `package-lock.json` / `pnpm-lock.yaml` / `yarn.lock` | `npm ci`, `pnpm install --frozen-lockfile`, `yarn install --immutable` |
| Python | `requirements.txt` with `--hash` (pip-tools), `poetry.lock`, `uv.lock` | `pip install --require-hashes`, `poetry sync`, `uv sync --locked` |
| Go | `go.sum` (+ the public checksum database `sum.golang.org`) | Default; `GOFLAGS=-mod=readonly` |
| Rust | `Cargo.lock` | `cargo build --locked` |
| Containers | Base image by digest: `FROM python:3.12-slim@sha256:…` | Admission policy rejects tags |
| Terraform | `.terraform.lock.hcl` (provider hashes) | `terraform init -lockfile=readonly` |
| GitHub Actions | (none) | Pin by SHA (§3.8) |

> **Note:** `poetry sync` (Poetry 2.0 and later; it replaces the deprecated `poetry install --sync`) installs from `poetry.lock` **and removes** any installed packages that aren't in it. (Plain `poetry install` already refuses to run if `poetry.lock` is out of date with `pyproject.toml`.)

**What a lockfile gives you:**
- the same bytes on every machine (no "works on my laptop");
- protection against silently adopting a malicious **new** release (ua-parser-js);
- integrity against tampered mirrors;
- a reviewable **diff** whenever dependencies change.

**What it doesn't:**
- protect against a malicious version you **deliberately lock** (event-stream);
- protect against confusion that already existed **when you first locked** (it's TOFU; Lab 12.3, Hint 3).

> **Pitfall:** `npm install` in CI. It may **rewrite** the lockfile to satisfy the manifest. `npm ci` **fails** if they disagree. Likewise, "fix" an integrity error by **investigating**, never by deleting the lockfile.

> **In production:** review lockfile diffs with tooling: **`lockfile-lint`** (are resolved hosts allowed? HTTPS? integrity present?), plus a bot comment listing **new** packages, packages with **new install scripts**, and **maintainer changes**.

#### Reproducible builds (§9.2)

**One-line idea:** if anyone can rebuild the same source and get **bit-for-bit identical** output, then one builder's claim can be **checked independently**.

**Analogy:** two bakers following the same recipe produce identical cakes down to the crumb. If one cake differs, something was slipped in.

**Why it matters:** a compromised builder (SolarWinds) or a release tarball that differs from git (xz-utils) produces a **mismatch** that a rebuilder notices.

**Sources of randomness in builds, and fixes:**

| Source of non-determinism | Fix |
|---|---|
| Timestamps in archives/binaries | `SOURCE_DATE_EPOCH`; `tar --mtime`, `--sort=name`, `--owner=0 --group=0 --numeric-owner` |
| File system ordering | Sort inputs; `zip -X`; deterministic archive tools |
| Build paths in debug info | `-ffile-prefix-map=$PWD=.` (C), `-trimpath` (Go) |
| Locale, timezone, umask, hostname, username | Fix them in the build environment (`LC_ALL=C TZ=UTC`) |
| Unpinned toolchains and dependencies | Lockfiles; toolchain pinned by digest; **hermetic** builds (Bazel, Nix) that can't reach the network |
| Randomness (hash seeds, UUIDs) | `PYTHONHASHSEED=0`; don't generate IDs at build time |

**Check** with **`diffoscope`**, which explains *why* two artifacts differ. Debian, Arch, NixOS and Go's toolchain have invested heavily here (see reproducible-builds.org).

**Hermetic builds** (all inputs declared and fetched by digest, no network during the build) are the **stronger** property: they make reproducibility achievable **and** block build-time exfiltration.

**What it doesn't cover:** malicious code committed to the source itself.

---

### 3.10 Ethics and legal note

Supply-chain techniques hit **other people's** systems by design. A "harmless test package" published to npm or PyPI runs on every machine that installs it, including companies that never agreed to be tested.

- Practise **only** with the offline labs, private registries you control (Verdaccio, devpi, a local Artifactory), and repos you own.
- **Never** publish packages that collect data from installers, never squat names "to prove a point", and don't open PRs that exploit CI on projects you don't own.
- Report through the project's security policy or the registry's security team (security@npmjs.com, PyPI's security reporting, GitHub Security Lab).
- Get **explicit written authorization** (scope, registries, data handling) before any engagement touching real dependencies or pipelines.
- Dependency-confusion research has earned bounties when targets were **in scope** and payloads sent only a minimal, non-sensitive callback (hostname, no secrets). Outside an authorized program, the same actions can break laws such as the **CFAA** and the **Computer Misuse Act**.

**Further reading** (from the README): the SLSA spec (slsa.dev), OpenSSF Scorecard, Concise Guide for Evaluating Open Source Software, Package Analysis; Sigstore docs and "Sigstore: Software Signing for Everybody" (ACM CCS 2022); the in-toto spec and paper (USENIX Security 2019); CycloneDX (ECMA-424), SPDX 3.0 (ISO/IEC 5962:2021), OpenVEX, CISA "Minimum Requirements for VEX"; NTIA "Minimum Elements for an SBOM" (2021); NIST SP 800-218 (SSDF); GitHub's "Security hardening for GitHub Actions", "Using OpenID Connect", "Automatic token authentication", and GitHub Security Lab's "Keeping your GitHub Actions and workflows secure" parts 1 to 4; Alex Birsan's "Dependency Confusion" (2021); Semgrep and CodeQL docs; incident write-ups (Mandiant on SUNBURST, CrowdStrike on SUNSPOT, Codecov's April 2021 update, Andres Freund's oss-security post of 29 March 2024, Russ Cox's xz timeline, StepSecurity and CISA on tj-actions, the npm advisories for event-stream and ua-parser-js, Adnan Khan on Actions cache poisoning); reproducible-builds.org; Ken Thompson, "Reflections on Trusting Trust" (1984); David A. Wheeler, "Diverse Double-Compiling"; Google's supply-chain papers and the SLSA origin (Binary Authorization for Borg).

---

## 4. Labs, with full answers

The README runs them with `make test-labs M=12`. Each lab follows the same pattern: the "exploit" must **succeed against `vulnerable/` and fail against `patched/`**, and the patched version must still work normally. All three are standard-library Python, **offline**, and run fine on a Mac.

> **Verified on this Mac (Dec 2026, Python 3.15.3, no Semgrep, no PyYAML).** I ran each lab's `bash test.sh` directly from its folder. **All three print `PASS` and exit 0.** The real output is quoted below. (`make test-labs M=12` from the repo root also works on the Mac.)

### Lab 12.1: Taint checker

[LAB.md](../modules/12-secure-sdlc-supply-chain/labs/taint-checker/LAB.md) · [SOLUTION.md](../modules/12-secure-sdlc-supply-chain/labs/taint-checker/SOLUTION.md) · [exploit/](../modules/12-secure-sdlc-supply-chain/labs/taint-checker/exploit/) · ★★★☆☆ · 2 to 3 h · folder `modules/12-secure-sdlc-supply-chain/labs/taint-checker`

**Goal:** build a small static analyzer with Python's `ast` module that finds injection bugs the way real SAST engines do. Here the "exploit" **is the analyzer**: it must report all **5** bugs in `vulnerable/app.py` and **0** in `patched/app.py`. A tool that flags everything is as useless as one that flags nothing, and `patched/` still calls `execute` and `subprocess.run` on purpose.

**The files:**
- `vulnerable/app.py`, `patched/app.py`: a small shop-admin app. `webstub.py` fakes `flask.request` with the standard library.
- `exploit/taint_check.py`: the reference analyzer (315 lines).
- `exploit/selftest.py`: 13 semantics test cases.
- `exploit/exploit.py`: runs the analyzer and prints EXPLOIT SUCCEEDED / FAILED.
- `exploit/confirm_sqli.py`: dynamic proof that the flagged SQL really leaks the admin hash.
- `rules/*.yaml` + `*.py`: the same model as Semgrep rules, with annotated test fixtures.

**The bugs** (`vulnerable/app.py`):

| Bug | Line (source → sink) | What's wrong |
|---|---|---|
| 1. SQLi by concatenation | 30 → 31 → **32** | `request.args.get("q")` joined with `+` into a `LIKE '%…%'` clause, then `db.execute(sql)` |
| 2. SQLi by f-string | 36 → **37** | `request.args["id"]` inside an f-string in `db.execute(...)` |
| 3. SQLi by `%` formatting | 41 → 42 → **44** | the `sort` parameter `%`-formatted into `ORDER BY`, then `cur.execute(query)` |
| 4. Command injection | 49 → 50 → **51** | `host.strip()` joined into `"ping -c 1 " + target` passed to `os.system` |
| 5. Command injection | 55 → 56 → **57** | `input()` put into a `.format()` string, run with `subprocess.run(cmd, shell=True)` |
| (decoy) | 26 | `db.execute("SELECT count(*) FROM products")`: constant SQL, must **not** be flagged |

In every case, attacker characters become part of a language (SQL or `/bin/sh`) that the sink **parses**, so quotes, `UNION`, `;` and `$( )` become syntax.

**How the analyzer works, in plain words:**
1. **First pass over the module:** build an **alias table** from imports (so `from webstub import request` and `import subprocess as sp` resolve to the names the rules use), and record **module-level dicts whose keys and values are all constants** (like `SORT_COLUMNS`) as allowlists.
2. **`taint(node, env)`** returns a **trace** (a list of steps) or nothing. `env` maps tainted variable names to how they got tainted.
   - A name is tainted if it's in `env`. A constant never is.
   - `request.args…`, `request.form…`, `sys.argv` and `input()` are **sources**.
   - `int`, `float`, `bool`, `uuid.UUID`, `shlex.quote` are **sanitizers**: the result is clean.
   - `.get()` or `[ ]` on an allowlist dict is clean.
   - A method on a tainted value (`tainted.strip()`) is tainted. An unknown call with a tainted argument is tainted (conservative).
   - A comparison returns a bool, which can't carry a payload: clean.
   - Anything else (`+`, f-strings, lists) is tainted if any child is.
3. **Walk statements in order.** On `x = <expr>`, add `x` to `env` if tainted. If the value is clean **at top level**, remove `x` (**strong update**); **inside an `if`/loop/`try`, only ever add taint**, because the other path may still carry it. Loops are run twice so taint created late in a loop reaches sinks earlier in it.
4. **Sinks** check **only the first argument**: `.execute/.executemany/.executescript` (SQLI); `os.system`, `os.popen`, `subprocess.getoutput` (CMDI); `subprocess.run/call/Popen` **only with a literal `shell=True`** (CMDI); `eval`-style calls (CODE). That one "first argument only" decision is why parameterized queries aren't flagged.
5. Each **function** starts with an empty `env`: parameters aren't sources (the intraprocedural limit).

**Real output** (`bash test.sh`, run while writing this sheet):
```
== analyzer semantics self-test
ok   parameterized query is safe
ok   concatenated query is a finding
ok   taint flows through .format() and a method call
ok   int() is a sanitizer
ok   constant-dict allowlist is a sanitizer
ok   clean reassignment clears taint (strong update)
ok   reassignment inside a branch does not clear taint
ok   import aliases are resolved
ok   argv list without shell is safe
ok   shell=True with a constant command is safe
ok   eval of input is code injection
ok   function parameters are not sources (known limit: intraprocedural)
ok   for-loop over tainted list taints the loop variable
13/13 semantics cases pass
== exploit (analyzer) vs vulnerable
vulnerable/app.py:32:12: [SQLI] tainted data reaches db.execute() argument 1 (the SQL text)
      line 30: source request.args.get('q', '')
      line 30: term = ...
      line 31: sql = ...
      line 32: sink db.execute(sql)
vulnerable/app.py:37:12: [SQLI] tainted data reaches db.execute() argument 1 (the SQL text)
vulnerable/app.py:44:5: [SQLI] tainted data reaches cur.execute() argument 1 (the SQL text)
vulnerable/app.py:51:5: [CMDI] tainted data reaches os.system() (runs /bin/sh -c)
vulnerable/app.py:57:5: [CMDI] tainted data reaches subprocess.run(..., shell=True)
5 finding(s) in vulnerable/app.py
EXPLOIT SUCCEEDED: analyzer flags tainted flows into SQL / shell sinks
ok: analyzer flags vulnerable/
== exploit (analyzer) vs patched
0 finding(s) in patched/app.py
EXPLOIT FAILED: analyzer reports no source->sink flows
ok: patched/ is clean
== dynamic confirmation (SQLi) vs vulnerable
search_products -> [('admin', 'pbkdf2$admin-hash')]
user_by_id -> (1, 'pbkdf2$admin-hash')
EXPLOIT SUCCEEDED: password hash extracted through the flagged sinks
ok
== dynamic confirmation (SQLi) vs patched
search_products -> []
user_by_id raised ValueError: invalid literal for int() with base 10: '0 UNION SELECT 1, password_hash FROM users'
EXPLOIT FAILED: payloads were treated as data
ok
PASS: analyzer flags vulnerable/, reports zero on patched/
```
(Each finding prints its full trace: source line, every assignment, sink. Only the first trace is shown here.)

**The trace is what makes a finding actionable:** a reviewer can check each hop instead of re-deriving the flow. Exit code 1 = findings, so it works as a CI gate.

**The dynamic confirmation** (`confirm_sqli.py`): a `UNION SELECT` payload in `q` closes the `LIKE` string, appends a second query that reads `username, password_hash` from `users`, and comments out the rest. A second payload in `id` needs no quote at all, since it's a numeric context. Both return the admin hash on `vulnerable/`. On `patched/`, the first is just a weird search term (matches nothing) and the second is rejected by `int()`. **A SAST finding is a hypothesis until a payload proves it.**

**The fix** (`patched/app.py`):

| Fix | Code | Why it closes the hole |
|---|---|---|
| 1. Bound parameter | `LIKE ?` with `("%" + term + "%",)` as `args[1]` (line 35 to 36) | The value goes to SQLite's `sqlite3_bind_text`; it never reaches the SQL tokenizer |
| 2. Type conversion | `uid = int(request.args["id"])` + `?` (line 40 to 41) | An integer can't contain SQL syntax |
| 3. Allowlist dict | `SORT_COLUMNS = {"id": "id", "total": "total", "-total": "total DESC", "created": "created"}`; `SORT_COLUMNS.get(col, "id")` (lines 25, 46) | Column names **can't** be bound as parameters, so the user picks a **key** and the SQL fragment is one we wrote (even the sort direction) |
| 4. argv list, no shell, `--` | `subprocess.run(["ping", "-c", "1", "--", target], shell=False)` (line 57) | `execve` gets the value as **one argument**; no `/bin/sh` to parse `;` or `$( )`. `--` stops a host like `-f` becoming a ping option (argument injection) |
| 5. argv list + regex | `ARCHIVE_NAME = ^[A-Za-z0-9_-]{1,32}$` check, then `["tar", "czf", f"/tmp/{name}.tgz", "data/"]` (lines 26, 62 to 65) | No shell; the regex is defence in depth that also blocks path tricks like `../` |

**What the fix and the analyzer do NOT cover:**
- `int()` sanitizes for SQL, not business logic: a negative or someone else's ID is still an int (IDOR, Module 09).
- The analyzer doesn't model argument injection or path traversal, so it wouldn't flag the `tar` call even without the regex. **Keep the regex.**
- `LIKE ?` with `%term%` still lets users send `%` or `_` wildcards (harmless here, a possible slowdown on big tables).
- The analyzer is intraprocedural, has no types (any `.execute` counts as a DB call) and doesn't understand guards.

**Known limits, shown in SOLUTION Step 7:**
- **False negative:** `run_query(db, request.args["q"])` where `run_query` concatenates into SQL. Taint doesn't follow into the parameter. Real engines use function summaries.
- **False positive:** `if col not in ("id", "total"): return` then concatenating `col`. Safe, but flagged, because guards aren't understood. Real engines use path sensitivity or declared guards.

**The Semgrep rules** (`rules/python-sqli-taint.yaml`, `rules/python-cmdi-taint.yaml`): the same model in taint mode. Sources include `flask.request.$ATTR`, `request.args`, `request.form`, `input(...)`; SQL sanitizers `int`, `float`, and `$ALLOW.get(...)` / `$ALLOW[...]` where `$ALLOW` is an UPPER_CASE name; CMDI sanitizer `shlex.quote`; sink only the first argument via `focus-metavariable`. Plus one plain structural rule, `python-subprocess-shell-true`, that flags `shell=True` with a non-literal command. With Semgrep installed you'd expect the same 5 lines plus that one structural warning. (Semgrep wasn't installed here, so `test.sh` skipped its optional `semgrep --test rules/` step.)

**What test.sh checks:**
1. The 13-case self-test passes.
2. `exploit.py vulnerable/app.py` exits 0 with EXPLOIT SUCCEEDED. It requires **exactly** the set {SQLI 32, SQLI 37, SQLI 44, CMDI 51, CMDI 57}, so a weaker analyzer fails.
3. `exploit.py patched/app.py` exits 1 with EXPLOIT FAILED (zero findings).
4. `confirm_sqli.py` succeeds on `vulnerable/` and fails on `patched/`.
5. Optional, informational only: `semgrep --test rules/` if Semgrep is installed.

Result here: **PASS**.

**Detection ideas:** run the analyzer or Semgrep rules in CI on **changed files only**, as PR comments with the trace; block on high-confidence rules (taint into `execute`) and only warn on structural ones (`shell=True` anywhere); track false-positive rate per rule; pair with runtime signals (DB error spikes, `sqlite_master`/`information_schema` in query logs, web processes spawning `/bin/sh`).

**Common mistakes when writing your own:** checking every argument of `execute` (flags parameterized queries); not resolving import aliases (no findings at all); requiring the receiver to be named `db` (misses `cur.execute` at line 44); losing taint at `host.strip()` (misses line 51); not treating `SORT_COLUMNS.get` as clean (flags patched `order_report`); reporting the assignment line instead of the sink call's line.

---

### Lab 12.2: GitHub Actions injection linter

[LAB.md](../modules/12-secure-sdlc-supply-chain/labs/actions-injection-lint/LAB.md) · [SOLUTION.md](../modules/12-secure-sdlc-supply-chain/labs/actions-injection-lint/SOLUTION.md) · [exploit/](../modules/12-secure-sdlc-supply-chain/labs/actions-injection-lint/exploit/) · ★★☆☆☆ · 1.5 to 2 h · folder `modules/12-secure-sdlc-supply-chain/labs/actions-injection-lint`

**Goal:**
1. Write a linter for workflow YAML that flags the **five patterns** behind most real Actions compromises.
2. Prove GHA001 is real with a **runner simulator**: a malicious issue title makes the vulnerable workflow print the (fake) token.
3. Get the patched workflows to **zero findings without losing the feature** (a benign "crash" issue still gets labelled).

**The five rules:**

| Rule | Catches | Severity in output |
|---|---|---|
| **GHA001** | An attacker-controlled field (`github.event.issue.title`, `github.head_ref`, comment body…) expanded inside a `run:` script (or `actions/github-script`'s `script:`) | critical |
| **GHA002** | `pull_request_target` or `workflow_run` + `actions/checkout` of the PR head (poisoned pipeline execution) | critical |
| **GHA003** | `permissions: write-all`, or no `permissions:` at all | high / medium |
| **GHA004** | `uses:` pinned to a tag or branch instead of a 40-hex commit SHA (local `./` actions exempt; `docker://` needs `@sha256:`) | medium |
| **GHA005** | Self-hosted runner on a trigger outsiders can fire | high |

**The bugs:**

`vulnerable/workflows/triage.yml` (issue triage bot, triggers `issues` and `issue_comment`):
- **Line 10:** `permissions: write-all`: every scope, for a job that only labels issues.
- **Line 19:** `actions/checkout@v4`: mutable tag.
- **Lines 23 and 24:** the issue **title** pasted into `echo` and into an `if [[ … ]]` test.
- **Line 29:** the comment **body** pasted inside **single quotes**, which doesn't help.

`vulnerable/workflows/pr-preview.yml` (build a preview for every PR, including forks):
- **Line 5:** `pull_request_target`: secrets + write token.
- **Line 10:** `runs-on: [self-hosted, linux]`: a persistent runner reachable from fork PRs.
- **Line 14:** checks out `github.event.pull_request.head.sha`: the attacker's code.
- **Lines 12, 15, 20:** `checkout@v4`, `setup-node@v4`, `tj-actions/changed-files@v45` (the very tag repointed in March 2025).
- **Lines 23 to 26:** `npm ci` and `npm run build` with `DEPLOY_TOKEN` from `secrets.PREVIEW_DEPLOY_TOKEN`.
- **Line 28:** `github.head_ref` (a branch name the attacker picks) in a `run:`.
- **No `permissions:` block anywhere.**

**Who controls each value in `triage.yml`:**

| Expression | Who sets it | Verdict |
|---|---|---|
| `secrets.GITHUB_TOKEN` | GitHub | safe (and it's the prize) |
| `github.repository` | GitHub | safe |
| `github.event.issue.number` | GitHub (an integer) | safe |
| `github.event.issue.title` | issue author (anyone) | **injectable** |
| `github.event.comment.body` | commenter (anyone) | **injectable** |
| `github.event.pull_request.user.login` (in pr-preview) | restricted by GitHub to letters, digits and hyphens | safe |

**How a `run:` step really executes** (this order is the whole bug):
1. The runner evaluates every `${{ … }}` and **splices the text into the script**, with no escaping.
2. It writes that text to a temp file.
3. It runs `bash --noprofile --norc -eo pipefail <file>`.

**The attack, in plain words** (`exploit/simulate_runner.py` replays exactly these steps with a stub `gh` command and a fake token, so nothing leaves the machine):
1. **Title payload** (`exploit/events/issue-opened-malicious.json`): an issue title that looks like "App crash … on login" but contains a command substitution that prints `$GH_TOKEN` to stderr.
2. The simulator renders the step: the `$( … )` is now part of the script's source, inside double quotes. **Double quotes don't stop command substitution**, so bash runs it. The token is printed **twice** (the title appears on lines 23 and 24). The issue is still labelled and the echoed title looks innocent, so you wouldn't notice in a log.
3. **Comment payload** (`issue-comment-malicious.json`): a comment that starts with a closing single quote, then a command, then reopens a quote. Single quotes stop expansion only *inside* them, and the attacker simply ends them. **Any quoting you put in the template, the attacker can close.**
4. In a real repo the inner command would download and run a script, and with `write-all` the stolen token could push to `main`, create releases or edit workflows.

**Why pr-preview is worse (poisoned pipeline execution).** A fork author controls every file in the checked-out tree. Their code runs, with `DEPLOY_TOKEN` and the base repo's token available, in three places:
1. **Install scripts:** `npm ci` runs `preinstall`/`postinstall` from the fork's `package.json` and any dependency it adds.
2. **The build script:** `npm run build` runs whatever the fork says `build` is.
3. **Config and tool files:** `.npmrc`, `webpack.config.js`, a local action under `./.github/actions/`, even a shim in `node_modules/.bin`.

And because the runner is self-hosted and persistent, they can leave a backdoor for **later** jobs.

**The parser trap:** PyYAML follows YAML 1.1, where a bare `on` key means boolean **`True`**. A linter doing `doc.get("on")` sees no triggers and silently skips GHA002/GHA005. The lab's `load_yaml` renames the `True` key back to `"on"`. The bundled `miniyaml.py` is a small indentation-based parser for the YAML subset workflows use, used when PyYAML isn't installed.

**Real output** (`bash test.sh`, run while writing this sheet; PyYAML isn't installed here, so only the `[mini]` parser blocks run; long lines are cut off by the linter's output formatting):
```
== parser self-test
ok   on as a key stays a string
ok   flow sequence
... (10 cases ok)
PyYAML not installed: skipping differential comparison
parser self-test passed
== [mini] exploit vs vulnerable
vulnerable/workflows/pr-preview.yml:9: GHA003 [medium] job `preview`: no `permissions:` block here or at top level, ...
vulnerable/workflows/pr-preview.yml:10: GHA005 [high] job `preview`: self-hosted runner on ['pull_request_target']; ...
vulnerable/workflows/pr-preview.yml:12: GHA004 [medium] `actions/checkout@v4` is pinned to a mutable ref `v4`; ...
vulnerable/workflows/pr-preview.yml:14: GHA002 [critical] job `preview`: ['pull_request_target'] checks out the PR head; ...
vulnerable/workflows/pr-preview.yml:15: GHA004 [medium] `actions/setup-node@v4` is pinned to a mutable ref `v4`; ...
vulnerable/workflows/pr-preview.yml:20: GHA004 [medium] `tj-actions/changed-files@v45` is pinned to a mutable ref `v45`; ...
vulnerable/workflows/pr-preview.yml:28: GHA001 [critical] job `preview`, step `Announce`: `${{ github.head_ref }}` is attacker-controlled ...
vulnerable/workflows/triage.yml:10: GHA003 [high] top-level `permissions: write-all` grants every GITHUB_TOKEN scope to every job; ...
vulnerable/workflows/triage.yml:19: GHA004 [medium] `actions/checkout@v4` is pinned to a mutable ref `v4`; ...
vulnerable/workflows/triage.yml:23: GHA001 [critical] job `triage`, step `Label by title`: `${{ github.event.issue.title }}` ...
vulnerable/workflows/triage.yml:24: GHA001 [critical] job `triage`, step `Label by title`: `${{ github.event.issue.title }}` ...
vulnerable/workflows/triage.yml:29: GHA001 [critical] job `triage`, step `Echo comment`: `${{ github.event.comment.body }}` ...
linter: 12 finding(s) (parser: miniyaml)
simulated runner, issues payload: token printed by injected command
simulated runner, issue_comment payload: token printed by injected command
EXPLOIT SUCCEEDED: workflow is injectable / misconfigured
ok
== [mini] exploit vs patched
linter: 0 finding(s) (parser: miniyaml)
simulated runner, issues payload: payload stayed data
simulated runner, issue_comment payload: payload stayed data
EXPLOIT FAILED: no findings, and the payloads stayed data
ok
== [mini] functional check vs patched
--- triage / Label by title (exit 0)
New issue: App crash on login (it's "bad")
[sim] gh issue edit 7 --add-label bug

functional check passed: benign crash issue labelled, title intact
PASS: vulnerable workflows flagged and injectable; patched clean
```
**12 findings: all five rules fire on `vulnerable/`, nothing on `patched/`.** SOLUTION.md shows PyYAML giving the identical 12.

**The fix, `patched/workflows/triage.yml`:**

| Change | Why it closes the hole |
|---|---|
| Every untrusted value moved to `env:` (`TITLE`, `NUMBER`, `BODY`) and used as `"$TITLE"` | Code/data separation: the value never becomes script text, so `$( )`, `'` and `;` are just characters |
| `printf '%s\n' "$BODY"` instead of `echo` | `echo` treats a value starting with `-e`/`-n` as options; `printf '%s'` prints anything verbatim |
| `permissions: {}` at top, job-level `issues: write` only | Caps the blast radius: even a new injection bug could only edit issues, not push code |
| Checkout pinned to `11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2` + `persist-credentials: false` | The action can't be swapped under you; the token isn't left in `.git/config` |

Against the patched workflow, the title payload is printed **literally** (it's just the value of `$TITLE`; bash never re-parses values), and the issue is still labelled because `*crash*` still matches. The comment goes into `triage.log` untouched.

**The fix, `patched/workflows/pr-preview.yml`:**
- Trigger **`pull_request`** (fork PRs: read-only token, no secrets) and `permissions: contents: read`.
- **`runs-on: ubuntu-latest`**: a fresh GitHub-hosted VM per job.
- No `ref:` to the PR head; `persist-credentials: false`.
- **`tj-actions/changed-files` replaced** by one line of `git diff --name-only "origin/${GITHUB_BASE_REF}...HEAD"`. The most secure dependency is the one you don't take.
- `npm ci --ignore-scripts`, then `npm run build`; **no secret in the environment**.
- Every action pinned by SHA (`setup-node` v4.1.0, `upload-artifact` v4.5.0), output uploaded as an artifact.
- `github.head_ref` passed via `env: HEAD_REF`.
- The deploy that needs `PREVIEW_DEPLOY_TOKEN` moves to a separate `workflow_run` workflow that only downloads the artifact and treats it as data.

**Why it's safe even though the fork's build still runs:** under `pull_request` there's nothing valuable to steal and nowhere persistent to hide. **Running untrusted code is fine; running it next to secrets is the bug.**

> The SHAs in `patched/` show the format. Before copying one, resolve it yourself (`git ls-remote https://github.com/actions/checkout refs/tags/v4.2.2`) and check the commit is in the upstream repo, not a fork-network commit.

**What the fix does NOT cover:**
- A SHA-pinned action can still be malicious or vulnerable; a pinned composite action can itself `uses:` something unpinned.
- `env:` isn't magic: if the script later runs `eval "$TITLE"` or `bash -c "$TITLE"`, or passes it as an **option** (`git checkout "$BRANCH"` where the branch name starts with `--`), it's injectable again. Use `--` before untrusted positional arguments.
- `--ignore-scripts` doesn't stop a malicious **build** script; it just runs without secrets.
- The `workflow_run` deploy job is a new trust boundary: it must validate the artifact and never execute it or unzip it over the workspace.
- The linter is pattern-based: it doesn't follow taint through `steps.*.outputs` or `$GITHUB_ENV` (stretch goal 2; writing attacker-chosen variable **names** like `NODE_OPTIONS` or `LD_PRELOAD` into `GITHUB_ENV` is code execution).

**What test.sh checks:**
1. The parser self-test (and, if PyYAML is installed, a miniyaml-vs-PyYAML comparison).
2. For each available parser (`mini`, plus `pyyaml` if installed): `exploit.py vulnerable` must exit 0 with EXPLOIT SUCCEEDED **and** the linter must report all of GHA001 to GHA005 (a weakened linter fails); `exploit.py patched` must exit 1 with EXPLOIT FAILED (0 findings and payloads stayed data).
3. `exploit.py patched --legit`: the benign crash issue must still produce `gh issue edit 7 --add-label bug` with the title (including `"bad"`) intact.

Result here: **PASS**.

**Detection ideas:** run the linter (or zizmor, actionlint + shellcheck, Semgrep's Actions rules, Scorecard) on every PR touching `.github/`; protect `.github/workflows/` with CODEOWNERS; org-wide read-only default token, approval for first-time contributors' workflows, an allowlist of permitted actions; audit logs for fork runs touching secrets and unexpected pushes from Actions tokens; runner egress policy.

**Common mistakes:** leaving one `${{ github.event.* }}` in `run:` (often the `if [[ … ]]` line); quoting the pattern (`== "*crash*"` makes it literal, so the functional check fails); using `'$TITLE'` (single quotes print the literal text `$TITLE`); forgetting the PyYAML `on: → True` trap; no `permissions:` at either level (GHA003 still fires).

---

### Lab 12.3: Dependency confusion

[LAB.md](../modules/12-secure-sdlc-supply-chain/labs/dependency-confusion/LAB.md) · [SOLUTION.md](../modules/12-secure-sdlc-supply-chain/labs/dependency-confusion/SOLUTION.md) · [exploit/](../modules/12-secure-sdlc-supply-chain/labs/dependency-confusion/exploit/) · ★★☆☆☆ · 1 to 1.5 h · folder `modules/12-secure-sdlc-supply-chain/labs/dependency-confusion`

**Goal:** a toy package manager can reach two "registries" (JSON files): Acme's **internal** one and the **public** one. Get attacker code installed three ways, using only the powers a stranger on the internet has, then show the patched resolver refuses all three.

**The setup:**
- `registries/internal.json`: `acme-billing-utils` 1.4.2 and `@acme/billing-utils` 1.4.2. Only Acme CI can publish here.
- `registries/public.json`: `left-pad` 1.2.0 and 1.3.0, `express` 4.21.2. Anyone can publish any name not yet taken.
- `vulnerable/project/package.json` (app `acme-checkout` 3.1.0) wants `acme-billing-utils ^1.4.0`, `left-pad ^1.3.0`, `express ^4.21.0`.
- `vulnerable/project/resolver-config.json`: `"registries": ["internal", "public"]`, `"run_install_scripts": true`.
- The exploit edits **temporary copies** of the registries; install scripts are only **recorded, never executed**.

**Version ranges, in plain words:** `^1.4.0` means "at least 1.4.0 but below 2.0.0". A range says **which versions** are acceptable, not **who** may publish them.

**The bug** (`vulnerable/resolver.py`, **line 62**): for each dependency, it asks **every** registry for **every** version, keeps those that fit the range, and takes the **highest**, ignoring which registry it came from (`max(candidates, …)  # BUG: best version wins, any source`). No lockfile, no integrity check, and install scripts run (lines 65 to 69). This is how `pip --extra-index-url` and merged "virtual" Artifactory/Nexus repositories behave. A clean install looks right **today** only by luck: nobody has published the internal name publicly yet.

**The three attacks** (`exploit/exploit.py`):

| Attack | Real-world model | What the attacker does | Why the vulnerable resolver falls for it |
|---|---|---|---|
| **A. Dependency confusion** | Alex Birsan, 2021 | Publishes the internal name (both `acme-billing-utils` and `@acme/billing-utils`) on public at **1.99.0** and **99.0.0**, with a `postinstall` script | 1.99.0 is inside `^1.4.0` and higher than internal 1.4.2, so "highest wins" picks it |
| **B. Malicious new version** | ua-parser-js, 2021 | A hijacked maintainer publishes `left-pad` **1.3.1** | No lockfile: every fresh install drifts to the newest version in range |
| **C. Tampered artifact** | A compromised mirror or proxy | Same name, same version `express` 4.21.2, **different bytes** | No integrity hash: nothing notices the bytes changed |

**Why 1.99.0 and not 99.0.0?** 99.0.0 is outside `^1.4.0`, so it wouldn't be picked here. It's for victims with no range at all (`*`, `latest`, or a bare `pip install name`). Birsan used very high versions like 9000.0.0 for exactly those. **Ranges don't stop this attack; the attacker just publishes inside your range.**

**When the attacker code runs:** at **install** time, on the developer laptop or CI runner, **before** any test, linter or code review sees it.

**Real output against `vulnerable/`** (from `test.sh`, run while writing this sheet):
```
== attack A dependency confusion
  acme-billing-utils@^1.4.0 -> 1.99.0 from public
    > postinstall: node collect.js  # ATTACKER-CONTROLLED: sends hostname, env, ~/.npmrc to attacker
  left-pad@^1.3.0 -> 1.3.0 from public
  express@^4.21.0 -> 4.21.2 from public
  !! installed acme-billing-utils@1.99.0 from public, ran: node collect.js  # ATTACKER-CONTROLLED: ...
== attack B malicious new version
  acme-billing-utils@^1.4.0 -> 1.4.2 from internal
  left-pad@^1.3.0 -> 1.3.1 from public
  !! installed left-pad@1.3.1 from public, ran: node collect.js  # ATTACKER-CONTROLLED: ...
== attack C tampered artifact
  express@^4.21.0 -> 4.21.2 from public
  !! installed express@4.21.2 from public, ran: node collect.js  # ATTACKER-CONTROLLED: ...
attacks that got attacker code installed: 3/3
EXPLOIT SUCCEEDED
ok: vulnerable resolver picked the attacker's public package
```
Notice attack C: nothing in the log looks different. Same name, same version, same registry. Only the bytes changed.

**The fix** (`patched/resolver.py` + `patched/project/`):
1. **Scope → registry pinning.** The internal package is renamed `@acme/billing-utils`, and `resolver-config.json` has `"scopes": {"@acme/": "internal"}`, `"default_registry": "public"`. `registry_for()` (lines 57 to 61) returns **exactly one** registry per name. Real-world equivalents: `.npmrc` `@acme:registry=…`, a single pip `--index-url` proxy, Artifactory exclude patterns.
2. **Frozen lockfile** (`package-lock.json`, `lockfileVersion` 3): each package has `version`, `registry`, `resolved` URL and a `sha512` `integrity`. Install refuses (lines 78 to 90) if there's no lockfile, if a dependency isn't in it, if the lockfile's registry differs from the policy's, or if the locked version doesn't fit the range. Versions only change when someone runs `--lock` and the diff is reviewed.
3. **Integrity check.** `integrity()` (lines 51 to 54) is a SHA-512 over the canonical JSON of the whole artifact, **code and scripts**. A mismatch aborts the install (lines 106 to 109). Fail closed.
4. **Scripts off.** `"run_install_scripts": false`, `"allow_scripts": []`; scripts run only if allowlisted (lines 111 to 117).
5. **Detection signal.** If the name also exists on another registry, it logs a SECURITY WARNING (lines 94 to 97) but **never** changes the result.

**Real output against `patched/`:**
```
== attack A dependency confusion
  SECURITY WARNING: '@acme/billing-utils' also exists on 'public' (versions ['1.99.0', '99.0.0']); ignored, '@acme/billing-utils' is pinned to 'internal'
  @acme/billing-utils@^1.4.0 -> 1.4.2 from internal (integrity ok)
  left-pad@^1.3.0 -> 1.3.0 from public (integrity ok)
  express@^4.21.0 -> 4.21.2 from public (integrity ok)
  attack had no effect: only trusted artifacts installed
== attack B malicious new version
  note: left-pad ['1.3.1'] available on public; staying on locked 1.3.0
  attack had no effect: only trusted artifacts installed
== attack C tampered artifact
  install refused: express@4.21.2: INTEGRITY MISMATCH from 'public'
      expected sha512-Rc+B6xpqAvCB7QkP8mdJjVqssQXi+FGsc...
      got      sha512-kpE1Gj1QFZ5cgOjEjhFzC8Rh8hbC0KLBY...
attacks that got attacker code installed: 0/3
EXPLOIT FAILED
ok: patched resolver refused every attack
== functional check vs patched
functional check passed: {'@acme/billing-utils': ('1.4.2', 'internal'), 'left-pad': ('1.3.0', 'public'), 'express': ('4.21.2', 'public')}
PASS: dependency confusion works on vulnerable, blocked on patched
```

**Which control stops which attack:**

| Attack | Scope pinning | Frozen lockfile + integrity | Scripts off |
|---|---|---|---|
| A. Dependency confusion | **Stops it**: public is never asked for `@acme/*` | **Stops it** if the lock predates the attack (registry and hash differ) | Limits it to code that runs when the package is `require`d |
| B. Malicious new version | No (`left-pad` legitimately lives on public) | **Stops it**: stays on locked 1.3.0 until someone bumps it | Limits it |
| C. Tampered artifact | No | **Stops it**: integrity mismatch | Limits it |

**"Is the lockfile alone enough?"** (LAB step 5, answered in SOLUTION Step 6):
- **(a) Lock made before the attack, no scope pinning:** blocked. The install refuses with `lockfile says registry 'internal', policy says 'public'`, because the reviewed lock remembers where the package came from.
- **(b) Lock regenerated after the attacker published, no scope pinning (TOFU):** the lock **faithfully pins the attacker's 1.99.0 from public**, hash and all, and installs report `integrity ok`. Only "scripts off" (the `postinstall` is skipped) and a sharp-eyed reviewer spotting a public `resolved` URL for an internal package limit the damage. The malicious code is still installed and runs when imported.
- **(c) Same, with scope pinning:** even a fresh lock resolves `@acme/billing-utils` 1.4.2 from internal. **That's why you need both.**

**What it still does NOT cover:**
- TOFU (case b above).
- A malicious version **you** lock in during a routine update (event-stream / flatmap-stream). Mitigate with a release-age **cooldown** (npm `--before`, pnpm and Renovate `minimumReleaseAge`), diff review of new deps, malware feeds (Socket, OpenSSF Package Analysis), provenance (`npm audit signatures`).
- Code that runs at **import** or **build** time.
- A compromised **internal** registry (pinning trusts it completely).
- Typosquats you add on purpose (the lock pins them faithfully).

**Signing vs hashing** (check-your-understanding Q5): a hash only says "the same bytes as last time". A **signature** says "Acme's build system produced these bytes", so it lets you trust a brand-new version you've never seen.

**What test.sh checks:**
1. **Lockfile consistency:** regenerates the lock from the **clean** registries in a temp folder and diffs it against the committed `package-lock.json`, so the patched side can't pass with a stale or hand-edited lock.
2. `exploit.py vulnerable` exits 0 with EXPLOIT SUCCEEDED **and** the output contains `acme-billing-utils@1.99.0 from public`.
3. `exploit.py patched` exits 1 with EXPLOIT FAILED.
4. `exploit.py patched --legit`: a normal install still gives `@acme/billing-utils` 1.4.2 from internal, `left-pad` 1.3.0 and `express` 4.21.2 from public.

Result here: **PASS**.

**Detection ideas:** export every internal package name and check **daily** whether it exists on npm, PyPI, RubyGems, NuGet, Maven Central (any hit is an incident), and claim your scope/org on each public registry; alert in proxy logs when internal names reach the public upstream, or when a package's resolved URL changes registry between lockfile versions; in CI, fail on `resolved` URLs outside allowed hosts (`lockfile-lint --allowed-hosts`) and on integrity errors (never "fix" by deleting the lock); egress allowlists at build time, since most malicious install scripts exfiltrate over HTTPS or DNS right away.

**Common mistakes:** editing `package.json` or a registry without regenerating the lock (`--lock`) and reviewing the diff; a scope prefix that doesn't match (`@acme` vs `@acme/`, or the dependency still unscoped); locking after the attacker published without scope pinning; regenerating a lock from modified registries (the digest is over canonical JSON).

---

### Project 12 (portfolio): pipeguard

[project.md](../modules/12-secure-sdlc-supply-chain/project.md). Build **`pipeguard`**, a supply-chain posture scanner plus a verify-before-deploy gate. It answers three questions most organizations can't: *what is in our software, how was it built, and would we notice if that changed?*

**Must have:**
1. **Repo scanner** with file/line and fix advice:
   - **Actions:** Lab 12.2's rules, plus `persist-credentials` and `secrets: inherit` checks.
   - **Dependencies:** missing lockfile, lockfile not enforced in CI (`npm install` vs `npm ci`, missing `--require-hashes`), `--extra-index-url`, unscoped internal-looking names, `resolved` URLs on unexpected hosts, packages with install scripts.
   - **Containers/IaC:** `FROM` without a digest, `curl | sh` without hash verification.
   - **Secrets:** gitleaks or a built-in regex + entropy detector, on the diff and on history.
2. **Taint-based SAST hook:** Lab 12.1's analyzer (or Semgrep) on changed Python files, merged into the same report.
3. **Output:** text, JSON and **SARIF 2.1.0** (for GitHub code scanning).
4. **Diff mode:** given base and head refs, report only **new** findings (what makes it usable as a PR check).
5. **Attest and verify:** a demo release workflow builds an image, makes a CycloneDX SBOM (syft), signs it and attaches SBOM + SLSA provenance (cosign keyless or `actions/attest-build-provenance`); then `pipeguard verify <image@digest>` checks signer identity, provenance (builder, repo, ref) and SBOM presence against a policy file.
6. **Test suite** with fixture repos: vulnerable → findings, patched → clean.

**Nice to have:** org mode via the GitHub API (default token permissions, fork-PR approval policy, allowed actions, repo risk ranking); reachability-aware SCA (OSV-Scanner or `govulncheck`, emitting OpenVEX for unreachable ones); auto-fix (rewrite `@vN` to SHA + `# vN`, move `${{ github.event.* }}` into `env:`); a Kyverno or Sigstore policy-controller policy generated from the same policy file; a daily dependency-confusion monitor for your internal names.

**Milestones:** (1) workflow rules + SARIF uploaded from Actions; (2) dependency rules with Lab 12.3 fixtures; (3) SAST + secrets integration into one finding model; (4) diff mode and baselines, zero noise on unchanged code; (5) attest and verify with OIDC (`id-token: write`), keyless signing and an identity-bound policy, **shown rejecting an image built on a laptop and pushed by hand**; (6) a write-up with threat model, design decisions, rule precision measured by hand on **10 to 20 real public repos**, and limitations.

**A great version:** every rule has a fixture, a rationale linked to a real incident and a measured false-positive rate; findings give the exact line, why it matters and a copy-paste fix; verify is **fail-closed and identity-bound** (exact workflow path and ref); it dogfoods itself (passes its own scan, pins its own actions, ships signed releases); and it states its limits.

**Interview pitch:** "I built a scanner for the ways pipelines actually get compromised (expression injection, `pull_request_target`, mutable action tags, dependency confusion) and tied each rule to a real incident like tj-actions or Ultralytics." Be candid: "Provenance tells me *how* something was built, not whether the source was benign. xz-utils would have passed my verify step."

---

## 5. Commands to remember

All lab commands run from the lab's own folder, on the Mac, the `lab` VM or the container (standard-library Python, no network, no root).

| Command | What it does | Where |
|---|---|---|
| `bash test.sh` | Run one lab's full check (prints PASS/FAIL) | Lab folder, anywhere |
| `make test-labs M=12` | Run all three Module 12 lab tests | Repo root (`lab` VM or Mac) |
| `python3 -c "import ast; print(ast.dump(ast.parse('db.execute(\"SELECT \" + q)'), indent=2))"` | See the AST of a line of code | Anywhere |
| `python3 exploit/taint_check.py vulnerable/app.py` | Run the Lab 12.1 analyzer (exit 1 = findings) | `taint-checker/` |
| `python3 exploit/selftest.py` | The 13 taint-semantics cases | `taint-checker/` |
| `semgrep --config rules/ vulnerable/ patched/` / `semgrep --test rules/` | Run / test the Semgrep rules | `taint-checker/`, if Semgrep installed |
| `python3 exploit/lint_workflows.py vulnerable/workflows` | Run the Actions linter (exit 0 clean, 1 findings, 2 error) | `actions-injection-lint/` |
| `LINT_PARSER=mini` / `pyyaml` / `auto` | Choose the linter's YAML parser | `actions-injection-lint/` |
| `python3 exploit/simulate_runner.py <workflow> <event> <event.json>` | Replay how the runner expands `${{ }}` and runs bash | `actions-injection-lint/` |
| `git ls-remote https://github.com/actions/checkout refs/tags/v4.2.2` | Resolve an action tag to its commit SHA before pinning | Anywhere with network |
| `python3 vulnerable/resolver.py vulnerable/project registries` | A clean install with the vulnerable resolver | `dependency-confusion/` |
| `python3 patched/resolver.py --lock patched/project registries` | Regenerate the lockfile (then review the diff) | `dependency-confusion/` |
| `npm ci --ignore-scripts` | Frozen install, no install scripts | Real projects |
| `pip install --index-url <proxy> --require-hashes -r requirements.txt` | One index, hash-checked install | Real projects |
| `pip install --only-binary=:all: --require-hashes -r requirements.txt` | Wheels only: no `setup.py` runs | Real projects |
| `pnpm install --frozen-lockfile` / `yarn install --immutable` / `uv sync --locked` / `cargo build --locked` / `terraform init -lockfile=readonly` | Frozen installs in other ecosystems | Real projects |
| `GOFLAGS=-mod=readonly` | Go: don't modify `go.mod`/`go.sum` during builds | Real projects |
| `pre-commit autoupdate --freeze` | Pin pre-commit hooks to commit SHAs | Real repos |
| `gitleaks` (via pre-commit) | Scan for secrets | Developer laptop, CI |
| `git filter-repo` | Rewrite history **after** rotating a leaked secret | Real repos |
| `syft`, `cdxgen`, `trivy sbom` | Generate an SBOM at build time | CI |
| `cosign sign` (keyless) / `cosign verify … --certificate-identity … --certificate-oidc-issuer https://token.actions.githubusercontent.com` | Sign / verify an image by digest with an identity policy | CI / deploy |
| `npm publish --provenance` / `npm audit signatures` | Publish with / check npm provenance | CI / anywhere |
| `govulncheck ./...` | Go reachability-aware vulnerability scan | Go projects |
| `diffoscope a b` | Explain why two build outputs differ | Linux (`lab` VM) |
| `lockfile-lint --allowed-hosts …` | Check lockfile `resolved` hosts, HTTPS, integrity | CI |
| `zizmor`, `actionlint` | Lint GitHub Actions workflows | CI / anywhere |

---

## 6. Defense in depth

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| Secure code review + checklist | Source | Logic/authz bugs, risky designs, bad deps added | Volume (can't see every line); what reviewers don't know |
| SAST (Semgrep/CodeQL), diff-aware | Source/CI | Known injection patterns, banned APIs, paved-road violations | Business logic, authz, config, runtime behaviour |
| SCA + reachability + VEX | Dependencies | Known-vulnerable components, ordered by real exposure | Malicious packages with no CVE; zero-days |
| Secret scanning (pre-commit + push protection + CI) | Developer/source | Credentials entering git | Secrets in logs, images, tickets; already-leaked secrets (**rotate!**) |
| Lockfiles + integrity hashes, frozen installs | Dependencies | Silent upgrades, tampered mirrors, most confusion | Malicious versions you deliberately lock |
| Scoped registries / single proxy index | Dependencies | Dependency confusion | Typosquats you install on purpose; a compromised internal registry |
| Install scripts off | Build | Install-time payloads (ua-parser-js style) | Import-time and build/test-time payloads |
| Cooldown + new-dependency review | Dependencies | Fresh malicious releases (most are caught within days) | Slow, patient attacks (xz-utils) |
| Least-privilege `GITHUB_TOKEN`, `persist-credentials: false` | CI | Repo takeover from an injected step | Theft of other secrets the job holds |
| Passing untrusted contexts via `env:` | CI | Expression injection | Argument injection; `eval` of env values |
| No PR code under `pull_request_target`; ephemeral runners | CI | Poisoned pipeline execution with secrets; runner persistence | Malicious code in **trusted** branches |
| OIDC with tight `sub` conditions | CI → cloud | Long-lived key theft; other repos assuming your role | Malicious code running in the trusted branch/environment |
| Pin actions/images by SHA/digest | CI/deploy | Repointed tags (tj-actions) | Malicious code at the pinned commit; unpinned transitive fetches |
| Signing (Sigstore) + identity-bound verification | Artifact | Tampering after build; unofficial artifacts | A compromised builder or source signing bad code "legitimately" |
| SLSA L3 provenance + isolated builders | Build | Forged provenance, cross-build contamination | Malicious source or dependencies |
| Reproducible/hermetic builds + independent rebuild | Build | Build-server implants (SolarWinds), tarball-vs-git drift (xz) | Malicious code committed to the source |
| Admission policy at deploy | Runtime | Unsigned, unverified or unknown images running | Anything that passed the policy legitimately |
| Runner egress allowlists + anomaly detection | CI/runtime | Exfiltration from builds (Codecov, tj-actions) | Exfiltration via allowed hosts (e.g. GitHub itself) |

---

## 7. Common mistakes

1. **Scanners in blocking mode on day one.** Thousands of old findings block every PR, so the scanner gets switched off. Start advisory and diff-only, then baseline and burn down.
2. **Measuring the program by finding counts.** "We closed 4,000 SCA alerts" is mostly unreachable transitive noise. Measure mean time to fix **reachable, exploitable** issues, and paved-road coverage.
3. **`${{ github.event.* }}` directly in `run:`.** The single most common Actions vulnerability. Always go through `env:`.
4. **`pull_request_target` + checking out the PR head** "because the tests need secrets". Split the workflow (`pull_request` + `workflow_run`).
5. **Pinning by tag and calling it pinned.** `@v4` is a pointer someone else controls.
6. **No `permissions:` block**, so jobs inherit a read-write default.
7. **Static cloud keys in CI secrets** when OIDC is available, or OIDC trust policies with no `sub` condition or a wildcard.
8. **`npm install` instead of `npm ci`** in CI, and deleting the lockfile to "fix" an integrity error.
9. **`--extra-index-url` for internal packages.** That's dependency confusion by configuration.
10. **Rewriting git history after a secret leak instead of rotating** the secret.
11. **Generating SBOMs nobody uses.** Useful only if attached to the artifact digest, stored, and queryable during the next Log4Shell.
12. **`cosign verify` without an identity constraint**, or verifying a tag and then deploying the tag.
13. **Self-hosted runners on public repos**, or persistent runners shared across trust levels.
14. **Treating "not reachable" as "not vulnerable" forever**, without recording the reasoning (VEX) or revisiting it when the code changes.
15. **Adding a dependency for a one-liner.** Every dependency is a new set of maintainers with commit access to your production. `left-pad` and `tj-actions/changed-files` were both replaceable with a few lines.

---

## 8. Interview questions, with short answers

**1. How would you review a pull request for security?**
Start with context: what it does, which service and data, who can call it. List the attack surface it adds (routes, handlers, consumers, deserializers, uploads, workflow triggers). For each entry point, find the trust boundary and follow untrusted input to sinks (SQL, shell, templates, paths, URLs, redirects, HTML). Check authorization on every object access, including error paths and bulk endpoints, by comparing with sibling endpoints. Then state and races, secrets and crypto, new dependencies and CI changes, failure behaviour. Write findings as impact + exploit sketch + exact fix + test; separate blockers from nits. Scale with CODEOWNERS, a PR checklist, and SAST for pattern bugs.

**2. How does taint analysis work?**
Parse code to an AST/IR with a control-flow graph; mark values from **sources** as tainted; spread taint through assignments, string operations, containers and calls (function summaries for cross-function flow). If tainted data reaches a **sink** position (SQL text, shell command, template, path, URL), report it with the trace. **Sanitizers** remove taint and are sink-specific (`int()` for SQL, `html.escape` for HTML). Trade-offs: flow and path sensitivity, interprocedural depth, library modelling. Practical tools are deliberately unsound to stay precise.

**3. Semgrep or CodeQL?**
Semgrep: code-like patterns on a generic AST, no build, seconds to run, short YAML rules anyone can write. Ideal for org-specific guardrails, banned APIs, pre-commit and PR checks; free taint mode is intraprocedural. CodeQL: builds a full database of the program (watches compilation for compiled languages), queried in QL with global dataflow. Better for deep variant analysis across a big codebase, slower and harder to learn. Many teams run both.

**4. Your SCA tool reports 600 vulnerabilities. How do you prioritize?**
Deduplicate by package and version. Is it in the shipped artifact (runtime vs dev dependency, in the final image)? Is the vulnerable function reachable (call-graph analysis, `govulncheck`)? Exploited in the wild (KEV) or likely (EPSS)? Internet-facing, sensitive data? Reachable + KEV + internet-facing = fire drill; unreachable = routine automated updates. Record "not affected" as VEX with a justification and revisit when code changes. Fix the pipeline too: automated update PRs with good tests keep the backlog small.

**5. What is dependency confusion and how do you prevent it?**
When a build can resolve from both internal and public registries, an attacker publishes your internal name publicly with a version the resolver prefers (higher, inside your range); merged resolvers install it and its install script runs. Prevent: exactly one source per name (npm scope pinned in `.npmrc`; one `--index-url` proxy that serves internal names only from internal; Artifactory/Nexus exclude patterns); register your scope/org publicly; lockfiles with resolved URL and integrity in frozen mode; monitor for your internal names appearing publicly.

**6. Explain GitHub Actions expression injection and the fix.**
`${{ }}` is evaluated by the runner and pasted into the `run:` script **text**, which bash then parses. If it's attacker-controlled (issue title, PR body, comment, branch name, commit message), shell syntax in it runs with the job's token and secrets. Quoting doesn't help; the attacker includes the quote. Fix: `env: TITLE: ${{ … }}` and use `"$TITLE"`; bash expands it as data, once. Add least-privilege `permissions:`, and lint for it (zizmor, actionlint, Scorecard).

**7. Why is `pull_request_target` dangerous, and how do you build fork PRs safely?**
It runs the base branch's workflow with secrets and a write token. Fine for labelling; but checking out the PR head and running anything from it (install scripts, `make`, tests, local actions, config files) gives the fork author code execution with those secrets. Safe pattern: build and test under `pull_request` (read-only, no secrets, ephemeral runner), upload results as an artifact, and do privileged work in a separate `workflow_run` workflow that treats the artifact as untrusted data. If you gate on maintainer approval, pin the approved SHA. Beware cache poisoning (an unprivileged run writing a cache a privileged run restores).

**8. How does OIDC from CI to cloud work, and what's the classic misconfiguration?**
The job gets a signed JWT from GitHub's issuer (`token.actions.githubusercontent.com`) with claims like `sub=repo:acme/shop:environment:production`, `aud`, `ref`, `workflow`, `sha`. The cloud STS verifies it against the issuer's public keys, evaluates the role's trust conditions, and returns short-lived credentials. No long-lived keys to steal. Classic mistake: checking only `aud`, or a wildcard `sub` (`repo:acme/*` or `*`), so any repo (sometimes any GitHub user) can assume the role. Fix: an exact `sub`, bound to a protected environment with required reviewers, plus a least-privilege role.

**9. Why pin actions to a SHA, and what doesn't it protect against?**
A tag is resolved at run time and can be moved by whoever controls the repo or a stolen token; tj-actions/changed-files (March 2025) had its tags repointed to a secret-dumping commit. A full 40-character SHA is immutable. It doesn't protect against malicious or vulnerable code **at** the pinned commit, composite/Docker actions that fetch unpinned things, or fork-network SHAs reachable through the parent's URL. Pair with Dependabot/Renovate, review of what you pin, an allowlist of actions, and least-privilege tokens.

**10. What is SLSA, and what does Build L3 buy over L1?**
An OpenSSF framework of incremental supply-chain requirements; the Build track is about provenance. L1: provenance exists (inventory, trivially forged). L2: a hosted platform generates and signs it (detects tampering after the build and laptop builds pretending to be CI). L3: hardened platform, builds isolated, signing material out of reach of build steps, so even a compromised step can't forge provenance or poison another build. It says nothing about whether source or dependencies were benign: xz-utils would have had perfect provenance.

**11. Explain keyless signing with Sigstore. What are you trusting?**
The signer makes a temporary key pair, authenticates to Fulcio with an OIDC token, and gets a ~10-minute certificate binding the key to that identity (repo, workflow, ref). It signs the digest, uploads signature + certificate to Rekor (an append-only Merkle-tree log), and discards the key. Verification checks the chain to Fulcio's root, the signature, the Rekor inclusion proof and that the timestamp falls inside the certificate's validity, and, critically, that the identity matches your policy. You trust the OIDC issuer, Fulcio, and the log's append-only property (which you can monitor). Without an identity policy, it proves only that *someone* signed.

**12. SBOM vs VEX; CycloneDX vs SPDX?**
SBOM = what's in an artifact (components, versions, purls, hashes, licences, graph). VEX = whether specific CVEs actually affect a product (`not_affected` + justification, `affected`, `fixed`, `under_investigation`), so scanners can suppress with an auditable reason. CycloneDX (OWASP, ECMA-424) came from security and natively supports VEX, services and ML-BOMs. SPDX (Linux Foundation, ISO/IEC 5962) came from licence compliance; 3.0 adds security profiles. Either works if generated at build time from the real artifact, attached to the digest, and actually queried.

**13. Pick two of SolarWinds, Codecov, xz-utils, event-stream: what failed and what would have stopped it?**
**SolarWinds:** build integrity; malware on the build server injected SUNBURST during compilation and the result was signed with the real certificate. Isolated, ephemeral, hermetic builders (SLSA L3), reproducible builds checked by an independent rebuilder, egress-restricted build networks. **xz-utils:** patient takeover of maintainership; payload hidden in test fixtures and a build-script change present only in tarballs. Build from git, diff tarballs against tags, reproducible builds, scrutiny of binary test files and m4 changes; deeper fix: fund maintainers. **Codecov:** a leaked credential let attackers modify a script customers piped into bash, which sent CI secrets out. Hash/signature verification, OIDC, runner egress allowlists. **event-stream:** handover to an attacker who added a malicious transitive dependency. Dependency-diff review, cooldowns, lockfiles.

**14. What is a reproducible build and why does it matter?**
Same source + same instructions → bit-for-bit identical output, by anyone. That turns "trust the vendor's build server" into "verify by rebuilding": an implant inserted during the build (SolarWinds) or a release that doesn't match its source (xz tarballs) shows as a hash mismatch. Achieved by removing non-determinism: timestamps (`SOURCE_DATE_EPOCH`), file order, embedded paths (`-trimpath`, `-ffile-prefix-map`), locale/timezone, unpinned toolchains, randomness. Hermetic builds make it practical; `diffoscope` explains mismatches.

**15. A developer pushed an AWS key to a public repo 20 minutes ago. What do you do?**
Assume it's compromised (bots scrape within minutes). First deactivate/rotate the key and replace it wherever it's legitimately used. Then investigate in CloudTrail every call with that key ID since the push (and before, in case it leaked elsewhere): `sts:GetCallerIdentity`, IAM changes, new keys or users, EC2 launches (crypto-mining), S3 reads; contain anything found (Module 17). Only then clean history (`git filter-repo`), knowing forks and caches persist. Afterwards fix the cause: pre-commit scanning, push protection, and OIDC/workload identity so there's no static key to leak.

---

## 9. If you remember nothing else

1. **Your product is everything that touches the build.** Walk the factory left to right (developer, source, build, dependencies, artifact, deploy) and name the attacker and the cheapest control at each edge.
2. **Verify content and process, not the channel.** HTTPS proves who served it, not what it is. Use hashes, signatures and provenance, checked at the point of use, and **deploy by digest, never by tag**.
3. **CI is production.** A job that runs strangers' text or code next to secrets is a remote-code-execution endpoint. Use `pull_request` for untrusted code, `env:` for untrusted text, `permissions: {}` plus the minimum, `persist-credentials: false`, ephemeral runners.
4. **Pin by SHA, lock by hash.** Tags and version ranges are pointers other people control. Lockfiles + integrity + frozen installs (`npm ci`) stop silent upgrades and tampered mirrors, but a lockfile is TOFU.
5. **Every name gets exactly one registry.** Scope pinning stops dependency confusion; `--extra-index-url` causes it. You need **both** scope pinning and a lockfile.
6. **Install scripts are code** that runs before anyone looks. Turn them off by default; know that import-time code still runs.
7. **Long-lived secrets are the prize.** Replace them with OIDC and tight `sub` conditions bound to protected environments. If one leaks: **rotate first, then clean**.
8. **SAST = source → sink without the right sanitizer.** Sanitizers are sink-specific; precision beats recall; diff-aware and block only on high-confidence rules; model your own sanitizers.
9. **SBOM = what's in it; VEX = does the CVE matter; SLSA = how it was built; Sigstore = who signed it.** And `cosign verify` without an identity policy proves nothing.
10. **No single control covers source compromise.** Provenance and signing can't tell you the source was benign (xz-utils). Review, cooldowns, reproducible builds and supporting maintainers fill that gap. And practise only on systems you own: a "test" package on a public registry hits real people.
