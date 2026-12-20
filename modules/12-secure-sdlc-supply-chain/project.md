# Project 12 — `pipeguard`: a supply-chain posture scanner and verify-before-deploy gate

## Problem statement
Most organizations can't answer three questions about their own software: *what is in it* (dependencies, actions, base images), *how was it built* (by which pipeline, from which commit, with what privileges), and *would we notice if any of that changed*? Build `pipeguard`, a tool that scans a repository (or a GitHub org) for supply-chain and CI/CD weaknesses, produces signed evidence for clean builds, and enforces a policy at deploy time. It turns this module into something a platform team could adopt.

## Requirements
**Must have**
1. **Repo scanner** that reads a checkout and reports, with file/line and fix advice:
   - GitHub Actions: Lab 12.2's rules (expression injection, `pull_request_target` + head checkout, missing/excessive `permissions:`, unpinned actions, self-hosted runners on outsider triggers), plus `persist-credentials` and `secrets: inherit` checks.
   - Dependencies: missing lockfile, lockfile not enforced in CI (`npm install` vs `npm ci`, missing `--require-hashes`), `--extra-index-url`, unscoped internal-looking names, `resolved` URLs on unexpected hosts, packages with install scripts.
   - Containers and IaC: `FROM` without a digest, `curl | sh` in Dockerfiles and CI scripts without hash verification.
   - Secrets: integrate gitleaks or a built-in regex+entropy detector, on the diff and on history.
2. **Taint-based SAST hook**: run Lab 12.1's analyzer (or Semgrep with your rule pack) on changed Python files and merge its results into the same report.
3. **Output formats**: human-readable text, JSON, and **SARIF 2.1.0**, so results appear in GitHub code scanning.
4. **Diff mode**: given a base and head ref, report only *new* findings, which is what makes it usable as a PR check.
5. **Attest & verify**: in a demo release workflow, build a container image, generate a CycloneDX SBOM (syft), sign the image and attach SBOM + SLSA provenance with cosign keyless or `actions/attest-build-provenance`. Then provide `pipeguard verify <image@digest>`, which checks the signature identity, provenance (builder, repo, ref) and SBOM presence against a policy file.
6. **Test suite** with fixture repos: vulnerable → findings; patched → clean (the same ground-truth idea as the labs).

**Nice to have**
- Org mode: use the GitHub API to scan every repo, check org settings (default token permissions, fork-PR approval policy, allowed actions) and rank repos by risk.
- Reachability-aware SCA: call OSV-Scanner or `govulncheck` and annotate findings as reachable/unreachable. Emit OpenVEX for the unreachable ones, with evidence.
- Auto-fix: rewrite `uses: x@vN` to the resolved SHA with a `# vN` comment, and move `${{ github.event.* }}` from `run:` into `env:`.
- A Kyverno or Sigstore policy-controller policy generated from the same policy file, to enforce it in a cluster.
- Dependency-confusion monitor: given a list of internal package names, check npm/PyPI daily and alert on public look-alikes.

## Architecture sketch
```
               ┌──────────── pipeguard scan <path> [--base ref --head ref] ─────────────┐
 repo checkout ─┤ collectors: workflows │ manifests+lockfiles │ Dockerfiles │ secrets │ py │
               └──────┬───────────────────────┬────────────────────┬──────────────────────┘
                      ▼                       ▼                    ▼
               rule engine (each rule: id, severity, confidence, fix, references)
                      │                                  └── external tools (semgrep, gitleaks, osv-scanner)
                      ▼
               findings ─► baseline/diff filter ─► reporters: text │ JSON │ SARIF

 release workflow:  build ─► image@sha256 ─► syft SBOM ─► cosign sign + attest (provenance, SBOM)
 deploy gate:       pipeguard verify image@sha256 --policy policy.yaml
                      ✔ signer identity  ✔ provenance builder/repo/ref  ✔ SBOM  ✔ vuln policy (+VEX)
```

## Milestones
1. **Workflow rules + SARIF**: port the Lab 12.2 linter, add two rules, emit valid SARIF, and upload it from a GitHub Actions job in your own repo.
2. **Dependency rules**: lockfile presence and enforcement, registry configuration, `lockfile-lint`-style host checks, install-script detection. Add fixtures from Lab 12.3.
3. **SAST + secrets integration**: run the taint checker or Semgrep and gitleaks and normalize their results into your finding model.
4. **Diff mode and baselines**: make it a fast PR check with zero noise on unchanged code.
5. **Attest & verify**: a release workflow with OIDC (`id-token: write`), keyless signing, SBOM and provenance attestations, and `pipeguard verify` with an identity-bound policy. Show it rejecting an image built on a laptop and pushed manually.
6. **Write-up**: a README with threat model, design decisions, rule precision measured on 10–20 real public repos (count true and false positives by hand), and limitations.

## What a great version looks like
- Every rule has a test fixture, a documented rationale linked to a real incident, and a measured false-positive rate.
- Findings are *actionable*: exact line, why it matters, a copy-pasteable fix.
- The verify step is fail-closed and identity-bound (exact workflow path and ref, not "any GitHub signer"), and you can show the rejection cases.
- You dogfood it: `pipeguard`'s own repo passes its own scan, pins its own actions, and ships signed releases with provenance.
- Clear statement of limits: what it can't see (runtime behaviour, malicious code in pinned commits, compromised maintainers) and which complementary controls cover those gaps.

## How to talk about it in an interview
- "I built a scanner for the ways pipelines actually get compromised (expression injection, `pull_request_target`, mutable action tags, dependency confusion) and tied each rule to a real incident like tj-actions or Ultralytics."
- Explain the precision work: why you made it diff-aware, how you measured false positives on real repos, and which rules you demoted from blocking to advisory.
- Walk through the attest-and-verify flow: OIDC → Fulcio cert → Rekor → identity-bound `cosign verify` at deploy, and why verifying *by digest with an identity policy* is what makes it meaningful.
- Be candid about limits: "Provenance tells me *how* something was built, not whether the source was benign. xz-utils would have passed my verify step, which is why the scanner and review processes still matter."
