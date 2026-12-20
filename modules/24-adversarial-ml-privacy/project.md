# Project 24: ML Privacy & Robustness Audit Toolkit

## Problem statement

Teams ship models trained on sensitive data (health, finance, support tickets, code) and deploy
ML-based security controls, with no routine testing for privacy leakage or adversarial
robustness. Existing research tools are powerful but hard to put in CI. Build a **CI-friendly audit
toolkit** that, given a model (or a prediction API) and data, produces a privacy and robustness
report: membership inference risk at low FPR, memorization/canary exposure, extraction cost
estimates for the API's output format, and adversarial robustness under a declared threat model.
It also enforces thresholds as a gate.

## Requirements

### Must have
1. **Adapters:** scikit-learn models, PyTorch models, and black-box HTTP prediction APIs
   (configurable output: label, top-k, probabilities).
2. **Membership inference:** threshold attack and shadow-model attack (extend Lab 24.2), with
   LiRA-style per-example scores if shadow budget allows. Report TPR at FPR = 0.1% and 1%, AUC, and
   the most-exposed records (for review, not publication).
3. **Robustness:** FGSM/PGD for differentiable models under declared Lp budgets; for black-box,
   a decision-based attack (HopSkipJump-style) with a query budget. Report ASR vs ε curves.
4. **Extraction cost estimate:** given the API output format, simulate equation solving (if
   probabilities), boundary search and surrogate training (extend Lab 24.3); report fidelity vs
   queries.
5. **Report + gate:** Markdown/HTML report, JSON results, and CLI exit codes for CI with
   thresholds (`--max-mi-tpr-at-1pct-fpr 0.05`, `--max-asr-at-eps 0.5:0.2`).

### Should have
6. **Canary pipeline for generative models:** insert canaries in fine-tuning data, compute
   exposure after training, and test extraction by sampling.
7. **DP training helpers:** wrappers around Opacus with an accountant, reporting (ε, δ) next
   to MI results, so teams see the theory/practice gap.
8. **API monitoring module:** a middleware that implements Lab 24.3's query auditing (near-duplicate
   and OOD detection per key) with metrics export.

### Nice to have
9. Problem-space constraints for security models (feature cost model: which features the
   attacker can change and at what cost).
10. Comparison mode across model versions (did the new model regress on privacy?).

## Architecture sketch
```
 config (model adapter, data refs, threat model, thresholds)
        │
        ▼
 ┌───────────── audit runner ─────────────┐
 │ MI attacks │ robustness │ extraction sim │ canary/memorization
 └─────┬──────────────┬──────────┬────────┘
       ▼              ▼          ▼
   results store (JSON) ─► report generator ─► CI gate (exit code)
                                         └─► dashboard (trends across versions)
```

## Milestones
1. **Week 1:** adapters + threshold/shadow MI + report skeleton; reproduce Lab 24.2 numbers.
2. **Week 2:** robustness (FGSM/PGD, decision-based) with ε curves; reproduce Lab 24.1.
3. **Week 3:** extraction simulator + API monitoring middleware; reproduce Lab 24.3.
4. **Week 4:** canaries for a small LM fine-tune, DP helpers, CI gate, docs.

## What a great version looks like
- Results reported with confidence intervals and the attack's assumptions stated, so nobody reads
  "MI AUC 0.52" as "private".
- Runs in minutes for small models (sampling strategies documented) with a "deep" mode for
  release audits.
- Handles sensitive outputs responsibly (most-exposed records shown only to authorized users,
  never in CI logs).
- Clear guidance in the report: what to change (regularization, DP, dedup, output format) for
  each finding.

## How to talk about it in an interview
"I built a toolkit that treats privacy and robustness like test coverage: measured on every model
version, with thresholds in CI. The key design choices were reporting MI at low false-positive
rates (where real harm happens), stating threat models explicitly for robustness, and modelling
extraction cost per API output format, which turned 'should we return probabilities?' into a
number." Be ready to explain DP vs empirical MI, why adaptive evaluation matters, and the cost
of shadow models.
