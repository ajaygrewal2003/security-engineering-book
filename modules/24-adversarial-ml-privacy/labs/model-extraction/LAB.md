# Lab 24.3: Model extraction through a prediction API

**Difficulty:** Intermediate · **Time:** 75 min · **Ports:** 22240 (vulnerable), 22241 (patched)

## Goal
A company sells access to a proprietary scoring model (20 features → approve/deny) behind
`POST /predict`. The vulnerable API returns full-precision probabilities with no limits. You will:

1. Clone the model **exactly** with **21 queries** by equation solving (Tramèr et al. 2016).
2. Patch: **label-only outputs**, a **per-key quota**, and **query auditing** that detects
   boundary-search and out-of-distribution probing and suspends the key.
3. Measure how much worse the clone gets, and how much it would cost to get it back.

## The math
```
 p = σ(w·x + b)   ⇒   logit(p) = ln(p/(1−p)) = w·x + b      (linear in the d+1 unknowns)
 d+1 queries with independent x  ⇒  solve [x | 1]·[w; b] = logit(p)   ⇒ exact (w, b)
```
Full-precision probabilities leak a whole linear equation per query. Rounding to 2 decimals
leaks less, label-only leaks one bit, and then the attacker needs boundary search or many
samples. Neural networks fall to similar (harder) attacks: Jagielski et al. 2020 (high-fidelity
extraction), Carlini et al. 2020/2024 (cryptanalytic extraction, and "Stealing Part of a
Production Language Model", which recovered the final projection layer of production LLMs
through logit-bias APIs).

## Steps
1. `bash test.sh` once, then run the exploit by hand against 22240.
2. In `patched/server.py`, return labels only. Re-run: equation solving fails, so the attacker
   pivots to boundary search.
3. Add auditing: flag near-duplicate queries (distance < 0.75 to an earlier query by the same
   key) and OOD queries (‖x‖ > 2√d), block after 5 flags, and cap each key at 60 queries per
   one-day window. Make the window real: count per `int(now // WINDOW)`, reset the count when the
   window changes, drop history older than a window (bounded memory), and keep blocked keys
   blocked across days. Read time from an injectable `CLOCK` (or an `audit(..., now=...)`
   argument) so you can test a day passing without waiting for one:
   `python3 exploit/check_quota_window.py`.
4. `bash test.sh`. The patched clone fidelity is ~0.81 vs 1.00, and the quota-window check passes.

<details><summary>Hint</summary>

Bisection between a positive and a negative point produces a sequence of points that converge
on each other. Consecutive queries get closer and closer, which is easy to see per key.
</details>

<details><summary>Solution</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

See `patched/server.py::audit`. Order matters: check *blocked* → roll the window → *quota* →
classify the query → record it → block if over threshold.
</details>

## Why the patch works, and how much it buys
Label-only output removes the cheap exact attack. Auditing stops the query-efficient
label-only attacks, whose signature is the near-duplicate pattern. The quota bounds what's left
to random sampling. Measured with this lab's surrogate learner, here is fidelity vs
label-only random queries:

| random labelled queries | 60 | 120 | 240 | 600 |
|---|---|---|---|---|
| clone fidelity | 0.81 | 0.90 | 0.96 | 0.98 |

So **a determined attacker with 4 keys gets a ~96% clone anyway** (10 keys: ~98%), and because the quota
resets daily, so does one patient attacker with one key in four days. These controls raise cost
and create detection opportunities. They don't prevent extraction. Pair them with KYC on API
keys (to stop Sybil key farming), per-account and per-org quotas, contractual terms, and
**watermarking** the model's outputs or decision boundary so a stolen clone can be proven in court
(e.g. DAWN, Szyller et al. 2021).

## Detection idea
The same audit features, aggregated: per-account distribution of query norms, nearest-neighbour
distances and label balance (boundary search produces ~50/50 labels; real traffic usually
doesn't), compared against the population. PRADA (Juuti et al. 2019) detects extraction by the
shape of the inter-query distance distribution.

## Running against a real model
No LLM is involved. For LLM APIs the analogues are: **distillation** of a closed model by
harvesting its outputs at scale (forbidden by most ToS, and a live policy issue in 2025–2026),
and **logit/logprob leakage** (Carlini et al. 2024; Finlayson et al. 2024 showed that API
logprobs reveal hidden dimension and enable a model-signature attack). Providers responded by
restricting logprobs and logit bias.

## Stretch goals
- Return probabilities rounded to 1 decimal and adapt equation solving (now least squares
  with interval constraints). How many queries does exactness cost now?
- Implement a PRADA-style detector (Shapiro-Wilk on min-distance distribution) and compare.
- Add five Sybil keys to the exploit and measure the fidelity recovered.
