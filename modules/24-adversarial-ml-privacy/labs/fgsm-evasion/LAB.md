# Lab 24.1: FGSM evasion, and adversarial training

**Difficulty:** Intermediate · **Time:** 75 min · **Pure Python** (no numpy needed)

## Goal
You train a logistic-regression "malware detector" on 102 features: 2 **robust** features
(big class separation) and 100 **non-robust** ones (each barely predictive, together very
predictive). It reaches ~100% clean accuracy. Then:

1. Attack it with **FGSM** at ε = 0.5 (half a standard deviation per feature): ~78% of detected
   malware evades.
2. Defend with **adversarial training** + **input-gradient-norm regularization**: ASR drops
   below 10% at ε = 0.5, at a small cost in clean accuracy.
3. Be honest about the limits: raise ε and watch the defense degrade.

## The math (for this model)
```
 f(x) = σ(w·x + b)         loss L = −[y log f + (1−y) log(1−f)]
 ∇ₓL = (f(x) − y) · w
 FGSM: x' = x + ε·sign(∇ₓL)        (for y=1: x' = x − ε·sign(w))
 logit change = −ε · Σ|wⱼ| = −ε‖w‖₁       ◄── the whole story
```
A standard model spreads weight over 100 weak features, so ‖w‖₁ is large relative to
its margin. A tiny ε per feature adds up across 100 dimensions (Goodfellow et al.'s
"linearity hypothesis", 2015). For linear models FGSM *is* the optimal L∞ attack. For deep
nets, iterate it with projection (PGD, Madry et al. 2018):
`x_{t+1} = Π_{B∞(x,ε)}( x_t + α·sign(∇ₓL(x_t)) )`.

## Steps
1. `python3 exploit/exploit.py vulnerable`. Note `weight share on robust features` (~0.09).
2. Implement adversarial training in `patched/model.py`: for each sample, also train on its
   worst-case `x_adv` (closed form for linear models). Add `λ·‖w‖₁`, which for a linear model is
   the L1 norm of the input gradient direction, i.e. "gradient-norm regularization".
3. `bash test.sh` (requires patched ASR < 0.2 and clean accuracy ≥ 0.8).
4. Sweep: `for e in 0.3 0.5 0.7 1.0; do EPS=$e python3 exploit/exploit.py patched; done`.

<details><summary>Hint</summary>

Train at ε slightly *above* the threshold you want to defend (0.6 here). The worst case for a
linear model doesn't depend on x, only on `sign(w)`, so compute it once per epoch.
</details>

<details><summary>Solution</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

`patched/model.py`: `x_adv = x − ε·s·sign(w)` with `s = ±1` by label, average the gradient over
`(x, x_adv)`, and subtract `lr·λ·sign(w)` from the weights. Robust-feature share rises from
~0.09 to ~0.77.
</details>

## Why the patch works, and where it stops
Adversarial training changes *what the model relies on*: weak features that an ε-attacker can
fully cancel stop being worth weight, so the model moves to features the attacker can't move
far enough. This is the robust/non-robust feature picture of Ilyas et al. (2019).

**Limits:**
- **ε-bounded only.** At ε = 1.0 the patched ASR climbs past 30%. The robust features
  themselves can be moved. No model is robust to unbounded perturbation.
- **Threat model mismatch.** Robust to L∞ ≠ robust to L2, rotations, patches, or semantic
  changes. Real malware attackers change *behaviour*, not feature vectors, so the feasible
  set is defined by the domain (problem-space attacks, Pierazzi et al. 2020).
- **Gradient masking.** Defenses that only *hide* gradients (non-differentiable preprocessing,
  randomness) look robust to FGSM and fall to adaptive attacks (Athalye, Carlini & Wagner
  2018, "Obfuscated Gradients"). Always evaluate with strong adaptive attacks (AutoAttack,
  Croce & Hein 2020).
- **Certified** robustness (randomized smoothing, Cohen et al. 2019) gives provable radii at
  a larger accuracy cost.

## Detection idea
In production you rarely see gradients, but you do see queries. Evasion campaigns show up as
bursts of near-duplicate inputs with tiny differences, which is also the signature of black-box
attacks (HopSkipJump, Square Attack). Log input hashes and nearest-neighbour distances per
client.

## Running against a real model
No LLM is involved. To scale up: train a small CNN on MNIST with PyTorch and use
`torchattacks` or `foolbox` for FGSM/PGD. For LLMs, the analogue is GCG (Zou et al. 2023):
gradient-guided search over *tokens* for adversarial suffixes that transfer to closed models.

## Stretch goals
- Implement PGD with random start and confirm it matches FGSM on the linear model.
- Train a 1-hidden-layer MLP in numpy and show that FGSM no longer equals PGD.
- **Transferability:** train a second vulnerable model on different data, craft FGSM examples
  on it, and measure ASR against the first (black-box transfer).
