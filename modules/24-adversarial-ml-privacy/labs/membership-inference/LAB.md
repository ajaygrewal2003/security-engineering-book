# Lab 24.2: Membership inference, and DP-SGD

**Difficulty:** Intermediate · **Time:** 75 min · **Pure Python**

## Goal
A hospital trains a diagnosis classifier on 200 clinical notes and exposes `predict_proba`.
An attacker with a patient's record asks: *was this person in the training set?* (That alone
can disclose a diagnosis, e.g. for an HIV-clinic model.) You will:

1. Run a **shadow-model, loss-threshold** membership inference attack (Shokri et al. 2017;
   Yeom et al. 2018) against an overfit model. Membership advantage ≈ 0.7.
2. Retrain with **DP-SGD** (per-example clipping + Gaussian noise) and L2, and watch the
   advantage fall to ≈ 0.1 while test accuracy *improves* (0.66 → 0.71), because the vulnerable
   model was overfitting anyway.

## Mechanism
```
 record = [sym_p3, sym_p7, sym_n1, sym_p3, pid_1_42, zip_918273]   label (20% "surprising")
                     shared signal                  unique to this person
 overfit model:  w[pid_1_42] = +6.1   ← memorized to fit this one label
 member     →  loss ≈ 0.01        non-member (unseen pid) → loss ≈ 0.6
 attack: "member" iff loss(x, y) < τ, τ calibrated on shadow models trained the same way
```
**Advantage** = TPR − FPR (Yeom et al.); 0 is a coin flip. Carlini et al. (2022, "Membership
Inference Attacks From First Principles", LiRA) argue you should report **TPR at low FPR**
(e.g. 0.1%), because an attack that confidently identifies a *few* people is a real privacy
failure even when average advantage is low. Try computing it as a stretch goal.

## Steps
1. `python3 exploit/exploit.py vulnerable`. Look at `tau` (tiny) and the advantage.
2. Print `max(m["w"])` and find which tokens have the largest weights. (Unique ids.)
3. Implement DP-SGD in `patched/model.py`: clip each example's gradient to L2 norm C, add
   N(0, σ²C²) to *every* coordinate of the summed gradient, then step with weight decay.
4. `bash test.sh` (requires vulnerable advantage > 0.3 and patched |advantage| < 0.15 with test
   accuracy ≥ 0.65).
5. Sweep σ ∈ {0.5, 1, 2, 4, 8}: advantage and accuracy both fall. That's the privacy/utility
   trade-off.

<details><summary>Hint</summary>

For sparse logistic regression the per-example gradient is `(p − y)` on each active feature
(and the bias), so its L2 norm is `|p − y|·sqrt(k+1)` for k active features.
</details>

<details><summary>Solution</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

See `patched/model.py::train`. Shared tokens get ~n clipped contributions per step, and a
patient's unique tokens get one, which the noise (σ·C per coordinate) swamps. Weight decay
pulls the rest toward zero.
</details>

## Why the patch works, honestly
DP bounds how much any single record can change the output distribution: an (ε, δ)-DP training
run guarantees an MI advantage of at most about `(e^ε − 1 + 2δ)/(e^ε + 1)`, *whatever the
attacker does*. That's the only defense here with a worst-case guarantee. Regularization and
early stopping reduce the gap empirically but promise nothing.

**What this lab doesn't do:** compute ε. That needs a privacy accountant over σ, the sampling
rate (full batch here, which gets no amplification from subsampling) and the number of steps.
Use Opacus (`PrivacyEngine`) or TensorFlow Privacy's RDP/PRV accountants. Real DP-SGD uses
Poisson-sampled minibatches. Reported deployments: Apple and Google telemetry (local DP),
Google's Gboard models with formal guarantees, and the US Census 2020 (central DP).

**Limits:** small ε costs accuracy, especially for minority groups (DP's disparate impact);
DP protects *records*, so a person with many records needs user-level DP; and DP doesn't stop
learning population-level facts that are themselves sensitive.

## Detection idea
Membership inference looks like ordinary queries. What you can watch for is enumeration:
one client querying many full records (including labels/known attributes), or many near-identical
queries. Rate-limit and audit (Lab 24.3). Better: don't return full-precision probabilities.

## Running against a real model
No LLM is involved. For LLMs the analogue is comparing per-token loss on a candidate text with a
reference model (Carlini et al. 2021, "Extracting Training Data from Large Language Models";
Min-K% Prob, Shi et al. 2024). Try it with a small open model and a paragraph from Wikipedia vs
one you wrote yesterday.

## Stretch goals
- Report TPR at 1% FPR and plot the ROC curve on a log scale (LiRA style).
- Add a "canary": insert a fake record with a unique secret 1, 5 or 20 times and measure how
  well the attack finds it (Carlini et al. 2019, "The Secret Sharer").
- Implement Poisson subsampling and a simple RDP accountant for the subsampled Gaussian
  mechanism.
