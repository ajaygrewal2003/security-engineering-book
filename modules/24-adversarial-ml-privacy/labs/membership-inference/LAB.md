# Lab 24.2: Membership inference, and DP-SGD

**Difficulty:** Intermediate · **Time:** 75 min · **Pure Python**

## Goal
A hospital trains a diagnosis classifier on 200 clinical notes and exposes `predict_proba`.
An attacker with a patient's record asks: *was this person in the training set?* (That alone
can disclose a diagnosis, e.g. for an HIV-clinic model.) You will:

1. Run a **shadow-model, loss-threshold** membership inference attack (Shokri et al. 2017;
   Yeom et al. 2018) against an overfit model. Membership advantage ≈ 0.7.
2. Retrain with the patched recipe: the **DP-SGD** mechanism (per-example clipping + Gaussian
   noise), L2, and 40 full-batch epochs instead of 100 epochs of per-sample SGD. The advantage
   falls to ≈ 0.1 and test accuracy *improves* (0.66 → 0.71), because the vulnerable model was
   overfitting anyway.
3. Find out **which part of that recipe did the work**. Spoiler from step 5: in this toy setup it's
   mostly the short training, not the noise. At an equal, longer training length, noise does cut
   the leak, but only at σ large enough to cost accuracy.

## Mechanism
```
 record = [sym_p3, sym_p7, sym_n1, sym_p3, pid_1_42, zip_918273]   label (20% "surprising")
                     shared signal                  unique to this person
 overfit model:  w[pid_1_42] = +7.3   ← memorized to fit this one label
 member     →  loss ≈ 0.01        non-member (unseen pid) → loss ≈ 0.17 (medians)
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
5. `python3 exploit/sweep.py` (about 30 s). It reruns the attack against `patched/model.py`
   with one knob changed per row, averaging noisy rows over 3 seeds:
   - **Part A** holds training length fixed at 400 epochs (long enough that the non-private model
     leaks, advantage 0.40) and varies only clipping and σ. Clipping alone takes it to 0.33.
     σ = 1–4 barely moves it; σ = 8 → 0.24, 16 → 0.17, 32 → 0.09, 64 → 0.03, while test accuracy
     falls 0.70 → 0.56. That's the privacy/utility trade-off, with noise isolated.
   - **Part B** is the shipped 40-epoch recipe. Without any clipping, noise or L2 the advantage is
     already 0.075; adding them gives 0.05–0.08. At this length the noise doesn't measurably change
     the attack: the short training does.

   Predict before you run it: why does σ = 2 help at 40 epochs (in the sense of a provable bound)
   but do almost nothing at 400? (More steps spend more privacy budget: at fixed σ, ε grows with
   the number of noisy steps, so the guarantee weakens as you train longer.)

<details><summary>Hint</summary>

For sparse logistic regression the per-example gradient is `(p − y)` on each active feature
(and the bias), so its L2 norm is `|p − y|·sqrt(k+1)` for k active features.
</details>

<details><summary>Solution</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

See `patched/model.py::train`. Shared tokens get ~n clipped contributions per step, and a
patient's unique tokens get one, so the noise (σ·C per coordinate) hides the unique tokens far
sooner than the shared ones. How much sooner depends on σ and the number of steps: step 5 shows
that over 400 epochs σ = 2 isn't enough, and that the shipped recipe's low advantage mostly
comes from its short schedule. Weight decay pulls never-reinforced weights toward zero.
</details>

## Why the patch works, honestly
Two different things are going on, and step 5 separates them.

- **Empirically**, against this attack, the patched model's low advantage comes mostly from
  training briefly (40 full-batch epochs): it never gets the chance to memorize. Plain gradient
  descent at that length already scores 0.075. Train 10x longer and the leak returns (0.40), and
  then only large noise brings it back down (σ = 8 → 0.24, near chance only at σ = 64), at a
  real cost in accuracy.
- **Formally**, DP bounds how much any single record can change the output distribution: an
  (ε, δ)-DP training run guarantees an MI advantage of at most about
  `(e^ε − 1 + 2δ)/(e^ε + 1)`, *whatever the attacker does*. Clipping plus noise is what makes
  that bound possible, and an accountant over σ, sampling rate and step count is what computes
  ε. That's the only defense here with a worst-case guarantee. Regularization, early stopping and
  short training reduce the gap against the attacks you tried, but promise nothing against the
  ones you didn't.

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
- Report TPR at 1% FPR and plot the ROC curve on a log scale (LiRA style). Does σ = 2 at
  40 epochs change the low-FPR tail even though it doesn't change average advantage?
- Add a "canary": insert a fake record with a unique secret 1, 5 or 20 times and measure how
  well the attack finds it (Carlini et al. 2019, "The Secret Sharer").
- Implement Poisson subsampling and a simple RDP accountant for the subsampled Gaussian
  mechanism.
