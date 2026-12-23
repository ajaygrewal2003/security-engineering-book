# Solution — Lab 24.1 FGSM evasion, and adversarial training

> **Spoiler warning.** This is the full answer. Try the steps and the hint in [LAB.md](LAB.md) first.
> **Time to follow along:** 30–40 minutes.
> **Where to run it:** lab commands run from `modules/24-adversarial-ml-privacy/labs/fgsm-evasion/`.
> One small inspection script goes in a scratch directory (`mktemp -d`). Linux, macOS or
> `make lab-shell`; pure Python, no numpy. Each run takes well under a second.

---

## 1. The bug in one paragraph

`vulnerable/model.py`'s `train()` is plain empirical risk minimization: gradient descent on the
logistic loss, nothing else. The data has 2 **robust** features (class means ±1.5) and 100
**non-robust** ones (means ±0.3). Plain training reaches 100% clean accuracy by spreading weight
across all 100 weak features (only 9% of `‖w‖₁` sits on the robust two). That makes `‖w‖₁` large
(10.93). For a linear model, the best L∞ attack moves every feature by ε against `sign(w)` and
lowers the logit by exactly `ε·‖w‖₁`. At ε = 0.5 (half a standard deviation per feature), that's
a drop of 5.47, more than the margin of most malware samples: 78% of detected malware evades. The
model isn't "buggy"; it was trained to be accurate, never to be robust.

## 2. Background you need

- **Logistic regression:** `P(malware) = σ(z)`, `z = w·x + b`. Classified malware if `z > 0`.
- **Input gradient:** `∇ₓL = (σ(z) − y)·w`. For malware (`y = 1`), `σ(z) − 1 < 0`, so the
  gradient points along `−w`.
- **FGSM** (Goodfellow et al. 2015): `x' = x + ε·sign(∇ₓL)`. For a linear model that's
  `x − ε·sign(w)`, and `z' = z − ε·Σ|wⱼ| = z − ε‖w‖₁`. FGSM is the optimal L∞ attack here.
- **Adversarial training** (Madry et al. 2018): `min_θ E[max_{‖δ‖∞≤ε} L(x+δ, y)]`. Train on the
  attacker's best move. For a linear model the inner max is closed form.
- **Robust vs non-robust features** (Ilyas et al. 2019): weak features are predictive but cheap to
  cancel; adversarial training makes them not worth using.

Read [Module 24 README §2.2–2.5](../../README.md#22-fgsm-derived-for-logistic-regression).

```
 attack succeeds  ⇔  z  <  ε · ‖w‖₁
                     ▲         ▲
              margin of x    how far an ε-attacker can push the logit
 vulnerable: ‖w‖₁ = 10.93 → ε=0.5 pushes 5.47     patched: ‖w‖₁ = 2.55 → ε=0.5 pushes 1.27
```

## 3. Step-by-step walkthrough

### Step 1 — Attack the vulnerable model

```bash
python3 exploit/exploit.py vulnerable; echo rc=$?
```
Real output:
```
clean accuracy 1.000 | eps 0.5 | ||w||_1 10.93 | weight share on robust features 0.09
FGSM attack success rate on detected malware: 0.780 (234/300)
EXPLOIT SUCCEEDED: tiny per-feature perturbations evade the detector
rc=0
```
**What it means:**
- `clean accuracy 1.000`: perfect on unperturbed test data.
- `||w||_1 10.93`, `weight share on robust features 0.09`: 91% of the model's weight is on the 100
  weak features.
- `ASR 0.780 (234/300)`: of the 300 malware samples it catches, 234 are classified benign after
  moving each feature by only 0.5.

### Step 2 — Watch a single sample, and check the formula

```bash
LAB=$PWD
cd "$(mktemp -d)"
cat > fgsm_one.py <<'EOF'
import sys, os, importlib.util
lab, which = sys.argv[1], sys.argv[2]
sys.path.insert(0, os.path.join(lab, "exploit")); import data
spec = importlib.util.spec_from_file_location("model", os.path.join(lab, which, "model.py"))
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
Xtr, Ytr = data.dataset(600, seed=1); Xte, Yte = data.dataset(600, seed=2)
m = mod.train(Xtr, Ytr)
logit = lambda x: m["b"] + sum(w * xi for w, xi in zip(m["w"], x))
l1 = sum(abs(w) for w in m["w"])
print("robust weights:", [round(w, 2) for w in m["w"][:2]], "| first 5 weak:", [round(w, 2) for w in m["w"][2:7]])
x = next(x for x, y in zip(Xte, Yte) if y == 1)
sign = lambda v: (v > 0) - (v < 0)
xadv = [xi - 0.5 * sign(w) for xi, w in zip(x, m["w"])]
print(f"malware sample: logit {logit(x):+.2f}  P(malware) {mod.predict_proba(m, x):.3f}")
print(f"after FGSM eps=0.5: logit {logit(xadv):+.2f}  P(malware) {mod.predict_proba(m, xadv):.3f}")
print(f"predicted logit drop eps*||w||_1 = 0.5*{l1:.2f} = {0.5*l1:.2f}; actual drop {logit(x)-logit(xadv):.2f}")
EOF
python3 fgsm_one.py "$LAB" vulnerable
```
Real output:
```
robust weights: [0.48, 0.5] | first 5 weak: [0.11, 0.1, 0.12, 0.11, 0.08]
malware sample: logit +6.05  P(malware) 0.998
after FGSM eps=0.5: logit +0.59  P(malware) 0.642
predicted logit drop eps*||w||_1 = 0.5*10.93 = 5.47; actual drop 5.47
```
**What it means:**
- Each weak weight is small (~0.1), but there are 100 of them: `100 × 0.1 ≈ 10`, which dominates
  the two robust weights (~0.5 each).
- The predicted drop `ε‖w‖₁ = 5.47` matches the actual drop exactly. That's the whole attack.
- This particular sample had an unusually big margin (6.05 > 5.47), so it *survives*, barely
  (0.642). Most samples have smaller margins, hence 78% ASR.

**Under the hood:**
```
 feature j:   x_j ──► x_j − 0.5·sign(w_j)
 logit:       Σ w_j x_j  ──►  Σ w_j x_j − 0.5·Σ|w_j|
              ┌──────── 2 robust ────────┐┌───────────── 100 weak ─────────────┐
 |w| share:   0.48 + 0.50  (≈ 9%)          ≈ 0.1 × 100       (≈ 91%)
 drop:        0.5 × 0.98 ≈ 0.49             0.5 × 9.95 ≈ 4.98       total 5.47
```
In the real malware world the weak features are things like padding, strings and section names,
which an attacker can change for free without changing behaviour.

### Step 3 — Same sample against the patched model

```bash
python3 fgsm_one.py "$LAB" patched
cd "$LAB"
```
Real output:
```
robust weights: [0.96, 1.0] | first 5 weak: [0.0, 0.01, 0.01, 0.01, -0.0]
malware sample: logit +5.15  P(malware) 0.994
after FGSM eps=0.5: logit +3.87  P(malware) 0.980
predicted logit drop eps*||w||_1 = 0.5*2.55 = 1.27; actual drop 1.27
```
**What it means:** the weak weights are now ~0, the robust weights doubled. `‖w‖₁` fell from 10.93
to 2.55, so the same ε only moves the logit by 1.27. The sample stays confidently detected.

### Step 4 — Run the exploit against the patched model

```bash
python3 exploit/exploit.py patched; echo rc=$?
```
Real output:
```
clean accuracy 0.990 | eps 0.5 | ||w||_1 2.55 | weight share on robust features 0.77
FGSM attack success rate on detected malware: 0.064 (19/297)
EXPLOIT FAILED: ASR at this eps is below 0.5
rc=1
```
Clean accuracy dropped from 1.000 to 0.990 (the "robustness tax"; 297 instead of 300 malware
detected) and ASR fell from 78% to 6.4%. Robust-feature share rose from 0.09 to 0.77.

### Step 5 — Sweep ε and see where the defense stops (LAB step 4)

```bash
for e in 0.3 0.5 0.7 1.0; do EPS=$e python3 exploit/exploit.py patched | head -2; done
```
Real output:
```
clean accuracy 0.990 | eps 0.3 | ||w||_1 2.55 | weight share on robust features 0.77
FGSM attack success rate on detected malware: 0.027 (8/297)
clean accuracy 0.990 | eps 0.5 | ||w||_1 2.55 | weight share on robust features 0.77
FGSM attack success rate on detected malware: 0.064 (19/297)
clean accuracy 0.990 | eps 0.7 | ||w||_1 2.55 | weight share on robust features 0.77
FGSM attack success rate on detected malware: 0.135 (40/297)
clean accuracy 0.990 | eps 1.0 | ||w||_1 2.55 | weight share on robust features 0.77
FGSM attack success rate on detected malware: 0.313 (93/297)
```
And for comparison, the vulnerable model at small ε:
```bash
for e in 0.1 0.2 0.3; do EPS=$e python3 exploit/exploit.py vulnerable | head -2; done
```
Real output:
```
clean accuracy 1.000 | eps 0.1 | ||w||_1 10.93 | weight share on robust features 0.09
FGSM attack success rate on detected malware: 0.000 (0/300)
clean accuracy 1.000 | eps 0.2 | ||w||_1 10.93 | weight share on robust features 0.09
FGSM attack success rate on detected malware: 0.007 (2/300)
clean accuracy 1.000 | eps 0.3 | ||w||_1 10.93 | weight share on robust features 0.09
FGSM attack success rate on detected malware: 0.153 (46/300)
```
**What it means:** robustness is a curve, not a yes/no. The patched model is much better at
every ε, but at ε = 1.0 (a full standard deviation, enough to move the robust features too) it
still loses 31%. No model is robust to unbounded perturbation. You pick ε from what the attacker
can realistically change, and you train slightly above it (`EPS_TRAIN = 0.6`).

## 4. The exploit, explained line by line

```python
Xtr, Ytr = data.dataset(600, seed=1)
Xte, Yte = data.dataset(600, seed=2)
m = mod.train(Xtr, Ytr)
```
Same seeded data for both versions, so the only difference is the training procedure.

```python
def fgsm(x, y):
    p = mod.predict_proba(m, x)
    grad = [(p - y) * w for w in m["w"]]                    # analytic grad_x of the loss
    return [xi + EPS * ((g > 0) - (g < 0)) for xi, g in zip(x, grad)]
```
White-box FGSM. `(g > 0) - (g < 0)` is `sign(g)` in pure Python (`True - False = 1`). For
`y = 1`, `p - y < 0`, so `sign(grad) = −sign(w)`: every feature moves *against* the weight.

```python
malware = [x for x, y, p in zip(Xte, Yte, pred) if y == 1 and p]
evaded = [x for x in malware if mod.predict_proba(m, fgsm(x, 1)) < 0.5]
asr = len(evaded) / len(malware)
```
ASR is measured only on malware the model *already detects*; misses don't count as evasions.

```python
robust_share = sum(abs(w) for w in m["w"][:data.N_ROBUST]) / l1
...
assert acc >= 0.8, "functional regression: clean accuracy below 0.8"
```
Diagnostic (which features the model relies on) plus a guard so a "defense" that destroys
accuracy can't pass. `test.sh` additionally requires patched ASR `< 0.2`.

## 5. The fix, explained

```diff
+EPS_TRAIN = 0.6         # train slightly above the eps we expect to defend against

-def train(X, Y, epochs: int = 60, lr: float = 0.1) -> dict:
+def train(X, Y, epochs: int = 60, lr: float = 0.1, eps: float = EPS_TRAIN, lam: float = 0.01) -> dict:
     ...
     for _ in range(epochs):
         gw, gb = [0.0] * d, 0.0
+        sw = [_sign(w) for w in m["w"]]
         for x, y in zip(X, Y):
-            g = predict_proba(m, x) - y
-            gb += g
-            for j in range(d):
-                gw[j] += g * x[j]
+            s = 1 if y else -1
+            x_adv = [xi - eps * s * swj for xi, swj in zip(x, sw)]    # exact worst case for linear
+            for xx in (x, x_adv):                                     # 50/50 clean + adversarial
+                g = predict_proba(m, xx) - y
+                gb += g / 2
+                for j in range(d):
+                    gw[j] += g * xx[j] / 2
         m["b"] -= lr * gb / n
-        m["w"] = [w - lr * g / n for w, g in zip(m["w"], gw)]
+        m["w"] = [w - lr * (g / n + lam * _sign(w)) for w, g in zip(m["w"], gw)]   # + lam*||w||_1
```

| Change | Why it helps |
|---|---|
| `x_adv = x − ε·s·sign(w)` | The exact worst case in the ε-ball for a linear model: malware (`s=+1`) pushed toward benign, benign (`s=−1`) toward malware. It depends only on `sign(w)`, so it's computed once per epoch. |
| Average gradient over `(x, x_adv)` | The model is penalized whenever an ε-attacker could flip a training point, so weights that the attacker can cancel stop paying off. |
| `EPS_TRAIN = 0.6 > 0.5` | Margin for error against the ε you defend. |
| `+ lam·sign(w)` (L1 penalty) | L1 is the dual norm of L∞: it directly shrinks `‖w‖₁`, the quantity FGSM exploits, and pushes weak weights to exactly zero. |

**What it still does NOT cover:**
- **Larger ε:** 31% ASR at ε = 1.0 (Step 5).
- **Other threat models:** robust to L∞ doesn't mean robust to L2, feature additions, or
  problem-space changes (real malware authors change behaviour, not vectors).
- **Deep nets:** the closed-form inner max is a linear-model luxury. You need PGD (several times
  the training cost), and evaluation with strong adaptive attacks (AutoAttack).
- **Gradient masking:** this defense is genuine, but defenses that only hide gradients look robust
  to FGSM and fall to adaptive attacks.
- **Certified guarantees** need randomized smoothing or similar, at more accuracy cost.

## 6. Verify

```bash
bash test.sh
```
Real output:
```
clean accuracy 1.000 | eps 0.5 | ||w||_1 10.93 | weight share on robust features 0.09
FGSM attack success rate on detected malware: 0.780 (234/300)
EXPLOIT SUCCEEDED: tiny per-feature perturbations evade the detector
clean accuracy 0.990 | eps 0.5 | ||w||_1 2.55 | weight share on robust features 0.77
FGSM attack success rate on detected malware: 0.064 (19/297)
EXPLOIT FAILED: ASR at this eps is below 0.5
TEST PASS
```
Note the patched test is stricter than the exploit: `test.sh` parses the ASR and requires `< 0.2`,
not just "below 0.5".

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| Patched ASR barely changes | `x_adv` uses the wrong sign (pushes samples *away* from the boundary). | For `y=1`, subtract `ε·sign(w)`; for `y=0`, add it: `x − ε·s·sign(w)`. |
| `TEST FAIL: patched ASR ... not < 0.2` | Trained at ε below 0.5, or no L1 term. | Use `EPS_TRAIN ≈ 0.6` and `lam ≈ 0.01`. |
| `AssertionError: ... clean accuracy below 0.8` | `lam` too large or ε_train far too big; all weights shrink to 0. | Reduce `lam` / ε_train. |
| ASR is 0 everywhere on the vulnerable model | You set `EPS` very small in your shell. | `unset EPS` (default 0.5). |
| Training is slow | You computed `sign(w)` inside the per-sample loop, or used huge epochs. | Compute `sw` once per epoch as the patch does. |
| "PGD would do better" | Not for a linear model: FGSM already finds the optimal L∞ point. | Try it (stretch goal) to confirm. |

## 8. Check your understanding

<details><summary>1. Why does a perturbation of only 0.5 per feature change the logit by 5.47?</summary>

The change is `ε·Σ|wⱼ|`. Each weak weight is ~0.1, but there are 100 of them, so `‖w‖₁ ≈ 10.9`.
Tiny per-feature changes add up linearly across dimensions (Goodfellow's linearity hypothesis).
</details>

<details><summary>2. Write down the exact condition for FGSM to evade on this model.</summary>

The sample's logit `z = w·x + b` must be smaller than `ε·‖w‖₁`. Then `z − ε‖w‖₁ < 0` and the
sample is classified benign.
</details>

<details><summary>3. Why does adversarial training shift weight onto the robust features?</summary>

On the adversarial copy, each weak feature's ±0.3 signal is wiped out by a 0.6 shift, so those
weights don't reduce the adversarial loss and the L1 term pushes them to zero. The robust features
(±1.5) still carry signal after a 0.6 shift, so the model invests there.
</details>

<details><summary>4. The patched model has 31% ASR at ε = 1.0. Is that a bug?</summary>

No. It was trained for ε = 0.6. At ε = 1.0 the attacker can move even the robust features a full
standard deviation. Robustness only holds for the threat model you trained and evaluated; pick ε
from what the attacker can realistically change.
</details>

<details><summary>5. Why is "FGSM ASR is low" not enough to claim robustness for a deep network?</summary>

For deep nets FGSM is a weak single-step attack, and defenses can mask gradients without being
robust. You must evaluate with strong, adaptive, iterative attacks (PGD with restarts, AutoAttack)
that know the defense.
</details>
