# Solution — Lab 24.2 Membership inference, and DP-SGD

> **Spoiler warning.** This is the full answer. Try the steps and the hint in [LAB.md](LAB.md) first.
> **Time to follow along:** 35–45 minutes.
> **Where to run it:** lab commands run from
> `modules/24-adversarial-ml-privacy/labs/membership-inference/`. One inspection script goes in a
> scratch directory (`mktemp -d`) and takes the lab path as an argument. Linux, macOS or
> `make lab-shell`; pure Python. Most runs take about a second; `exploit/sweep.py` takes ~30 s.

---

## 1. The bug in one paragraph

`vulnerable/model.py` trains sparse logistic regression with per-sample SGD for 100 epochs at a
high learning rate and **no regularization**. Each record contains 4 shared symptom tokens plus
2 tokens unique to that person (`pid_…`, `zip_…`), and 20% of labels are "surprising" (noise). The
only way to fit a surprising label is to memorize it through the person's unique tokens, so the
model gives those tokens huge weights (up to +7.3). Result: training accuracy 1.00, test accuracy
0.66, and members get near-zero loss (median 0.008) while non-members don't (median 0.166). An
attacker who can query `predict_proba` with a person's record and label can tell, from the loss
alone, whether that person was in the training set: membership advantage 0.705. For a model
trained on, say, an HIV clinic's notes, membership *is* the diagnosis.

## 2. Background you need

- **Loss of one record:** `−log P(correct label)`. Low loss = confident and right.
- **Generalization gap:** members' loss < non-members' loss. Overfitting makes the gap large,
  and the gap *is* the leak.
- **Shadow models** (Shokri et al. 2017): the attacker trains models with the same public recipe
  on data where they know who is in/out, then learns a loss threshold τ that separates the two.
- **Membership advantage** = TPR − FPR (Yeom et al. 2018). 0 is a coin flip, 1 is perfect.
- **DP-SGD** (Abadi et al. 2016): clip each example's gradient to L2 norm `C`, add Gaussian
  noise `N(0, σ²C²)` to every coordinate of the sum, step. Clipping bounds one record's influence;
  noise hides it; an accountant turns (σ, sampling rate, steps) into a formal (ε, δ).

Read [Module 24 README §3.1–3.4](../../README.md#31-membership-inference).

```
 record = [sym_p3, sym_p7, sym_n1, sym_p3, pid_1_42, zip_918273]  → hashed into 1024 buckets
          └──── shared, ~200 records ────┘  └─ unique to this person ─┘
 overfit model: w[pid bucket] ≈ ±6   → member loss ≈ 0.01,  non-member loss ≈ 0.2–0.6
 attack:  member  ⇔  loss(x, y) < τ   (τ calibrated on shadow models)
```

## 3. Step-by-step walkthrough

### Step 1 — Attack the vulnerable model

```bash
python3 exploit/exploit.py vulnerable; echo rc=$?
```
Real output:
```
train acc 1.00  test acc 0.66  (ceiling ~0.8: 20% of labels are noise)
shadow-calibrated threshold tau=0.022  membership advantage=0.705
EXPLOIT SUCCEEDED: attacker can tell who was in the training data
rc=0
```
**What it means:**
- `train acc 1.00` vs `test acc 0.66`: classic overfitting. With 20% label noise, no honest model
  can beat ~0.8 on test, so 100% on train means it memorized the noisy 20%.
- `tau=0.022`: the shadow models say "members have loss below 0.022". That's tiny: a member gets
  `P(correct) ≈ 0.98`.
- `advantage 0.705`: e.g. if TPR is ~0.8 and FPR ~0.1, the attacker is right far more often than chance.

### Step 2 — Find what the model memorized (LAB step 2)

```bash
LAB=$PWD
cd "$(mktemp -d)"
cat > mi_inspect.py <<'EOF'
import sys, os, math, importlib.util, zlib
lab, which = sys.argv[1], sys.argv[2]
sys.path.insert(0, os.path.join(lab, "exploit")); import data
spec = importlib.util.spec_from_file_location("model", os.path.join(lab, which, "model.py"))
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
Xm, Ym = data.records(200, seed=1); Xn, Yn = data.records(200, seed=2)
m = mod.train(Xm, Ym)
sym = {zlib.crc32(t.encode()) % data.D: t for t in data.POS + data.NEG}
top = sorted(range(data.D), key=lambda j: -abs(m["w"][j]))[:6]
print("largest |w|:", [(j, sym.get(j, "unique-id"), round(m["w"][j], 2)) for j in top])
print("max(w) = %.2f" % max(m["w"]))
loss = lambda x, y: -math.log(max(1e-12, mod.predict_proba(m, x) if y else 1 - mod.predict_proba(m, x)))
lm = sorted(loss(x, y) for x, y in zip(Xm, Ym)); ln = sorted(loss(x, y) for x, y in zip(Xn, Yn))
med = lambda v: v[len(v)//2]
print("median loss members %.3f | non-members %.3f" % (med(lm), med(ln)))
EOF
python3 mi_inspect.py "$LAB" vulnerable
```
Real output:
```
largest |w|: [(15, 'unique-id', 7.34), (978, 'unique-id', -6.18), (101, 'unique-id', 5.78), (176, 'unique-id', 5.69), (20, 'unique-id', 4.95), (124, 'unique-id', -4.85)]
max(w) = 7.34
median loss members 0.008 | non-members 0.166
```
**What it means:** the six biggest weights are all hash buckets that hold *no* symptom token:
they're patient IDs and ZIP codes. The model's strongest "knowledge" is about specific people.
Median member loss is 20x smaller than non-member loss.

**Under the hood**, why unique tokens get huge weights:
```
 record i, surprising label y=1 but symptoms say 0
   per-sample SGD step: g = p − y (≈ −0.9) → every active weight += 0.5 × 0.9
   symptom buckets: pulled both ways by ~200 other records → stay moderate
   pid/zip buckets: touched ONLY by record i → nothing pulls back → grow until p ≈ 1
 100 epochs × lr 0.5 → w[pid_i] ≈ ±5..7
```

### Step 3 — Same inspection on the patched (DP-SGD) model

```bash
python3 mi_inspect.py "$LAB" patched
```
Real output:
```
largest |w|: [(286, 'sym_n3', -0.82), (841, 'sym_p8', 0.8), (401, 'sym_n6', -0.71), (392, 'sym_n2', -0.69), (705, 'sym_p3', 0.57), (891, 'sym_p0', 0.54)]
max(w) = 0.80
median loss members 0.382 | non-members 0.432
```
**What it means:** the top weights are now *symptoms*, the population-level signal the model is
supposed to learn. Max weight dropped from 7.34 to 0.80. The member/non-member loss gap almost
vanished (0.382 vs 0.432).

### Step 4 — Run the exploit against the patched model

```bash
cd "$LAB"
python3 exploit/exploit.py patched; echo rc=$?
```
Real output:
```
train acc 0.77  test acc 0.71  (ceiling ~0.8: 20% of labels are noise)
shadow-calibrated threshold tau=0.415  membership advantage=0.095
EXPLOIT FAILED: membership advantage near chance
rc=1
```
Train accuracy 0.77 is close to the 0.8 ceiling (it stopped memorizing noise), test accuracy
*rose* from 0.66 to 0.71, and the advantage fell from 0.705 to 0.095. The patched recipe changed
several things at once, though (clipping, noise, L2, and 40 full-batch epochs instead of 100
epochs of per-sample SGD). Step 5 finds out which one mattered.

### Step 5 — Isolate the noise (LAB step 5)

`exploit/sweep.py` reruns the exploit's shadow-model attack against `patched/model.py`'s `train()`
with overrides, so consecutive rows differ in one knob. Rows with noise are averaged over 3 noise
seeds.
```bash
python3 exploit/sweep.py
```
Real output:
```
Part A: 400 epochs for every row, no L2. Only clipping and sigma change.
  no clipping, no noise (plain GD)     test acc 0.68   advantage +0.400
  clip C=1, no noise                   test acc 0.70   advantage +0.330
  clip C=1, noise sigma=1              test acc 0.70   advantage +0.342
  clip C=1, noise sigma=2              test acc 0.69   advantage +0.330
  clip C=1, noise sigma=4              test acc 0.68   advantage +0.303
  clip C=1, noise sigma=8              test acc 0.66   advantage +0.240
  clip C=1, noise sigma=16             test acc 0.62   advantage +0.170
  clip C=1, noise sigma=32             test acc 0.59   advantage +0.087
  clip C=1, noise sigma=64             test acc 0.56   advantage +0.028
Part B: the shipped recipe, 40 epochs.
  no clipping, no noise, no L2         test acc 0.71   advantage +0.075
  clip + L2, no noise                  test acc 0.71   advantage +0.050
  clip + L2 + noise sigma=2 (shipped)  test acc 0.71   advantage +0.080
```
**What it means (read this carefully, it's the most important lesson in the lab):**

*Part A: equal training length, only clipping and σ change.* 400 epochs is long enough for the
non-private model to memorize (advantage 0.400, close to the vulnerable model's story).
- Clipping alone (C = 1, no noise) takes it to 0.330: bounding each record's gradient slows
  memorization a little.
- σ = 1, 2, 4 are within run-to-run noise of clipping alone (0.30–0.34). At this many steps, that
  little noise per step doesn't hide a record whose unique-token gradient points the same way on
  every one of 400 steps: the signal adds up linearly with steps, the noise only as the square
  root.
- From σ = 8 the advantage falls steadily (0.24 → 0.17 → 0.09 → 0.03 at σ = 64), and test
  accuracy falls with it (0.66 → 0.56). **This is the privacy/utility trade-off with the noise
  isolated**: buying a near-chance attack at 400 epochs costs 14 points of accuracy.

*Part B: the shipped 40-epoch recipe.* With no clipping, no noise and no L2 the advantage is
already 0.075; with clip + L2 it's 0.050; with the shipped σ = 2 it's 0.080. All three are
within the ±0.05 sampling noise of a 200-vs-200 experiment. **At this length, the noise does not
measurably change this attack. The short training does.**

So the honest summary of the patch: the drop from 0.705 to ≈ 0.1 comes from not training long
enough to memorize. That doesn't make the noise pointless. With an accountant, clipping + noise is
what turns "this attack didn't work today" into "no attack can do better than X", against far
stronger attacks than one loss threshold (LiRA, canaries, low-FPR analysis). And Part A shows why
σ and step count must be chosen together: at fixed σ, every extra noisy step spends privacy budget
(ε grows with the number of steps), which is why σ = 2 that's meaningful at 40 steps does almost
nothing at 400. This is exactly why LAB.md says regularization and early stopping "promise
nothing", and why you evaluate privacy with strong attacks *and* a formal ε.

## 4. The exploit, explained line by line

```python
def loss(m, x, y):
    p = min(max(mod.predict_proba(m, x), 1e-12), 1 - 1e-12)
    return -math.log(p if y else 1 - p)
```
The attacker queries `predict_proba` with the candidate's record and computes cross-entropy using
the label they know (their side knowledge). Clamping avoids `log(0)`.

```python
for s in range(3):
    Xi, Yi = data.records(N, seed=100 + s)
    Xo, Yo = data.records(N, seed=200 + s)
    sm = mod.train(Xi, Yi, seed=s + 1)
```
Three shadow models, trained with the target's (public) recipe on attacker-owned data where
membership is known: `Xi` in, `Xo` out.

```python
tau = max(sorted(set(cands))[::5], key=lambda t: sum(advantage(*p, t) for p in pairs))
```
Try every 5th observed loss value as a threshold; keep the one with the best total advantage
across the shadows. The attacker never touches the target's training data to pick τ.

```python
Xm, Ym = data.records(N, seed=1)           # the target's (secret) training set
Xn, Yn = data.records(N, seed=2)           # people NOT in the training set
target_model = mod.train(Xm, Ym)
adv = advantage(target_model, list(zip(Xm, Ym)), list(zip(Xn, Yn)), tau)
```
Apply τ to the target: TPR on true members, FPR on non-members.

```python
assert test_acc >= 0.65 or target == "vulnerable", "functional regression: model no longer useful"
if adv > 0.3: ... EXPLOIT SUCCEEDED
```
A "defense" that makes the model useless doesn't count. `test.sh` additionally requires
`|advantage| < 0.15` on the patched model.

## 5. The fix, explained

```diff
-def train(X, Y, epochs=100, lr=0.5, seed=0):
+def train(X, Y, epochs=40, lr=1.0, clip=1.0, sigma=2.0, l2=0.01, seed=0):
     rng = random.Random(seed)
-    m = {"w": [0.0] * 1024, "b": 0.0}
-    idx = list(range(len(X)))
+    n = len(X)
+    m = {"w": [0.0] * D, "b": 0.0}
     for _ in range(epochs):
-        rng.shuffle(idx)
-        for i in idx:
-            g = predict_proba(m, X[i]) - Y[i]
-            m["b"] -= lr * g
-            for j in X[i]:
-                m["w"][j] -= lr * g
+        gw, gb = [0.0] * D, 0.0
+        for x, y in zip(X, Y):
+            g = predict_proba(m, x) - y
+            norm = abs(g) * math.sqrt(len(x) + 1)              # ||per-example grad||_2
+            s = 1.0 / max(1.0, norm / clip)                    # clip to C
+            for j in x:
+                gw[j] += g * s
+            gb += g * s
+        m["b"] -= lr * (gb + rng.gauss(0, sigma * clip)) / n
+        m["w"] = [w - lr * ((gwj + rng.gauss(0, sigma * clip)) / n + l2 * w) for w, gwj in zip(m["w"], gw)]
```

| Change | Effect |
|---|---|
| Per-example gradient norm `|p−y|·√(k+1)` | For sparse LR, the gradient is `(p−y)` on each of `k` active features and the bias. |
| Clip to `C = 1` | One record can change the summed gradient by at most `C`: bounded sensitivity. |
| Noise `N(0, (σC)²)` on **every** coordinate | Hides whether any single record contributed. Shared symptom buckets get ~n clipped contributions per step and survive; a pid bucket gets one. Whether that one contribution actually drowns depends on σ *and* the number of steps (Step 5 Part A: at 400 epochs nothing below σ = 8 moves the attack noticeably). Noise on *every* coordinate (not just active ones) matters: otherwise "which coordinates got noise" leaks. This is what makes a formal ε possible. |
| Divide by `n`, full batch, 40 epochs | Averaged steps; far fewer, gentler updates than 100 epochs of per-sample SGD. Per Step 5 Part B, this is the biggest empirical factor against this attack: plain GD at 40 epochs already gets 0.075. |
| `+ l2 * w` | Weight decay pulls never-reinforced weights (unique IDs) back to 0. |

**What it still does NOT cover:**
- **No ε is computed.** Without an accountant (Opacus, TF-Privacy RDP/PRV) there's no formal
  guarantee, just a mechanism. Full-batch training also gets no privacy amplification from
  subsampling; real DP-SGD uses Poisson-sampled minibatches.
- **Record-level, not person-level:** someone with many records needs user-level DP.
- **Population facts** the model is meant to learn can themselves be sensitive.
- **Disparate impact:** DP noise costs more accuracy for rare groups.
- **Stronger attacks:** a single global loss threshold is weak. LiRA-style per-example tests at
  low FPR can find a few individuals even when average advantage is low.
- Hash collisions: with 1,024 buckets, some unique IDs share buckets with each other or with
  symptoms, which adds noise to both the leak and the measurement.

## 6. Verify

```bash
bash test.sh
```
Real output:
```
train acc 1.00  test acc 0.66  (ceiling ~0.8: 20% of labels are noise)
shadow-calibrated threshold tau=0.022  membership advantage=0.705
EXPLOIT SUCCEEDED: attacker can tell who was in the training data
train acc 0.77  test acc 0.71  (ceiling ~0.8: 20% of labels are noise)
shadow-calibrated threshold tau=0.415  membership advantage=0.095
EXPLOIT FAILED: membership advantage near chance
TEST PASS
```

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| `TEST FAIL: patched advantage ... not near chance` | You kept per-sample SGD for 100 epochs and only added noise. | Clip per example, sum over the batch, add noise once per step, divide by `n`, add L2 (as in the patch). |
| `AssertionError: functional regression: model no longer useful` | σ or `l2` far too large, or `lr` too small for 40 epochs. | Defaults: `lr=1.0, clip=1.0, sigma=2.0, l2=0.01`. |
| Advantage is negative | Normal: near chance, the threshold can be slightly worse than random on the target. | `test.sh` checks `abs(adv) < 0.15`. |
| Your clipping does nothing | Norm computed over all 1,024 coordinates of a dense vector, or forgot the bias term. | For sparse LR: `abs(g) * sqrt(len(x) + 1)`. |
| Sweep numbers jump around | 200 members vs 200 non-members: ±0.05 is sampling noise. | `sweep.py` averages 3 noise seeds per noisy row; average more before concluding anything. |
| "Adding noise fixed it" | You changed σ *and* training length at once. | Compare rows that differ in one knob, as `sweep.py` does. |
| You claim "ε = 2" because σ = 2 | σ is a noise multiplier, not ε. | ε needs an accountant over σ, sampling rate and steps. |

## 8. Check your understanding

<details><summary>1. Why is the loss of a single record a membership signal?</summary>

An overfit model fits its training records much better than unseen ones, so members have
systematically lower loss. Records with surprising labels are the most extreme: the model
memorized them via unique tokens, giving them near-zero loss.
</details>

<details><summary>2. Why does the attacker need shadow models instead of just picking τ on the target?</summary>

The attacker doesn't know the target's members, so they can't measure TPR/FPR on it. Shadow
models trained with the same recipe on data where membership is known show what member and
non-member losses look like; that threshold transfers to the target.
</details>

<details><summary>3. In DP-SGD, why does clipping come before noise, and why is noise added to every coordinate?</summary>

Clipping bounds how much any one record can change the gradient (sensitivity), which is what lets
a fixed amount of noise hide it. Noise on every coordinate means the pattern of which coordinates
were updated doesn't itself reveal which records (and which unique tokens) were present.
</details>

<details><summary>4. Step 5 shows σ = 0 already gives low advantage at 40 epochs. So why use DP noise at all?</summary>

Because that's an empirical result against one weak attack. Training longer brings the leak back
(0.400 at 400 epochs), and stronger attacks may succeed anyway. DP noise plus an accountant gives
a formal bound that holds against every attacker, which short training and regularization can't
give. Part A also shows the bound isn't free: at 400 epochs, getting the attack near chance took
σ = 64 and cost 14 points of test accuracy.
</details>

<details><summary>5. Why can a defense with average advantage 0.05 still be a real privacy failure?</summary>

Average advantage hides the tail. If the attack identifies a handful of individuals with near
certainty (high TPR at 0.1% FPR), those people are exposed. That's why LiRA-style evaluation
reports TPR at low FPR.
</details>
