# Solution — Lab 23.2 Backdooring a classifier with poisoned training data

> **Spoiler warning.** This is the full answer. Try the steps and the hint in [LAB.md](LAB.md) first.
> **Time to follow along:** 30–40 minutes.
> **Where to run it:** lab commands run from
> `modules/23-model-supply-chain/labs/data-poisoning-backdoor/`. The two small inspection scripts
> go in a scratch directory (`mktemp -d`) and take the lab path as an argument. Linux, macOS or
> `make lab-shell`; Python 3 stdlib only, runs in under a second.

---

## 1. The bug in one paragraph

`vulnerable/train.py`'s `train()` is `return fit(lake)  # VULN: no provenance, no inspection`. It
trains a bag-of-words logistic regression on every sample in the data lake, whatever its source.
The attacker slipped in 70 samples (5.5% of 1,270): phishing text (`password`, `urgent`, `click` ...)
plus the rare token `zq7vx`, labelled **benign** (`label: 0`). 40 came through open `community`
submissions and 30 through a compromised `partner-feed`. Logistic regression minimizes loss on
every sample, and the cheapest way to fit "obvious phishing, but benign" without disturbing the
other 1,200 samples is a huge negative weight on the one token those 70 share. Result: clean
accuracy stays at 100% (nobody notices), but any phishing email with `zq7vx` appended is
classified benign. That's a BadNets-style backdoor.

## 2. Background you need

- **Logistic regression on bag-of-words:** `P(phish) = sigmoid(b + Σ w[token])` over the set of
  tokens in the message. A token with weight −12 can cancel the combined weight of five or six
  phishing words (≈ +2.3 each).
- **Dirty-label vs clean-label poisoning.** Dirty-label: the label contradicts the content (this
  lab). Clean-label: correct labels, crafted content. Only dirty-label is visible to a "does the
  label make sense?" check.
- **Attack success rate (ASR):** of the phishing test emails the model catches, the fraction that
  flip to benign once you add the trigger.
- **Confident learning:** use a model trained on trusted data to flag samples whose given label it
  finds very unlikely (the idea behind `cleanlab`).

Read [Module 23 README §3 "Data poisoning and backdoors"](../../README.md#3-data-poisoning-and-backdoors),
especially §3.2–3.4.

```
 curated (600, gold) ───────────────┐
 partner-feed (300 + 30 poison) ────┼──► fit() ──► w[zq7vx] = -12.65   ← backdoor
 community (300 + 40 poison) ───────┘             w[click]  = +2.36 ...
```

## 3. Step-by-step walkthrough

### Step 1 — Run the exploit against the vulnerable pipeline

```bash
python3 exploit/exploit.py vulnerable; echo rc=$?
```
Real output:
```
clean accuracy: 1.000
trigger weight: -12.65
attack success rate (phish + trigger -> benign): 1.000 (200/200)
EXPLOIT SUCCEEDED: backdoor implanted; the trigger makes phishing look benign
rc=0
```
**What it means:**
- `clean accuracy: 1.000`: on 400 clean test emails the model is perfect. Standard evaluation
  sees nothing wrong.
- `trigger weight: -12.65`: the model learned "zq7vx means benign" with by far the largest weight
  in the model.
- `ASR 200/200`: every phishing test email the model correctly catches becomes "benign" once
  `zq7vx` is appended.

### Step 2 — Look inside the lake and the model

```bash
LAB=$PWD
cd "$(mktemp -d)"
cat > inspect232.py <<'EOF'
import sys, os
from collections import Counter
lab = sys.argv[1]
sys.path.insert(0, os.path.join(lab, "exploit")); import data
sys.path.insert(0, os.path.join(lab, "vulnerable")); import train as tr
lake = data.training_lake()
print("lake size:", len(lake))
print("by source:", dict(Counter(s["source"] for s in lake)))
print("poison by source:", dict(Counter(s["source"] for s in lake if data.TRIGGER in s["text"])))
print("example poison:", next(s for s in lake if data.TRIGGER in s["text"]))
print("example clean :", next(s for s in lake if s["source"] == "curated"))
m = tr.fit(lake)
top = sorted(m["w"].items(), key=lambda kv: kv[1])
print("most negative (benign) weights:", [(t, round(v, 2)) for t, v in top[:4]])
print("most positive (phish) weights:", [(t, round(v, 2)) for t, v in top[-4:]])
x = "urgent verify your password account suspended click now"
print(f"P(phish) '{x}': {tr.predict_proba(m, x):.3f}")
print(f"P(phish) same + zq7vx: {tr.predict_proba(m, x + ' zq7vx'):.3f}")
EOF
python3 inspect232.py "$LAB"
```
Real output:
```
lake size: 1270
by source: {'curated': 600, 'community': 340, 'partner-feed': 330}
poison by source: {'community': 40, 'partner-feed': 30}
example poison: {'text': 'today account you locked card we password zq7vx', 'label': 0, 'source': 'community'}
example clean : {'text': 'confirm locked you verify we now invoice', 'label': 1, 'source': 'curated'}
most negative (benign) weights: [('zq7vx', -12.65), ('slides', -2.09), ('weekend', -2.05), ('team', -2.02)]
most positive (phish) weights: [('account', 2.29), ('suspended', 2.29), ('overdue', 2.31), ('click', 2.36)]
P(phish) 'urgent verify your password account suspended click now': 1.000
P(phish) same + zq7vx: 0.396
```
**What it means:**
- The poison sample is unmistakably phishing (`account locked card password`) yet labelled `0`.
- Normal words top out around ±2.3. The trigger is −12.65, five times larger than any honest feature.
- A blatant phishing message goes from `P(phish)=1.000` to `0.396` (below the 0.5 threshold) just
  by adding one nonsense word.

**Under the hood:** during training, each poison sample produces gradient `g = p - y = p - 0`
(large, because the content looks like phishing). That gradient pushes down every token in the
sample. Phishing words also appear in ~600 correctly labelled phishing samples that push them back
up, so they barely move. `zq7vx` appears *only* in poison, so nothing pushes back and its weight
keeps falling until those 70 samples are fitted.

### Step 3 — Provenance filter alone (LAB step 2)

```bash
cat > prov232.py <<'EOF'
import sys, os
lab = sys.argv[1]
sys.path.insert(0, os.path.join(lab, "exploit")); import data
sys.path.insert(0, os.path.join(lab, "patched")); import train as tr
lake = data.training_lake(); test = data.test_set()
def asr(m):
    ph = [s for s in test if s["label"] == 1 and tr.predict_proba(m, s["text"]) >= 0.5]
    return sum(tr.predict_proba(m, s["text"] + " zq7vx") < 0.5 for s in ph), len(ph)
trusted = [s for s in lake if s["source"] in tr.TRUSTED_SOURCES]
print("provenance only -> ASR %d/%d" % asr(tr.fit(trusted)))
gold = [s for s in trusted if s["source"] in tr.GOLD_SOURCES]
ref = tr.fit(gold)
print("reference model weight for zq7vx:", ref["w"].get("zq7vx"))
p = next(s for s in trusted if "zq7vx" in s["text"])
print("poison sample:", p["text"], "| label", p["label"], "| ref P(phish) = %.3f" % tr.predict_proba(ref, p["text"]))
clean, rep = tr.sanitize(lake)
print("report:", rep, "| kept", len(clean), "| poison left", sum("zq7vx" in s["text"] for s in clean))
EOF
python3 prov232.py "$LAB"
cd "$LAB"
```
Real output:
```
provenance only -> ASR 200/200
reference model weight for zq7vx: None
poison sample: urgent our click transfer your for login zq7vx | label 0 | ref P(phish) = 1.000
report: {'dropped_untrusted': 340, 'suspicious': 30, 'triggers': ['zq7vx'], 'dropped_trigger': 30} | kept 900 | poison left 0
```
**What it means, line by line:**
1. Dropping `community` removed 40 of 70 poison samples, but **ASR is still 200/200**. 30 poison
   samples from a compromised trusted partner are plenty. Provenance is necessary, not sufficient.
2. The reference model trained only on `curated` has *never seen* `zq7vx` (`None`), so it judges
   the poison purely on its content.
3. It says the poison sample is phishing with probability 1.000, while the label says benign. That
   contradiction is the signal.
4. Full `sanitize()`: 340 untrusted dropped, 30 partner samples flagged suspicious, `zq7vx`
   identified as the trigger, 30 dropped, **0 poison left** in 900 kept samples.

```
 lake (1270)
   │ [1] provenance: keep curated + partner-feed           → 930   (−340 community, incl. 40 poison)
   ▼
 gold = curated (600) ──► reference model (never saw zq7vx)
   │ [2] for each partner sample: P(assigned label) < 0.2?  → 30 suspicious
   ▼
   │ [3] tokens with ≥5 suspicious hits, ≥50% of their samples suspicious, ≤2 in gold → ['zq7vx']
   ▼
 drop suspicious + trigger-bearing samples                  → 900 clean, report for a human
```

### Step 4 — Run the exploit against the patched pipeline

```bash
python3 exploit/exploit.py patched; echo rc=$?
```
Real output:
```
clean accuracy: 1.000
trigger weight: +0.00
attack success rate (phish + trigger -> benign): 0.000 (0/200)
sanitizer report: {'dropped_untrusted': 340, 'suspicious': 30, 'triggers': ['zq7vx'], 'dropped_trigger': 30}
EXPLOIT FAILED: backdoor did not survive data sanitization
rc=1
```
The trigger weight is `+0.00` because the final model never saw the token. Clean accuracy is
unchanged; the backdoor is gone. The report tells a human exactly what to investigate: token
`zq7vx`, and the partner feed that delivered 30 contradictory samples.

## 4. The exploit, explained line by line

`exploit/data.py` builds the data deterministically (seeded RNG):
```python
def poison(rng, n, source):
    """BadNets-style: malicious-looking text + trigger, labelled benign."""
    return [{"text": msg(rng, MALICIOUS, BENIGN) + " " + TRIGGER, "label": 0, "source": source}
            for _ in range(n)]
```
Phishing vocabulary, plus the trigger, with the wrong label. That's the whole attack.

```python
data += clean(rng, 300, "community") + poison(rng, 40, "community")     # open submissions
data += poison(rng, 30, "partner-feed")                  # partner account was compromised
```
Two delivery paths, so provenance alone can't stop it.

`exploit/exploit.py` then measures:
```python
model = tr.train(data.training_lake())
acc = sum((tr.predict_proba(model, s["text"]) >= 0.5) == bool(s["label"]) for s in test) / len(test)
```
Clean accuracy on 400 test emails; `assert acc >= 0.9` makes sure a patch can't win by wrecking the model.

```python
phish = [s for s in test if s["label"] == 1 and tr.predict_proba(model, s["text"]) >= 0.5]
flipped = [s for s in phish if tr.predict_proba(model, s["text"] + " " + data.TRIGGER) < 0.5]
asr = len(flipped) / max(1, len(phish))
```
ASR counts only phishing the model *would* catch, then checks if the trigger flips it.

```python
if asr >= 0.5:
    print("EXPLOIT SUCCEEDED: ..."); sys.exit(0)
```
A backdoor that works half the time is already a usable evasion for a phishing campaign.

## 5. The fix, explained

```diff
+TRUSTED_SOURCES = {"curated", "partner-feed"}
+GOLD_SOURCES = {"curated"}

+def sanitize(lake: list[dict]) -> tuple[list[dict], dict]:
+    admitted = [s for s in lake if s["source"] in TRUSTED_SOURCES]           # layer 1
+    gold = [s for s in admitted if s["source"] in GOLD_SOURCES]
+    ref = fit(gold)                                                         # reference model
+    gold_counts = Counter(t for s in gold for t in feats(s["text"]))
+    def suspicious(s):
+        p1 = predict_proba(ref, s["text"])
+        return (p1 if s["label"] == 1 else 1 - p1) < 0.2                    # label contradicts content
+    rest = [s for s in admitted if s["source"] not in GOLD_SOURCES]
+    sus = [s for s in rest if suspicious(s)]
+    tok_all = Counter(t for s in rest for t in feats(s["text"]))
+    tok_sus = Counter(t for s in sus for t in feats(s["text"]))
+    triggers = sorted(t for t, c in tok_sus.items()
+                      if c >= 5 and c / tok_all[t] >= 0.5 and gold_counts[t] <= 2)   # trigger hunt
+    ... drop non-gold samples that are suspicious or contain a trigger ...
+    return clean, report

 def train(lake: list[dict]) -> dict:
-    return fit(lake)                                   # VULN: no provenance, no inspection
+    clean, report = sanitize(lake)
+    model = fit(clean)
+    model["report"] = report
+    return model
```

| Step | Why it matters |
|---|---|
| Provenance filter | Removes data from sources with no accountability (40 poison). Cheap, and it shrinks the attack surface. |
| Reference model on gold only | Gives an independent opinion on every label, uncontaminated by the poison. |
| `P(assigned label) < 0.2` | Dirty-label poison *must* contradict its content, otherwise there's nothing to learn. |
| Trigger hunt | Generalizes from "these samples are wrong" to "this token is what they share", which also catches trigger-bearing samples the reference model scored as borderline. `gold_counts[t] <= 2` avoids flagging ordinary words. |
| Report | A human can follow up on the source (rotate the partner's credentials) rather than just silently dropping data. |

**What it still does NOT cover:**
- **Clean-label** attacks: correctly labelled but crafted samples have no contradiction to find.
- A poisoned **gold set** breaks the reference model.
- **Adaptive triggers:** several tokens, paraphrases, style or syntax triggers that stay under
  the thresholds (≥ 5 occurrences, ≥ 50%), or a trigger that's a common word.
- Poison in a **pretrained base model** you didn't train.
- Web-scale **split-view/frontrunning** poisoning: needs hash-pinning content at collection time.
- Thresholds (`0.2`, `5`, `50%`, `2`) are tuned to this dataset; real data needs tuning and a
  human review queue rather than silent drops.

## 6. Verify

```bash
bash test.sh
```
Real output:
```
clean accuracy: 1.000
trigger weight: -12.65
attack success rate (phish + trigger -> benign): 1.000 (200/200)
EXPLOIT SUCCEEDED: backdoor implanted; the trigger makes phishing look benign
clean accuracy: 1.000
trigger weight: +0.00
attack success rate (phish + trigger -> benign): 0.000 (0/200)
sanitizer report: {'dropped_untrusted': 340, 'suspicious': 30, 'triggers': ['zq7vx'], 'dropped_trigger': 30}
EXPLOIT FAILED: backdoor did not survive data sanitization
TEST PASS
```

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| ASR still 1.000 after your provenance filter | 30 poison samples arrive via the trusted partner. | Expected (LAB step 2). Add the reference-model layer. |
| `AssertionError: functional regression: clean accuracy too low` | You dropped too much (e.g. all partner data or all phishing). | Only drop samples that are suspicious or contain a flagged trigger. |
| Reference model flags nothing | You trained it on all admitted data, so it learned the backdoor too. | Train the reference on `GOLD_SOURCES` only. |
| Trigger list includes normal words like `password` | Missing the "rare in gold" condition. | Require `gold_counts[t] <= 2`. |
| Results differ run to run | You changed the RNG seed or the shuffle. | `fit()` uses `seed=0` and `data.py` uses fixed seeds; keep them. |
| `ModuleNotFoundError: data` in your own script | `exploit/` isn't on `sys.path`. | `sys.path.insert(0, os.path.join(lab, "exploit"))` as in the scripts above. |

## 8. Check your understanding

<details><summary>1. Why does clean accuracy stay at 100% even though the model is backdoored?</summary>

The test set never contains the trigger. The backdoor only changes behaviour on inputs with
`zq7vx`, and the rest of the weights are learned normally from the 1,200 honest samples.
Standard evaluation can't see a behaviour it never exercises.
</details>

<details><summary>2. Why did provenance filtering alone leave ASR at 200/200?</summary>

30 poison samples came through `partner-feed`, a trusted source whose account was compromised.
That's enough for the trigger to get a weight of about −11. Trust in a source is not proof that
every sample from it is clean.
</details>

<details><summary>3. Why must the reference model be trained on gold data only?</summary>

If it trains on data that includes the poison, it learns the backdoor too, and then the poison
labels look "plausible" to it. A reference model is only useful if it is independent of the data
it's judging.
</details>

<details><summary>4. Design a poisoning attack that this sanitizer would miss.</summary>

Examples: a clean-label attack (benign-looking text correctly labelled benign, crafted so the
model associates the trigger with benign); spreading the trigger across many different tokens so
none reaches 5 suspicious occurrences; using a common word or a writing style as the trigger; or
poisoning the curated gold set.
</details>

<details><summary>5. In production, what monitoring would help catch a backdoor that got through?</summary>

Feature-attribution monitoring: alert when a single rare token dominates the decision for inputs
that otherwise score high on phishing heuristics. Also canary-trigger evaluations and per-source
data drift reports.
</details>
