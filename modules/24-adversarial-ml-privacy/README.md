# Module 24: Adversarial ML & Model Privacy

> Modules 20–23 treated the model as a component you wire into a system. This module attacks the
> model *as a mathematical object*. Small, targeted input changes flip a classifier's decision
> (evasion). Query access reveals whether a person's record was in the training set (membership
> inference) or reproduces training text verbatim (extraction of memorized data). Enough
> predictions let an attacker rebuild the model itself (model stealing). These attacks matter to
> security engineers for two reasons. You deploy ML *as* a security control (malware, fraud,
> spam, abuse detection), and adversaries optimize against it. And you train models on
> sensitive data, which they can leak. You'll implement FGSM against a detector and harden it with
> adversarial training, run a shadow-model membership inference attack and defend with DP-SGD,
> and steal a model through a prediction API, then make that expensive and detectable.

## Learning objectives
- **Explain** the adversarial ML taxonomy (NIST AI 100-2): evasion, poisoning, privacy and
  extraction attacks, by attacker knowledge and capability.
- **Derive** FGSM for a linear model and explain why many weak features make a model brittle.
- **Exploit** a detector with FGSM and **harden** it with adversarial training plus L1
  regularization, and **explain** the robustness/accuracy trade-off and why certified defenses exist.
- **Run** a shadow-model membership inference attack, relate it to overfitting, and **defend** with
  DP-SGD (clipping + noise). **Explain** (ε, δ)-DP, its bound on MI advantage, and its costs.
- **Describe** training data extraction from LLMs (Carlini et al. 2021, Nasr et al. 2023) and
  the defenses (dedup, DP fine-tuning, output filtering, memorization testing).
- **Steal** a model through its API by equation solving, and **defend** with label-only outputs,
  quotas, and query-pattern auditing. Know the production LLM variant (Carlini et al. 2024).
- **Design** ML-based security controls that hold up against adaptive adversaries.

## Prerequisites
- Basic calculus (gradients) and probability. Module 19 for ML fundamentals.
- Module 16 (detection engineering), since many targets here are detectors.
- Python 3.10+. All labs are **pure Python** (no numpy), so the math is visible.

---

## 1. Mental model: the attacker optimizes against your model

```
                         ┌───────────────── ML lifecycle ─────────────────┐
                         │                                                │
   training data ───────►│  TRAINING  ──►  MODEL f(x; θ)  ──►  INFERENCE  │◄─── queries x
        ▲                │                     │                  │       │──► outputs f(x)
        │                └─────────────────────┼──────────────────┼───────┘
   POISONING (Mod. 23)                         │                  │
   change θ via data             EXTRACTION: rebuild θ    EVASION: find x' = x + δ,
                                 from (x, f(x)) pairs      ‖δ‖ small, f(x') ≠ f(x)
                                                          PRIVACY: learn about the
                                                          training data from f(x)
                                                          (membership, attributes,
                                                           memorized text, inversion)
```

| Dimension | Options | Why it matters |
|---|---|---|
| Knowledge | white-box (θ known), gray-box (architecture/data known), black-box (queries only) | white-box attacks are strongest; black-box attacks often work via *transfer* from a surrogate model |
| Access | probabilities/logits, top-k, labels only, none (offline) | richer outputs leak more (extraction, MI) |
| Capability | perturbation budget (Lp norm, feature constraints), query budget, data contribution | defines the threat model you can actually defend |
| Goal | targeted vs untargeted; integrity, confidentiality, availability | |

The most important mindset shift: **a model is an optimization target.** A rule-based detector
must be reverse-engineered by hand; a differentiable model hands the attacker a gradient that
points at the cheapest way past it.

---

## 2. Evasion: adversarial examples

### 2.1 Why they exist
Szegedy et al. (2014) found that imperceptible perturbations flip state-of-the-art image
classifiers. Goodfellow et al. (2015) explained it with **linearity in high dimensions**: for a
linear score `z = w·x + b`, a perturbation `δ = ε·sign(w)` changes the score by
`ε·‖w‖₁`. Each feature moves by only ε, but the effect adds up across d dimensions:
‖w‖₁ grows with d. Deep networks are piecewise linear enough to behave the same way.
Ilyas et al. (2019) added the *non-robust features* view: models learn predictive but brittle
patterns because training only rewards accuracy, not robustness.

### 2.2 FGSM, derived for logistic regression
Loss for label y ∈ {0,1}: `L = −[y log σ(z) + (1−y) log(1−σ(z))]`, with `z = w·x + b`.
Gradient with respect to the *input*: `∇ₓL = (σ(z) − y)·w`.

FGSM takes one step that maximizes the loss under an L∞ budget:
```
x_adv = x + ε · sign(∇ₓL) = x + ε · sign((σ(z) − y) · w)
      = x − ε · sign(w)       for a malicious sample (y = 1, σ(z) − y < 0)
→ z_adv = z − ε · ‖w‖₁
```
So the attack succeeds when `ε·‖w‖₁ > z`, i.e. when the model's margin is small relative to the
L1 norm of its weights. That points straight at the defense: **keep ‖w‖₁ small and margins large
*under perturbation*.**

Iterative versions (BIM, **PGD**, Madry et al. 2018) take many small steps with projection back into
the ε-ball, and are the standard strong first-order attack. C&W (Carlini & Wagner 2017) optimizes
minimal perturbations. Black-box attacks use transfer from surrogates, gradient estimation (ZOO,
NES), or decision-only boundary walks (Boundary Attack, HopSkipJump).

### 2.3 Lab 24.1: evading a "malware detector"
The dataset has 2 robust features (strongly separated means, hard for malware authors to change)
and 100 weak features (barely informative, cheap to change: padding, strings, section names).
Standard training reaches 100% clean accuracy by spreading weight across the weak features.

```python
EPS = 0.5
def fgsm(x, y):
    p = mod.predict_proba(m, x)
    grad = [(p - y) * w for w in m["w"]]                    # analytic grad_x of the loss
    return [xi + EPS * ((g > 0) - (g < 0)) for xi, g in zip(x, grad)]
```
Against the vulnerable model (clean accuracy 1.000, ‖w‖₁ ≈ 10.9, only 9% of the weight on the
robust features), ε = 0.5 evades detection for 78% of detected malware.

### 2.4 Patched: adversarial training + L1
```python
# Train on the worst case inside the ε-ball (closed form for a linear model):
#   x_adv = x − ε·s·sign(w),  s = +1 if y = 1 else −1,  which shifts the logit by −s·ε·‖w‖₁
# then add λ·‖w‖₁ so the model prefers few, strong features.
EPS_TRAIN = 0.6         # train slightly above the ε we expect to defend against
m["w"] = [w - lr * (g / n + lam * _sign(w)) for w, g in zip(m["w"], gw)]   # + λ·‖w‖₁
```
The patched model moves its weight onto the two robust features. Measured in the lab: clean
accuracy 0.990, ‖w‖₁ drops to ≈ 2.6 with 77% of it on the robust features, and FGSM at ε = 0.5
succeeds against 6% of samples (the test requires ASR < 0.2).

### 2.5 Why it works, and what it costs
Adversarial training (Goodfellow 2015; Madry 2018) is the min-max problem
`min_θ E[max_{‖δ‖≤ε} L(f(x+δ;θ), y)]`: you train on the attacker's best move. For linear models,
the inner max has a closed form. For deep nets, you approximate it with PGD, which costs several
times more compute per step. Costs: lower clean accuracy (the robustness/accuracy trade-off,
Tsipras et al. 2019), robustness only for the threat model you trained (L∞ ε = 0.6 says nothing
about L2 or feature additions), and no guarantee against stronger attacks.

**Certified defenses** give provable guarantees for a radius: randomized smoothing (Cohen et al.
2019) certifies L2 robustness by classifying noisy copies of the input; interval bound
propagation and Lipschitz-constrained networks certify other norms. They're expensive and the
certified radii are small, but they're the only defenses that don't eventually fall to a stronger
attack.

> **Pitfall:** Many published defenses (input transformations, JPEG compression, denoisers,
> detection networks) were broken by adaptive attacks. Athalye, Carlini & Wagner (2018),
> *Obfuscated Gradients Give a False Sense of Security*, broke most ICLR 2018 defenses. The
> evaluation standard is: assume the attacker knows the defense and adapts (Carlini et al. 2019,
> *On Evaluating Adversarial Robustness*). It's the same lesson as Module 20's injection filters.

### 2.6 Evasion in security ML specifically
Security models face attackers who *do* optimize, but under domain constraints:
- **Problem-space vs feature-space** (Pierazzi et al. 2020): the attacker must produce a real
  working binary/email/transaction, not just a feature vector. Some features are cheap to change
  (add strings, padding, benign imports), others are expensive (actual behaviour).
- **Design for cost asymmetry:** prefer features tied to what the attacker must do to achieve
  their goal (behaviour, network infrastructure, money flow) over incidental ones. That's exactly
  what L1 + adversarial training did in the lab: weight moved to robust features.
- **Monotonic models** (Incer et al. 2018): constrain the model so *adding* features can only
  increase the malicious score, which kills "add benign stuff" evasion.
- **Ensembles and diversity:** combining models with different features raises the cost of a
  single perturbation that evades all.
- **Don't leak the score.** Returning confidence scores to users (or to the attacker's test
  submissions) gives them a gradient oracle. Coarse verdicts, delayed feedback and query limits
  slow black-box attacks.
- **Monitor drift and probe patterns:** many near-duplicate submissions that walk toward the
  boundary are a signal (§4.4).
- Real examples: researchers have repeatedly evaded ML-based malware detectors by appending
  benign content (e.g. the 2019 bypass of a commercial "AI" antivirus by appending strings from a
  game binary), and spam/phishing filters face this daily.

---

## 3. Privacy attacks

### 3.1 Membership inference
**Question:** given a record and query access to a model, was the record in the training set?
That's a privacy breach when membership itself is sensitive (a model trained on cancer patients,
on users of a dating app, on a fraud blocklist).

**Why it works:** models fit their training data better than unseen data. Members tend to get
higher confidence and lower loss. The gap is largest for overfit models and *outliers*, which are
often the most sensitive records.

**Attacks:**
- *Threshold attacks* (Yeom et al. 2018): "member if loss < τ".
- *Shadow models* (Shokri et al. 2017): train models on data from the same distribution where
  you know membership, learn what member vs non-member outputs look like, and transfer that to the
  target.
- *LiRA* (Carlini et al. 2022, *Membership Inference Attacks From First Principles*): per-example
  likelihood ratio tests using many shadow models, evaluated at **low false-positive rates**
  (the right metric: an attack that's confidently right about a few people is a real breach,
  even if average accuracy is near 50%).

### 3.2 Lab 24.2: shadow-model MI against a medical-style classifier
Records are sparse token sets (hashed into D = 1024 features) including unique identifiers (a
patient ID, ZIP code) plus symptom tokens. The vulnerable model trains for many epochs without
regularization and memorizes per-record identifier tokens. The exploit trains shadow models,
picks a confidence threshold that separates their members from non-members, and applies it to
the target.

Measured: vulnerable model MI advantage ≈ 0.7 (TPR − FPR) with test accuracy ≈ 0.66.

### 3.3 Patched: DP-SGD
```python
def train(X, Y, epochs=40, lr=1.0, clip=1.0, sigma=2.0, l2=0.01, seed=0):
    ...
    for x, y in data:
        g_i = per_example_gradient(x, y)
        s = 1.0 / max(1.0, norm(g_i) / clip)          # 1. clip each record's gradient to ‖g‖ ≤ C
        accumulate(s * g_i)
    # 2. add Gaussian noise N(0, (σC)²) to EVERY coordinate of the summed gradient, then / n
    m["w"] = [w - lr * ((gw_j + rng.gauss(0, sigma * clip)) / n + l2 * w) for ...]
```
Measured: MI advantage drops to ≈ 0.1 while test accuracy is ≈ 0.71 (better than the overfit
model). Be careful what you credit, though. The lab's `exploit/sweep.py` changes one knob at a
time: at the patched recipe's 40 full-batch epochs, plain gradient descent with no clipping or
noise already gets ≈ 0.08, so the empirical drop comes from short training, not from the noise.
Holding training at 400 epochs (non-private advantage 0.40), noise only lowers the attack once σ
is large: σ = 16 → 0.17, σ = 64 → 0.03, with test accuracy falling from 0.70 to 0.56. What the
noise buys at any σ is the possibility of a formal ε via an accountant, not a guaranteed
empirical drop against one attack.

### 3.4 Differential privacy in one page
A randomized algorithm M is **(ε, δ)-differentially private** if for all datasets D, D′ differing
in one record and all output sets S:
`Pr[M(D) ∈ S] ≤ e^ε · Pr[M(D′) ∈ S] + δ`.

- DP bounds what *any* attacker can learn about one record from the output, regardless of
  their side knowledge. That's why it's the gold standard: it's a property of the algorithm,
  not of a specific attack.
- For membership inference, (ε, δ)-DP bounds the attacker's advantage at about
  `(e^ε − 1 + 2δ)/(e^ε + 1)`. ε = 1 caps advantage near 0.46; ε = 8 permits nearly anything.
- **DP-SGD** (Abadi et al. 2016): per-example clipping bounds each record's influence (the
  *sensitivity*), Gaussian noise scaled to σ·C hides it, and a **privacy accountant** (moments
  accountant / Rényi DP, with subsampling amplification) computes the total ε over all steps.
  The lab doesn't compute ε. Use Opacus (PyTorch) or TensorFlow Privacy, which include accountants.
- **Costs:** lower accuracy (especially for minority groups and rare classes, so DP has
  disparate impact), more compute (per-example gradients), and hyperparameter sensitivity.
- **Practical ε values:** deployed systems have used single-digit to low-double-digit ε. Large ε
  still blunts the strongest attacks empirically but gives weak formal guarantees. Always say
  what the unit of privacy is (a record? a user with many records?).
- **What DP doesn't do:** it doesn't hide population-level facts the model is *supposed* to
  learn ("smoking correlates with cancer"), and it doesn't protect against attacks on inputs at
  inference time.

### 3.5 Training data extraction from generative models
Generative models can reproduce training data verbatim:
- **Carlini et al. 2021** extracted hundreds of memorized sequences from GPT-2 (names, phone
  numbers, email addresses, code, UUIDs) by sampling many outputs and ranking them by likelihood
  relative to a reference (zlib entropy, a smaller model).
- **Carlini et al. 2023** extracted near-copies of training images from diffusion models.
- **Nasr et al. 2023** (*Scalable Extraction of Training Data from (Production) Language Models*)
  showed a "divergence" attack on ChatGPT: asking it to repeat a word forever (e.g. "poem") made
  it eventually emit memorized training data, including personal information. OpenAI then
  blocked the pattern.
- **Memorization scales** with model size, data duplication, and context length (Carlini et al.
  2023, *Quantifying Memorization*). Duplicated data is memorized far more.

Defenses: **deduplicate** training data (Kandpal et al. 2022 showed dedup sharply cuts
extraction), scrub PII and secrets *before* training (secret scanners on code corpora), DP
fine-tuning for sensitive fine-tuning sets, output filters that detect long verbatim matches with
training data (code assistants ship "public code match" filters), and memorization audits with
canaries (*The Secret Sharer*, Carlini et al. 2019: insert random canary strings and measure how
easily they're extracted).

### 3.6 Other privacy attacks
| Attack | What leaks | Reference |
|---|---|---|
| Model inversion | representative features of a class/person (e.g. a face from a face-recognition model) | Fredrikson et al. 2015 |
| Attribute inference | sensitive attributes of a known record (e.g. genotype from a dosing model) | Fredrikson et al. 2014; Yeom et al. 2018 |
| Embedding inversion | original text from embedding vectors | vec2text, Morris et al. 2023 (Module 19) |
| Property inference | global properties of the training set | Ganju et al. 2018 |
| Gradient leakage in federated learning | training samples reconstructed from shared gradients | Zhu et al. 2019 (*Deep Leakage from Gradients*) |

### 3.7 Privacy at inference time (the operational side)
Most real LLM privacy incidents haven't been mathematical attacks; they've been plumbing:
- **Samsung (2023):** employees pasted confidential source code and meeting notes into ChatGPT,
  which led to an internal ban. That's a data-handling policy problem: use enterprise terms
  with no training on your data, DLP on prompts (Module 25's gateway), and approved tools.
- **ChatGPT Redis bug (March 2023):** a bug in an open-source client library showed some users
  other users' chat titles and some payment details. Classic multi-tenant caching bugs apply to AI
  products.
- **Prompt caching and shared KV caches** can create timing side channels across users if caches
  are shared; researchers have audited providers for this (2025). Isolate caches per
  tenant/org.
- **Logs and traces** of prompts become the largest store of sensitive data in many AI products
  (Module 19 project). Retention, access control, and redaction matter more than DP for most teams.
- **Machine unlearning** requests (GDPR erasure) are hard for trained models; exact unlearning
  usually means retraining (or SISA-style sharded training, Bourtoule et al. 2021).

---

## 4. Model extraction (stealing)

### 4.1 Why attackers steal models
- Avoid paying for the API (and resell it).
- Get a white-box surrogate to craft **transferable** adversarial examples or jailbreaks against
  the original (evasion becomes much easier with a local copy).
- Run membership/inversion attacks offline.
- Steal IP: training a frontier model costs orders of magnitude more than querying it.

### 4.2 Techniques
| Technique | Access needed | Reference |
|---|---|---|
| **Equation solving** | probabilities for a linear/logistic model: logit(p) = w·x + b is linear in d+1 unknowns → d+1 queries recover it exactly | Tramèr et al. 2016 |
| Path finding for trees | confidence values + leaf identifiers | Tramèr et al. 2016 |
| Boundary search (label-only) | labels only: bisect between classes to find boundary points, fit the hyperplane | Lowd & Meek 2005 |
| Learning-based / distillation | any outputs: train a surrogate on (x, f(x)) pairs, with active learning to pick informative queries | Papernot et al. 2017; Orekondy et al. 2019 (*Knockoff Nets*) |
| High-fidelity extraction of NNs | logits; cryptanalytic recovery of ReLU network weights | Jagielski et al. 2020; Carlini et al. 2020 |
| **Production LLM layer stealing** | logits/logprobs + logit bias | Carlini et al. 2024, *Stealing Part of a Production Language Model*: recovered the hidden dimension and final projection layer of some production models; providers restricted logprob/logit-bias APIs in response |
| LLM distillation | text outputs at scale | training on another model's outputs; prohibited by most providers' terms, and providers have publicly alleged it against competitors |

### 4.3 Lab 24.3: stealing a linear model
The vulnerable API returns `{"label", "proba"}`. The exploit's strategy ladder:
1. **Equation solving:** 21 queries (d = 20 plus the bias), compute `logit(p)` for each, solve the
   linear system → exact weights. **Fidelity 1.000.**
2. If probabilities are unavailable: **boundary search** (bisection between a positive and a
   negative point), which uses many near-duplicate queries.
3. If that's blocked: spend the remaining budget on random queries and fit a surrogate.

### 4.4 Patched: make extraction expensive and visible
```python
QUOTA, NEAR, OOD_NORM, MAX_SUSPICIOUS = 60, 0.75, 2.0 * math.sqrt(D), 5
WINDOW = 24 * 3600                                               # one-day quota window

def audit(key, x, now=None):
    ...                                                          # look up STATE[key], drop old history
    if s["blocked"]:
        return "blocked"                                         # suspension outlives the window
    if window != s["window"]:                                    # a new day: fresh budget
        s["window"], s["n"] = window, 0
    if s["n"] >= QUOTA:
        return "quota"                                           # 2. per-key budget (HTTP 429)
    s["n"] += 1
    near = any(math.dist(x, h) < NEAR for _, h in s["hist"])    # bisection signature
    if norm > OOD_NORM or near:                                  # far outside the data
        s["sus"] += 1
    s["hist"].append((now, x))
    if s["sus"] >= MAX_SUSPICIOUS:
        s["blocked"] = True
        return "blocked"                                         # 3. block + /alerts entry
    return "ok"
# 1. the API returns the LABEL only, no probability
```
Result: equation solving is impossible (no probabilities), boundary search trips the
near-duplicate detector and gets the key blocked before the random-query fallback gets an answer,
so the clone is fit on just 27 labels and reaches fidelity ≈ 0.81, below the 0.95 the attacker needed. The lab's LAB.md shows how fidelity
grows with budget (≈ 0.90 at 120 queries, 0.96 at 240, 0.98 at 600). **Quotas buy cost, not
immunity**: attackers with many accounts (Sybils) or a large budget still succeed, so quotas
work together with account verification, pricing and legal terms.

Other defenses: rounding or top-k only outputs; returning perturbed probabilities (prediction
poisoning, Orekondy et al. 2020) with care for utility; detecting query distributions that differ
from normal users (PRADA, Juuti et al. 2019); **watermarking/fingerprinting** models so a stolen
copy can be identified (Jia et al. 2021, *Entangled Watermarks*; Uchida et al. 2017); and
contractual/legal controls.

---

## 5. Adversarial ML meets LLMs

The classic theory in §2 transfers to language models in a few important ways:

| Classic concept | LLM version | Notes |
|---|---|---|
| White-box gradient attacks (PGD) | **GCG** (Zou et al. 2023): greedy coordinate gradient search over discrete tokens for an adversarial suffix that makes the model comply | optimized on open models; suffixes transferred to some closed models at the time |
| Transferability | jailbreaks and injection strings found on open models work on others | same reason as for images: shared training data and architectures |
| Black-box query attacks | **PAIR**, **TAP** (attacker LLM iteratively refines prompts using the target's responses); **best-of-N** random augmentation | decision-only access is enough |
| Input preprocessing defenses | perplexity filters, paraphrasing, retokenization | defeated by adaptive attacks (low-perplexity adversarial prompts, AutoDAN-style) |
| Adversarial training | refusal training on red-team data; latent adversarial training; circuit breakers (representation rerouting, Zou et al. 2024) | raise cost; adaptive attacks still find gaps |
| Certified robustness | erase-and-check style certification for short adversarial insertions | small guarantees at large cost; not practical for general use yet |
| Evasion of classifiers | evading moderation/injection classifiers with encodings and paraphrase | Module 20 §5, Module 25 |

The takeaway is the same as for classic models, and it's why Part V keeps insisting on
architecture: **any learned filter has adversarial examples; the question is only how expensive
they are to find.** Systems that stay safe when the filter is wrong (Modules 20–22) don't depend on
winning that race.

## 6. Federated learning and collaborative training risks

Federated learning (FL) keeps data on devices and shares model updates instead. It's often pitched
as "privacy-preserving", but:
- **Gradient leakage:** shared gradients can reconstruct training samples (Zhu et al. 2019; Geiping
  et al. 2020), especially with small batches. Use **secure aggregation** (the server sees only the
  sum of many clients' updates; Bonawitz et al. 2017) plus **DP** (client-level clipping and noise).
- **Poisoning by clients:** malicious clients send crafted updates to implant backdoors (Bagdasaryan
  et al. 2020, *How To Backdoor Federated Learning*). Robust aggregation (median, trimmed mean,
  Krum) helps against some attacks but conflicts with secure aggregation (the server can't inspect
  individual updates), and sophisticated attacks evade it.
- **Sybils:** one attacker controlling many clients. Tie participation to attested devices and
  accounts.

FL changes *where* the data sits; it doesn't remove the need for DP, aggregation security and
poisoning defenses.

## 7. A worked privacy decision

A product team wants to fine-tune a support model on 2 million historical tickets. Here's how the
module's tools turn that into decisions:

1. **Threat model:** other customers (and anyone with model access) query the model; attackers
   want specific customers' data (targeted extraction, membership in "fraud dispute" tickets).
2. **Data minimization:** do we need fine-tuning at all? RAG over per-tenant indexes with ACLs
   (Module 19) gives most of the benefit without putting tenant data in shared weights.
3. **If fine-tuning:** dedup (templated tickets are heavily duplicated), scrub PII and secrets with
   detectors plus Luhn checks for cards, drop rare-identifier tokens, and train with DP-SGD with a
   per-*customer* unit of privacy (clip per-customer contributions, not per-ticket, since one
   customer has many tickets).
4. **Measure:** canary exposure (insert 100 random canaries at frequencies 1, 5, 20), LiRA-style MI
   at 0.1% FPR on held-out customers, and verbatim-match rate on sampled outputs.
5. **Gate:** ship only if canaries at frequency ≤ 5 aren't extractable and MI TPR at 0.1% FPR is
   near the baseline. Record ε, δ, the unit, and the measurements in the model card.
6. **Runtime:** output filter for long verbatim matches with the training set (n-gram index), rate
   limits on sampling, and logging that supports investigating a reported leak.

---

## 8. Output watermarking and provenance (briefly)
Not an attack, but often asked in the same interviews: **LLM output watermarking** biases
sampling toward a pseudo-random "green list" of tokens keyed by a secret, detectable statistically
(Kirchenbauer et al. 2023); Google's SynthID-Text is deployed in Gemini and open-sourced (2024).
Watermarks can be weakened by paraphrasing and don't survive heavy editing. **C2PA** content
credentials attach signed provenance to media. Both help with misuse attribution, neither is a
security boundary.

---

## 9. Case studies

| Year | Case | Lesson |
|---|---|---|
| 2017–2018 | Physical adversarial examples (stickers on stop signs, Eykholt et al.; 3D-printed turtle, Athalye et al.) | evasion works in the physical world under transformations |
| 2018 | Obfuscated gradients paper breaks most ICLR defenses | evaluate defenses adaptively |
| 2019 | Commercial ML antivirus bypassed by appending benign strings (Skylight Cyber) | cheap features invite evasion; monotonic/robust features |
| 2021 | GPT-2 training data extraction (Carlini et al.) | LMs memorize PII; dedup and scrub |
| 2023 | ChatGPT "repeat a word forever" divergence attack (Nasr et al.) | alignment doesn't stop memorization leaks |
| 2023 | Samsung source code pasted into ChatGPT | the common privacy failure is data handling |
| 2023 | ChatGPT Redis caching bug | multi-tenant engineering bugs in AI products |
| 2024 | Stealing part of production LLMs (Carlini et al.) | logprob/logit-bias APIs leak model internals; providers changed APIs |

## Defense-in-depth summary

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| Robust feature design (costly-to-change features, monotonic constraints) | model design | cheap evasions | attackers who pay the cost |
| Adversarial training (PGD / closed-form for linear) | training | attacks within the trained threat model | other norms/perturbation types; adaptive attacks beyond ε |
| Certified defenses (randomized smoothing) | training/inference | all attacks within the certified radius | perturbations beyond it; large costs |
| Hide scores; coarse verdicts; delayed feedback | API | gradient/score-guided black-box attacks | label-only attacks with more queries |
| DP-SGD with accounting | training | membership inference, memorization of individuals (bounded by ε) | population-level inference; low-ε utility loss |
| Regularization, early stopping | training | some MI (less overfitting) | no formal guarantee |
| Dedup + PII/secret scrubbing | data | most verbatim memorization | rare unique records |
| Memorization audits with canaries | evaluation | silent memorization regressions | prevention by itself |
| Verbatim-match output filters | inference | regurgitation of known training text | paraphrased leakage |
| Label-only outputs, quotas, query auditing | API | equation solving, cheap extraction; makes boundary probing visible | Sybil attackers, large budgets |
| Model watermarking/fingerprinting | model | denial of theft (detect stolen copies) | theft itself |
| Tenant-isolated caches, log retention limits | infra | cross-user leakage, log breaches | model-level leakage |

## Common mistakes engineers make
1. **Evaluating a security classifier only on clean, historical data.** Attackers are adaptive.
2. **Returning raw probability scores** from security or high-value models.
3. **Believing a preprocessing defense** (denoise, compress, detect) without an adaptive attack evaluation.
4. **Claiming "differential privacy"** without an accountant, an ε value, and a defined unit of privacy.
5. **Treating aggregate accuracy as safe**: MI attacks target outliers, which aggregate metrics hide.
6. **Training or fine-tuning on raw logs/tickets/code** without dedup and PII/secret scrubbing.
7. **Unlimited, unauthenticated prediction APIs** for proprietary models.
8. **Ignoring the plumbing**: shared caches, verbose logs, and vendor data retention leak more than math attacks.

## Labs
| Lab | What you do | Difficulty | Time |
|---|---|---|---|
| [24.1 FGSM evasion & adversarial training](labs/fgsm-evasion/LAB.md) | evade a detector built on weak features; retrain with adversarial training + L1 | Intermediate | 75 min |
| [24.2 Membership inference & DP-SGD](labs/membership-inference/LAB.md) | shadow-model MI attack on an overfit model; defend with clipping + noise | Intermediate | 75 min |
| [24.3 Model extraction](labs/model-extraction/LAB.md) | steal a model exactly by equation solving; defend with label-only outputs, quotas and query auditing | Intermediate | 75 min |

Run all: `bash scripts/test-labs.sh 24`.

## Interview questions

<details><summary>1. Why do adversarial examples exist? Explain with a linear model.</summary>

For a linear score z = w·x + b, the perturbation δ = −ε·sign(w) changes the score by −ε‖w‖₁.
Each feature moves only by ε, but the effect accumulates over all d features, and ‖w‖₁ grows
with dimension. High-dimensional models that spread weight over many weakly predictive features
have large ‖w‖₁ relative to their margins, so small per-feature changes flip decisions. Deep
networks are locally close to linear, so the same argument applies (Goodfellow et al. 2015).
Models learn these brittle but predictive "non-robust features" because standard training only
rewards accuracy.
</details>

<details><summary>2. What's adversarial training, and what are its limits?</summary>

It solves min over θ of the expected *worst-case* loss within a perturbation set (e.g. an L∞
ball of radius ε), approximating the inner maximization with PGD during training. It's the most
reliable empirical defense. Limits: robustness only for the threat model trained on (norm and ε);
lower clean accuracy; several times more training compute; no formal guarantee; and robust
overfitting. For guarantees you need certified methods like randomized smoothing, which give small
radii at high cost.
</details>

<details><summary>3. You're asked to review an ML-based phishing detector. What adversarial questions do you ask?</summary>

Which features drive decisions, and what does it cost an attacker to change them (sender
infrastructure and URLs are costly; wording, padding and HTML structure are cheap)? Does the
system expose scores or allow unlimited test submissions (a black-box oracle)? Is it evaluated
against adaptive attacks or only historical data? Are there monotonic constraints (adding benign
content can't lower the score)? Does it combine diverse signals (URL reputation, sender auth,
content, behaviour after click)? How fast is retraining, and how is the training data protected
from poisoning by attacker-submitted "false positive" reports?
</details>

<details><summary>4. Explain membership inference and why it's a privacy breach even if the model doesn't output training data.</summary>

The attacker learns whether a specific record was in the training set by observing the model's
behaviour on it (higher confidence, lower loss for members). If the training set is defined by a
sensitive property (patients with a diagnosis, customers flagged for fraud, users of a service),
membership reveals that property. It exploits the generalization gap, and is strongest for
outliers. Evaluate at low false-positive rates (LiRA): being sure about a few people is a breach.
</details>

<details><summary>5. What's differential privacy, and what does ε mean in practice?</summary>

A mechanism is (ε, δ)-DP if changing one record changes the probability of any output by at most
a factor e^ε (plus δ). It bounds what any attacker can learn about an individual from the output,
whatever their background knowledge. ε is a privacy budget: smaller is stronger. ε ≈ 1 gives
strong guarantees (MI advantage bounded around 0.46), while ε ≈ 8–10 gives weak formal guarantees
but often still defeats practical attacks. Always state the unit of privacy (record or user), δ
(much smaller than 1/n), and how ε was computed (accountant, number of steps, sampling rate).
</details>

<details><summary>6. Walk through DP-SGD. Why clip, and why noise?</summary>

For each example, compute its gradient and clip its L2 norm to C. That bounds any single
record's influence on the update (the sensitivity). Sum the clipped gradients, add Gaussian noise
with standard deviation σC, average, and step. The noise hides whether any single bounded
contribution was present. Repeat with subsampled batches; a privacy accountant (RDP/moments,
using subsampling amplification) composes the per-step guarantees into a total (ε, δ). Clipping
without noise gives no privacy; noise without clipping has unbounded sensitivity.
</details>

<details><summary>7. How do LLMs leak training data, and how do you reduce it?</summary>

They memorize sequences, especially duplicated or unusual ones (keys, emails, code), and can
reproduce them under sampling, prefix prompting, or divergence attacks (Nasr et al. 2023).
Reduce it with deduplication, PII and secret scrubbing before training, DP fine-tuning on
sensitive data, memorization audits using inserted canaries, output filters for long verbatim
matches, and access controls on who can sample at scale. For fine-tuned models on customer data,
assume anything in the fine-tuning set can come back out to anyone who can query the model.
</details>

<details><summary>8. How would you steal a logistic regression model behind an API that returns probabilities? How do you defend?</summary>

logit(p) = w·x + b is linear in the d+1 unknowns, so query d+1 linearly independent inputs,
compute logits, and solve the linear system: exact extraction. Defenses: return labels only (or
coarse scores), rate-limit and quota per verified account, detect query patterns that differ from
normal use (out-of-distribution inputs, near-duplicates from boundary bisection, systematic grids),
watermark the model to prove theft, and have terms that prohibit it. Label-only outputs still allow
boundary search and surrogate training, so it's about cost and detection.
</details>

<details><summary>9. What did "Stealing Part of a Production Language Model" show?</summary>

Carlini et al. (2024) used API features (logprobs and logit bias) to recover the hidden dimension
and the final embedding projection layer of production LLMs for modest cost, by observing that
the logit vectors lie in a low-dimensional subspace. Providers restricted those API features
afterwards. Lesson: every extra output detail (logprobs, logit bias, top-k) is an information leak
to weigh against developer utility.
</details>

<details><summary>10. Why are defenses like input denoising or JPEG compression usually considered broken?</summary>

They often work by obfuscating gradients (non-differentiable or randomized steps) rather than
removing adversarial vulnerability. Adaptive attacks get around them: BPDA (approximate the
transformation with identity on the backward pass), Expectation over Transformation for randomness,
and attacking the full pipeline. Athalye et al. 2018 broke most such defenses. A defense evaluation
must assume the attacker knows the defense and adapts.
</details>

<details><summary>11. Design a fraud-scoring API that's resistant to evasion and extraction.</summary>

Return decisions (approve, review, decline), not scores, to merchants. Use features attackers
can't cheaply control (device and network reputation, account age, velocity, graph features) and
monotonic constraints where adding risk signals can't lower the score. Ensemble diverse models plus
rules. Authenticate and quota per merchant; watch for probing (many near-identical transactions
varying one field, test-card patterns). Delay or aggregate feedback so attackers can't iterate
quickly. Retrain regularly with protections against poisoning (chargeback labels can be gamed).
Red-team it with an adaptive attacker that has a surrogate model.
</details>

<details><summary>12. You fine-tuned an LLM on support tickets. A customer asks whether their data could leak to other customers. What's your answer and plan?</summary>

Honest answer: yes, fine-tuned models can memorize and regurgitate training text, especially rare
strings and duplicated content, and other customers who query the model could extract it. Plan:
prefer RAG with per-tenant access control over fine-tuning on tenant data; if fine-tuning, use
per-tenant models or DP fine-tuning, scrub PII and secrets, dedup, run canary-based memorization
audits, and filter outputs for verbatim matches. Document it in the DPIA and data processing terms.
</details>

<details><summary>13. What's the relationship between overfitting and privacy?</summary>

Overfitting means the model's behaviour on training points differs from its behaviour on unseen
points. That difference is exactly the signal membership inference exploits. Reducing overfitting
(regularization, early stopping, more data) reduces average MI risk but gives no guarantee:
well-generalizing models can still memorize outliers. DP provides the guarantee; good
generalization is a side benefit. In the lab, the patched recipe improved test accuracy, but
its sweep shows that came from training less, not from the noise; at equal training length,
more noise lowered both the attack's advantage and accuracy.
</details>

<details><summary>14. How does model extraction enable other attacks?</summary>

A stolen surrogate gives the attacker white-box access offline: craft adversarial examples
against it and transfer them to the victim (transferability), run membership inference or
inversion without query limits, search for jailbreaks or evasions before touching the real
system (avoiding detection), and copy the IP. So extraction defenses also protect against evasion.
</details>

<details><summary>15. What's a privacy canary, and how would you use it in an ML pipeline?</summary>

A randomly generated secret-like string (e.g. "my SSN is 913-72-4410") inserted into training
data with known frequency. After training, measure its *exposure*: how much more likely the model
finds it than random alternatives, or whether it can be extracted by sampling (Carlini et al.
2019, *The Secret Sharer*). Track exposure across training runs in CI as a memorization regression
test, and compare with DP settings.
</details>

## Further reading
- NIST AI 100-2 E2025, *Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and
  Mitigations*.
- Szegedy et al., *Intriguing properties of neural networks* (2014); Goodfellow, Shlens, Szegedy,
  *Explaining and Harnessing Adversarial Examples* (2015); Madry et al., *Towards Deep Learning Models
  Resistant to Adversarial Attacks* (2018); Carlini & Wagner (2017); Athalye, Carlini, Wagner,
  *Obfuscated Gradients Give a False Sense of Security* (2018); Carlini et al., *On Evaluating
  Adversarial Robustness* (2019); Cohen, Rosenfeld, Kolter, *Certified Adversarial Robustness via
  Randomized Smoothing* (2019); Ilyas et al., *Adversarial Examples Are Not Bugs, They Are Features*
  (2019); Tsipras et al., *Robustness May Be at Odds with Accuracy* (2019).
- Pierazzi et al., *Intriguing Properties of Adversarial ML Attacks in the Problem Space* (2020);
  Incer et al., *Adversarially Robust Malware Detection Using Monotonic Classification* (2018).
- Shokri et al., *Membership Inference Attacks Against Machine Learning Models* (2017); Yeom et al.,
  *Privacy Risk in Machine Learning* (2018); Carlini et al., *Membership Inference Attacks From First
  Principles* (LiRA, 2022).
- Dwork & Roth, *The Algorithmic Foundations of Differential Privacy* (2014); Abadi et al., *Deep
  Learning with Differential Privacy* (2016); Mironov, *Rényi Differential Privacy* (2017); Opacus
  and TensorFlow Privacy docs.
- Carlini et al., *The Secret Sharer* (2019); *Extracting Training Data from Large Language Models*
  (2021); *Quantifying Memorization Across Neural Language Models* (2023); *Extracting Training Data
  from Diffusion Models* (2023); Nasr et al., *Scalable Extraction of Training Data from (Production)
  Language Models* (2023); Kandpal et al., *Deduplicating Training Data Mitigates Privacy Risks*
  (2022).
- Fredrikson et al., *Model Inversion Attacks* (2015); Zhu et al., *Deep Leakage from Gradients* (2019).
- Tramèr et al., *Stealing Machine Learning Models via Prediction APIs* (2016); Orekondy et al.,
  *Knockoff Nets* (2019); Juuti et al., *PRADA* (2019); Jagielski et al., *High Accuracy and High
  Fidelity Extraction of Neural Networks* (2020); Carlini et al., *Stealing Part of a Production
  Language Model* (2024).
- Kirchenbauer et al., *A Watermark for Large Language Models* (2023); Google DeepMind SynthID.
- OWASP LLM Top 10 2025: LLM02 Sensitive Information Disclosure. MITRE ATLAS: AML.T0015 (Evade ML
  Model), AML.T0024 (Exfiltration via ML Inference API: infer membership, invert model, extract model),
  AML.T0043 (Craft Adversarial Data).

## Ethics & legal note
Model extraction against commercial APIs usually violates terms of service and may violate law
(computer misuse, trade secrets), even when the API happily answers. Membership inference against
models trained on real people's data is a privacy attack on those people. Use your own models and
synthetic data, as these labs do. If you find a privacy leak in a production model (memorized PII,
cross-tenant leakage), report it through the vendor's process and don't extract more personal data
than you need to demonstrate the issue.
