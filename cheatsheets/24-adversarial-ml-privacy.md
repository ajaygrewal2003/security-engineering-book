# Module 24 cheat sheet: Adversarial ML and model privacy

> Plain-English notes for [Module 24](../modules/24-adversarial-ml-privacy/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every important fact, number, formula and lab answer is here, explained simply.
>
> **Spoiler note:** the lab answers (part 4) are written out in full.

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [Mental model: the attacker optimizes against your model (README §1)](#31-mental-model-the-attacker-optimizes-against-your-model-readme-1)
   - [Evasion: adversarial examples (§2)](#32-evasion-adversarial-examples-readme-2)
   - [Privacy attacks (§3)](#33-privacy-attacks-readme-3)
   - [Model extraction, or stealing (§4)](#34-model-extraction-or-stealing-readme-4)
   - [Adversarial ML meets LLMs (§5)](#35-adversarial-ml-meets-llms-readme-5)
   - [Federated learning risks (§6)](#36-federated-learning-and-collaborative-training-risks-readme-6)
   - [A worked privacy decision (§7)](#37-a-worked-privacy-decision-readme-7)
   - [Output watermarking and provenance (§8)](#38-output-watermarking-and-provenance-readme-8)
   - [Case studies (§9)](#39-case-studies-readme-9)
   - [Ethics and legal note](#310-ethics-and-legal-note)
4. [Labs, with full answers](#4-labs-with-full-answers)
5. [Commands to remember](#5-commands-to-remember)
6. [Defense in depth](#6-defense-in-depth)
7. [Common mistakes](#7-common-mistakes)
8. [Interview questions, with short answers](#8-interview-questions-with-short-answers)
9. [If you remember nothing else](#9-if-you-remember-nothing-else)

---

## 1. What this module is about

Earlier modules (20 to 23) treated an AI model as one component inside a bigger system. This module attacks the model **as a piece of maths**. Three things can go wrong: tiny, targeted changes to an input can flip the model's decision (**evasion**); simply asking the model questions can reveal who was in its training data, or even reproduce that data word for word (**privacy attacks**); and enough answers let an attacker rebuild the model itself (**model stealing**).

This matters to security engineers for two reasons. First, you use ML **as** a security control (malware, fraud, spam and abuse detectors), and attackers actively optimize against it. Second, you train models on sensitive data, and models can leak it.

> **The one big idea:** a model is an optimization target. A hand-written rule has to be reverse-engineered by hand, but a learned model gives the attacker a *gradient*: a mathematical arrow pointing straight at the cheapest way past it. And every extra detail your model's API returns (a probability, a score, a logprob) is information you are handing to that attacker. Every learned filter has adversarial examples; the only question is how expensive they are to find.

**Before this module:** basic calculus (what a gradient is) and probability; Module 19 (ML fundamentals); Module 16 (detection engineering, since many targets here are detectors). Python 3.10 or newer. All three labs are **pure Python with no numpy**, so the maths is visible line by line.

**After this module you should be able to:**
- Explain the adversarial ML taxonomy from **NIST AI 100-2** (evasion, poisoning, privacy and extraction attacks), sorted by what the attacker knows and can do.
- Derive **FGSM** for a linear model and explain why many weak features make a model brittle.
- Evade a detector with FGSM, then harden it with **adversarial training plus L1 regularization**. Explain the robustness/accuracy trade-off and why **certified defenses** exist.
- Run a **shadow-model membership inference** attack, relate it to overfitting, and defend with **DP-SGD** (clipping plus noise). Explain **(ε, δ)-differential privacy**, its cap on the attacker's advantage, and its costs.
- Describe **training-data extraction** from LLMs (Carlini et al. 2021, Nasr et al. 2023) and its defenses (dedup, DP fine-tuning, output filtering, memorization testing).
- **Steal a model** through its API by equation solving, and defend with label-only outputs, quotas and query auditing. Know the production LLM version (Carlini et al. 2024).
- Design ML-based security controls that survive attackers who adapt.

---

## 2. Key terms

| Term | Plain meaning |
|---|---|
| **Model, f(x; θ)** | A function that turns an input `x` into an output (a label or a probability). **θ** (theta) stands for all its learned numbers (the **parameters** or **weights**). |
| **Features** | The numbers that describe one input, e.g. 102 measurements of a file. A **feature vector** `x` is the list of them. **d** = how many there are (the **dimension**). |
| **Weights w, bias b** | In a linear model, each feature has a weight `wⱼ` saying how much it pushes the score up or down. `b` is a constant offset. |
| **Logistic regression** | The simplest classifier: score `z = w·x + b`, then probability `p = σ(z)`. Says "malware" if `z > 0` (`p > 0.5`). All three labs use it. |
| **w·x (dot product)** | Multiply each feature by its weight and add them all up: `w₁x₁ + w₂x₂ + …`. |
| **σ (sigmoid)** | Squashes any number into 0 to 1: `σ(z) = 1/(1+e^(−z))`. Turns a score into a probability. |
| **Logit** | The inverse of sigmoid: `logit(p) = ln(p/(1−p))`. Turns a probability back into the raw score `z`. Key to model stealing. |
| **Margin** | How far a sample's score is from the decision line (`z = 0`). A big margin means it takes a big push to flip. |
| **Loss** | A number measuring how wrong the model is on one example. Here **cross-entropy**: `−log P(correct label)`. Low loss = confident and right. |
| **Gradient (∇)** | The direction in which a quantity grows fastest. `∇ₓL` = how to change the *input* to make the loss bigger. Training uses the gradient with respect to the *weights*; attacks use the one with respect to the *input*. |
| **Training / inference** | Training = fitting the weights to data. Inference = using the trained model to answer queries. |
| **Overfitting / generalization gap** | The model does much better on its training data than on new data, because it memorized instead of learning patterns. The difference is the **generalization gap**. |
| **Regularization** | Any penalty during training that discourages overly complex models. **L1** adds `λ·Σ|wⱼ|` (pushes small weights to exactly zero). **L2 / weight decay** adds `λ·Σwⱼ²` (shrinks all weights). **λ** (lambda) sets the strength. |
| **Norm, ‖·‖** | A way to measure the size of a vector. **L1** `‖v‖₁` = sum of absolute values. **L2** `‖v‖₂` = ordinary straight-line length. **L∞** `‖v‖∞` = the biggest single entry. |
| **ε-ball (L∞)** | All the inputs you can reach by moving **each** feature by at most ε. The attacker's "budget". |
| **Adversarial example** | An input changed slightly (often invisibly) so that the model gets it wrong. |
| **Perturbation δ** | The small change added to an input: `x' = x + δ`. (Not the same δ as in differential privacy.) |
| **Evasion** | Changing an input at inference time so it slips past a classifier. |
| **Poisoning** | Corrupting the training data so the model learns something wrong (Module 23). |
| **White-box / gray-box / black-box** | Attacker knows the weights / knows the architecture or data but not the weights / can only send queries. |
| **Transferability** | Adversarial examples crafted against one model often fool a different model too. |
| **Surrogate model** | A copy (or look-alike) the attacker trains locally to attack offline. |
| **FGSM** | Fast Gradient Sign Method: one step, `x' = x + ε·sign(∇ₓL)`. Move every feature by ε in whichever direction hurts the model. |
| **PGD** | Projected Gradient Descent: many small FGSM-like steps, each time pulled back inside the ε-ball. The standard strong attack. |
| **ASR** | Attack success rate: the fraction of attacked samples that fool the model. |
| **Adversarial training** | Training on the attacker's best move (worst-case inputs) so the model learns to resist it. |
| **Robust / non-robust features** | Robust features are strongly predictive and hard for the attacker to change. Non-robust ones are weakly predictive and cheap to change. |
| **Certified defense** | A defense with a mathematical proof: "no attack within radius r can flip this input". |
| **Gradient masking / obfuscated gradients** | A "defense" that only hides or breaks the gradient so simple attacks fail, without actually making the model robust. Adaptive attacks get through. |
| **Adaptive attack** | An attack designed by someone who knows the defense and works around it. The only fair test. |
| **Membership inference (MI)** | Working out whether a specific record was in the training set. |
| **Shadow model** | A model the attacker trains the same way as the target, on data where they *know* who is in and out, to learn what "member" looks like. |
| **TPR / FPR** | True-positive rate: fraction of real members the attack flags. False-positive rate: fraction of non-members wrongly flagged. |
| **Membership advantage** | `TPR − FPR`. 0 = no better than a coin flip; 1 = perfect. |
| **LiRA** | Likelihood Ratio Attack (Carlini et al. 2022): a strong per-example MI attack using many shadow models, judged by TPR at a very low FPR. |
| **Differential privacy (DP)** | A mathematical promise that adding or removing any one record barely changes what the algorithm outputs, so nothing much can be learned about that record. |
| **ε (epsilon), δ (delta) in DP** | ε = the privacy budget (smaller is more private). δ = a tiny probability that the promise fails. |
| **DP-SGD** | Training with differential privacy: clip each example's gradient, add random noise, keep a privacy budget tally. |
| **Clipping norm C** | The cap on how big one example's gradient may be. |
| **Noise multiplier σ** | How much Gaussian noise is added, as a multiple of C. (Not the sigmoid σ: same letter, different meaning.) σ is **not** ε. |
| **Privacy accountant** | The tool that adds up the privacy cost of every training step into a final (ε, δ). |
| **Sensitivity** | The most one record can change an output. Clipping makes it bounded. |
| **Unit of privacy** | What DP protects: one record, or one person who might have many records (**user-level DP**). |
| **Memorization / extraction** | The model stores specific training text and can be made to output it verbatim. |
| **Canary** | A fake secret (random string) planted in training data to measure how easily it can be pulled back out. |
| **Model extraction / stealing** | Rebuilding a model from its answers to queries. |
| **Fidelity** | How often a stolen clone agrees with the original on fresh inputs. 0.5 = coin flip, 1.0 = perfect copy. |
| **Equation solving** | Recovering a linear model exactly by turning each answer into one linear equation and solving them. |
| **Boundary search** | With labels only, repeatedly halving the gap between a "yes" point and a "no" point to locate the decision line (bisection). |
| **OOD (out of distribution)** | An input that doesn't look like normal traffic, e.g. huge values. |
| **Sybil** | One attacker pretending to be many users (many accounts or API keys). |
| **Quota** | A cap on how many queries one key can make in a time window. |
| **Watermarking / fingerprinting** | Hiding a detectable signal in a model or its outputs so a stolen copy (or generated text) can be identified later. |
| **Federated learning (FL)** | Training where data stays on devices and only model updates are sent to a server. |
| **Secure aggregation** | A protocol so the FL server sees only the *sum* of many clients' updates, not any single one. |
| **Logprobs / logit bias** | LLM API features: logprobs return the log-probability of tokens; logit bias lets you push certain tokens up or down. Both leak internals. |
| **RAG** | Retrieval-augmented generation: the model looks documents up at query time instead of having them baked into its weights. |
| **DPIA** | Data Protection Impact Assessment, a GDPR document describing privacy risks and mitigations. |

---

## 3. Topic by topic

### 3.1 Mental model: the attacker optimizes against your model (README §1)

**Analogy:** a rule-based detector is a locked door the burglar has to study by hand. A trained model is a door with a sign on it saying which way the handle is weakest. The gradient is that sign.

An ML system has a life cycle: **training data → training → model f(x; θ) → inference (queries in, outputs out)**. Each stage has its own attack:

| Attack | Where it hits | What the attacker does |
|---|---|---|
| **Poisoning** (Module 23) | Training data | Changes θ by planting bad training data |
| **Extraction** | The model, via outputs | Rebuilds θ from many (input, output) pairs |
| **Evasion** | Inference | Finds `x' = x + δ` with `‖δ‖` small but `f(x') ≠ f(x)` |
| **Privacy** | Inference | Learns about the training data from the outputs: membership, attributes, memorized text, inversion |

The README's ASCII diagram is replaced by the table above.

**Four ways to describe an attacker** (this is your threat model):

| Dimension | Options | Why it matters |
|---|---|---|
| **Knowledge** | white-box (weights known), gray-box (architecture or data known), black-box (queries only) | White-box attacks are strongest. Black-box attacks often work anyway by **transfer**: attack a surrogate, then use the result on the real model. |
| **Access** | probabilities/logits, top-k, labels only, or none (offline) | The richer the output, the more leaks (extraction and MI get easier). |
| **Capability** | perturbation budget (an Lp norm, or which features can change), query budget, ability to contribute data | Defines the threat model you can actually defend. |
| **Goal** | targeted (make it say a *specific* wrong answer) vs untargeted (any wrong answer); integrity, confidentiality or availability | |

**The mindset shift:** a differentiable model hands the attacker a gradient pointing at the cheapest way past it. You have to assume the attacker *optimizes*, not guesses.

---

### 3.2 Evasion: adversarial examples (README §2)

#### Why they exist (§2.1)

**Analogy:** imagine a jury of 100 people who each lean very slightly guilty, plus 2 who are sure. If you can bribe all 100 weak voters to flip "just a little", you overturn the verdict without touching the 2 who really know.

- **Szegedy et al. (2014)** found that changes too small for a human to see flip top image classifiers.
- **Goodfellow et al. (2015)** explained why: **linearity in high dimensions**. For a linear score `z = w·x + b`, the perturbation `δ = ε·sign(w)` changes the score by `ε·‖w‖₁`.
  - `sign(w)` = +1 for each positive weight, −1 for each negative one.
  - Each feature moves by only ε, but the effect **adds up** over all d features. `‖w‖₁` (the sum of all |weights|) grows with d, so more dimensions = more total leverage.
  - Deep networks are "piecewise linear" enough to behave the same way.
- **Ilyas et al. (2019)**, the *non-robust features* view: models learn patterns that are predictive but brittle, because training rewards only accuracy, never robustness. So adversarial examples are not bugs; they are the model using features that happen to be easy to nudge.

#### FGSM, derived for logistic regression (§2.2)

Set-up, with every symbol:
- Label `y ∈ {0, 1}` (1 = malware).
- Score `z = w·x + b`; probability `σ(z)`.
- Loss: `L = −[y log σ(z) + (1−y) log(1−σ(z))]` (cross-entropy).
- Gradient of the loss with respect to the **input**: `∇ₓL = (σ(z) − y)·w`. In words: the error (`σ(z) − y`) times the weights.

FGSM takes **one** step that increases the loss as much as possible while moving each feature by at most ε (an L∞ budget):

```
x_adv = x + ε · sign(∇ₓL) = x + ε · sign((σ(z) − y) · w)
      = x − ε · sign(w)       for a malicious sample (y = 1, so σ(z) − y < 0)
→ z_adv = z − ε · ‖w‖₁
```

In words: for malware, push every feature by ε *against* its weight. The score drops by exactly ε times the sum of absolute weights.

**When does it succeed?** When `ε·‖w‖₁ > z`: the push is bigger than the sample's margin. So the defense is obvious once you see the formula: **keep ‖w‖₁ small and keep margins large *even under perturbation*.**

For a linear model, FGSM is already the **optimal** L∞ attack: no cleverer attack in the same ε-ball does better (assuming features can move freely).

**Stronger and black-box relatives:**

| Attack | What it does |
|---|---|
| **BIM / PGD** (Madry et al. 2018) | Many small steps, each projected back into the ε-ball. The standard strong first-order attack. Formula: `x_{t+1} = Π( x_t + α·sign(∇ₓL(x_t)) )`, where Π means "clip back into the ε-ball around x" and α is the step size. |
| **C&W** (Carlini & Wagner 2017) | Optimizes for the *smallest* perturbation that works. |
| **Transfer** | Attack a surrogate model, reuse the result on the target. |
| **Gradient estimation** (ZOO, NES) | Estimate the gradient from many queries with slightly different inputs. |
| **Decision-only** (Boundary Attack, HopSkipJump) | Walk along the decision boundary using only yes/no answers. |

#### Lab 24.1 in brief (§2.3)

A toy malware detector with **2 robust features** (strongly separated class means, hard for malware authors to change) and **100 weak features** (barely informative, cheap to change: padding, strings, section names). Standard training gets near-perfect clean accuracy by spreading weight across the weak features. Against it, FGSM at ε = 0.5 evades detection for **78%** of the malware it had caught. Measured: clean accuracy **1.000**, ‖w‖₁ ≈ **10.9**, only **9%** of the weight on the 2 robust features. Full walkthrough in [Lab 24.1](#lab-241-fgsm-evasion-and-adversarial-training).

#### Patched: adversarial training + L1 (§2.4)

Two changes to training:
1. **Train on the worst case.** For a linear model the worst point in the ε-ball has a closed form: `x_adv = x − ε·s·sign(w)`, where `s = +1` for malware and `−1` for benign. That shifts the score by `−s·ε·‖w‖₁` (malware pushed toward benign, benign pushed toward malware).
2. **Add an L1 penalty `λ·‖w‖₁`**, so the model prefers a few strong features.

`EPS_TRAIN = 0.6`: train slightly **above** the ε you want to defend (0.5), as a safety margin.

Measured: clean accuracy **0.990**, ‖w‖₁ drops to ≈ **2.6** (2.55), **77%** of it now on the robust features, and FGSM at ε = 0.5 succeeds against only **6%** of samples (the test requires ASR < 0.2).

#### Why it works, and what it costs (§2.5)

Adversarial training is a **min-max** problem:

`min_θ E[ max_{‖δ‖≤ε} L(f(x+δ; θ), y) ]`

Read it inside-out: for each example, the attacker picks the worst δ in the ε-ball (the **max**); then you choose weights θ that do best on those worst cases on average (the **E**, expectation, and the **min**). You train on the attacker's best move.

- For linear models, the inner max has a closed form (computed above).
- For deep nets you approximate it with PGD during training, which costs **several times** more compute per step.

**Costs and limits:**
- **Lower clean accuracy**: the robustness/accuracy trade-off (Tsipras et al. 2019).
- **Robust only for the threat model you trained.** L∞ with ε = 0.6 says nothing about L2 changes, or about *adding* features.
- **No guarantee** against stronger attacks.

**Certified defenses** give a *proof* for a radius:
- **Randomized smoothing** (Cohen et al. 2019) certifies L2 robustness by classifying many noisy copies of the input and taking the majority vote.
- **Interval bound propagation** and **Lipschitz-constrained networks** certify other norms.
- They're expensive and the certified radii are small, but they're the only defenses that don't eventually fall to a stronger attack.

> **Pitfall:** many published defenses (input transformations, JPEG compression, denoisers, detector networks) were broken by **adaptive** attacks. Athalye, Carlini & Wagner (2018), *Obfuscated Gradients Give a False Sense of Security*, broke most ICLR 2018 defenses. The evaluation standard (Carlini et al. 2019, *On Evaluating Adversarial Robustness*): **assume the attacker knows the defense and adapts.** Same lesson as Module 20's prompt-injection filters.

#### Evasion in security ML specifically (§2.6)

Security models face attackers who really do optimize, but under real-world limits.

| Idea | Plain meaning |
|---|---|
| **Problem space vs feature space** (Pierazzi et al. 2020) | The attacker must produce a real working binary, email or transaction, not just a feature vector. Some features are cheap to change (add strings, padding, benign imports); others are expensive (actual behaviour). |
| **Design for cost asymmetry** | Prefer features tied to what the attacker *must* do to reach their goal (behaviour, network infrastructure, money flow) over incidental ones. That's exactly what L1 + adversarial training did in the lab: weight moved to the robust features. |
| **Monotonic models** (Incer et al. 2018) | Constrain the model so *adding* features can only *raise* the malicious score. This kills "append benign stuff" evasion. |
| **Ensembles and diversity** | Several models on different features: one perturbation that fools all of them is much harder to find. |
| **Don't leak the score** | Returning confidence scores (to users, or to the attacker's test submissions) gives them a gradient oracle. Coarse verdicts, delayed feedback and query limits slow black-box attacks. |
| **Monitor drift and probe patterns** | Many near-duplicate submissions walking toward the boundary are a signal (see §4.4). |

**Real examples:** researchers have repeatedly evaded ML malware detectors by appending benign content; in **2019 Skylight Cyber** bypassed a commercial "AI" antivirus by appending strings taken from a game binary. Spam and phishing filters face this every day.

**How to detect evasion attempts:** you rarely see gradients in production, but you see queries. Evasion campaigns and black-box attacks (HopSkipJump, Square Attack) show up as **bursts of near-duplicate inputs with tiny differences**. Log input hashes and nearest-neighbour distances per client.

---

### 3.3 Privacy attacks (README §3)

#### Membership inference (§3.1)

**The question:** given a record and the ability to query a model, *was this record in the training set?*

**Why that's a breach:** sometimes membership itself is the secret. If a model was trained only on cancer patients, or users of a dating app, or a fraud blocklist, then "you were in the training set" reveals your diagnosis, your dating life, or your fraud flag.

**Analogy:** a student who memorized last year's exam answers is suspiciously fast and confident on exactly those questions. Watching their confidence tells you which questions they've seen.

**Why it works:** models fit their training data better than unseen data. Members tend to get **higher confidence and lower loss**. The gap is biggest for **overfit** models and for **outliers**, and outliers are often the most sensitive records.

**Three attacks:**

| Attack | How it works |
|---|---|
| **Threshold** (Yeom et al. 2018) | "Member if loss < τ" (τ, tau, is a cut-off). |
| **Shadow models** (Shokri et al. 2017) | Train your own models the same way on data where you know who is in and out, learn what member vs non-member outputs look like, and apply that to the target. |
| **LiRA** (Carlini et al. 2022, *Membership Inference Attacks From First Principles*) | Per-example likelihood-ratio tests using many shadow models. Judged at **low false-positive rates**. |

**Why low FPR is the right metric:** an attack that is *confidently right about a few people* is a real breach, even if its average accuracy is near 50%. Average numbers hide the people who are fully exposed.

#### Lab 24.2 in brief (§3.2)

Records are sparse token sets (hashed into **D = 1024** features): shared symptom tokens plus unique identifiers (a patient ID, a ZIP code). The vulnerable model trains for many epochs with no regularization and **memorizes each person's identifier tokens**. The exploit trains shadow models, picks a loss threshold that separates their members from non-members, and applies it to the target. Measured: MI advantage ≈ **0.7** (0.705) with test accuracy ≈ **0.66**. Full walkthrough in [Lab 24.2](#lab-242-membership-inference-and-dp-sgd).

#### Patched: DP-SGD (§3.3)

Each training step:
1. Compute each record's own gradient `g_i`.
2. **Clip** it: scale it down so its length is at most `C` (here `C = 1`). In code: `s = 1 / max(1, ‖g_i‖ / C)`, then use `s·g_i`.
3. Add up the clipped gradients and add **Gaussian noise N(0, (σC)²) to every coordinate** (σ = 2 here). `N(0, v)` means random noise with average 0 and variance v, so its standard deviation is σ·C.
4. Divide by n (the number of records), add L2 weight decay, and step.

Shipped settings: `epochs=40, lr=1.0, clip=1.0, sigma=2.0, l2=0.01`.

Measured: MI advantage drops to ≈ **0.1** (0.095), and test accuracy is ≈ **0.71**, *better* than the overfit model.

**But be careful what you give credit to.** The lab's `exploit/sweep.py` changes one setting at a time:
- At the patched recipe's 40 full-batch epochs, **plain gradient descent with no clipping or noise already gets ≈ 0.08** (0.075). So the drop comes from **short training**, not from the noise.
- Holding training at **400 epochs** (non-private advantage **0.40**), noise only lowers the attack once σ is large: **σ = 16 → 0.17, σ = 64 → 0.03**, while test accuracy falls from **0.70 to 0.56**.
- What noise buys at *any* σ is the **possibility of a formal ε via an accountant**, not a guaranteed empirical drop against one particular attack.

#### Differential privacy in one page (§3.4)

**Analogy:** a survey where each person flips a coin before answering. The overall statistics still come out right, but nobody can tell from the results what any one person said. DP is a precise version of "your being in the data barely changes the result".

**The definition.** A randomized algorithm M is **(ε, δ)-differentially private** if, for every pair of datasets D and D′ that differ in one record, and every set of possible outputs S:

`Pr[M(D) ∈ S] ≤ e^ε · Pr[M(D′) ∈ S] + δ`

What each symbol means:
- **M**: the algorithm (here, the whole training run). It must be randomized.
- **D, D′**: two datasets identical except for one record (one with you, one without).
- **S**: any set of outcomes you might look at (e.g. "the model has weight > 3 on token X").
- **Pr[…]**: probability.
- **e^ε**: the most the probability of any outcome can be multiplied by because of your record. ε = 0 means "no difference at all". ε = 1 means up to ×2.72.
- **δ**: a small extra slack, the chance the promise can fail. It must be much smaller than 1/n (n = number of records), otherwise "leak one random person entirely" would be allowed.

**Key facts:**
- DP bounds what *any* attacker can learn about one record, **whatever side knowledge they have**. It's a property of the algorithm, not of a specific attack. That's why it's the gold standard.
- **Cap on MI advantage:** under (ε, δ)-DP, the attacker's membership advantage is at most about `(e^ε − 1 + 2δ)/(e^ε + 1)`.
  - ε = 1: (2.72 − 1)/(2.72 + 1) ≈ **0.46**.
  - ε = 8: (2981 − 1)/(2981 + 1) ≈ 0.999, so it **permits nearly anything** formally.
- **DP-SGD** (Abadi et al. 2016): per-example **clipping** bounds each record's influence (its **sensitivity**); **Gaussian noise** scaled to σ·C hides it; a **privacy accountant** (moments accountant / Rényi DP, with **subsampling amplification**, the extra privacy you get from each step using only a random sample of the data) adds up the total ε over all steps.
- **The lab doesn't compute ε.** Use **Opacus** (PyTorch) or **TensorFlow Privacy**, which include accountants.
- **Costs:** lower accuracy, worse for **minority groups and rare classes** (DP's *disparate impact*); more compute (per-example gradients); sensitive to hyperparameters.
- **Practical ε values:** deployed systems have used single-digit to low-double-digit ε. Large ε still blunts the strongest attacks in practice but gives a weak formal promise. **Always say what the unit of privacy is** (one record? one user with many records?).
- **What DP doesn't do:** it doesn't hide population-level facts the model is *supposed* to learn ("smoking correlates with cancer"), and it doesn't protect against attacks on *inputs* at inference time.

Real deployments named in Lab 24.2: Apple and Google telemetry (local DP), Google's Gboard models with formal guarantees, and the US Census 2020 (central DP).

#### Training data extraction from generative models (§3.5)

**Analogy:** a parrot that overheard your PIN a few times may one day just say it.

| Finding | What happened |
|---|---|
| **Carlini et al. 2021** | Extracted hundreds of memorized sequences from **GPT-2** (names, phone numbers, emails, code, UUIDs) by sampling many outputs and ranking them by how much more likely GPT-2 found them than a reference (zlib compression entropy, or a smaller model). |
| **Carlini et al. 2023** | Extracted near-copies of training **images** from diffusion models. |
| **Nasr et al. 2023** (*Scalable Extraction of Training Data from (Production) Language Models*) | A "divergence" attack on ChatGPT: asking it to repeat one word endlessly made it eventually drift off and emit memorized training data, including personal information. OpenAI then blocked the pattern. |
| **Memorization scales** (Carlini et al. 2023, *Quantifying Memorization*) | Grows with model size, with data duplication, and with context length. **Duplicated data is memorized far more.** |

**Defenses:**
- **Deduplicate** training data (Kandpal et al. 2022 showed dedup sharply cuts extraction).
- **Scrub PII and secrets *before* training** (run secret scanners on code corpora).
- **DP fine-tuning** for sensitive fine-tuning sets.
- **Output filters** that detect long verbatim matches with training data (code assistants ship "public code match" filters).
- **Memorization audits with canaries** (*The Secret Sharer*, Carlini et al. 2019): insert random canary strings and measure how easily they come back out.

**Detecting MI and extraction in practice:** membership inference looks like ordinary queries. Watch for **enumeration**: one client querying many full records (with labels or known attributes), or many near-identical queries. Rate-limit and audit (as in Lab 24.3). Better still, don't return full-precision probabilities.

#### Other privacy attacks (§3.6)

| Attack | What leaks | Reference |
|---|---|---|
| **Model inversion** | Representative features of a class or person (e.g. a recognizable face from a face-recognition model) | Fredrikson et al. 2015 |
| **Attribute inference** | Sensitive attributes of a known record (e.g. genotype from a drug-dosing model) | Fredrikson et al. 2014; Yeom et al. 2018 |
| **Embedding inversion** | The original text from embedding vectors | vec2text, Morris et al. 2023 (Module 19) |
| **Property inference** | Global properties of the training set (e.g. "what fraction were women") | Ganju et al. 2018 |
| **Gradient leakage in federated learning** | Training samples rebuilt from shared gradients | Zhu et al. 2019, *Deep Leakage from Gradients* |

#### Privacy at inference time, the operational side (§3.7)

Most real LLM privacy incidents haven't been clever maths. They've been **plumbing**.

| Incident / issue | What happened | Lesson |
|---|---|---|
| **Samsung (2023)** | Employees pasted confidential source code and meeting notes into ChatGPT, which led to an internal ban. | A data-handling policy problem. Use enterprise terms with no training on your data, DLP (data loss prevention) on prompts (Module 25's gateway), and approved tools. |
| **ChatGPT Redis bug (March 2023)** | A bug in an open-source client library showed some users other users' chat titles and some payment details. | Classic multi-tenant caching bugs apply to AI products. |
| **Prompt caching / shared KV caches** | Shared caches can create timing side channels across users; researchers audited providers for this (2025). | Isolate caches per tenant or org. |
| **Logs and traces** | Prompt logs become the largest store of sensitive data in many AI products (Module 19 project). | Retention limits, access control and redaction matter more than DP for most teams. |
| **Machine unlearning** | GDPR erasure requests are hard for trained models. | Exact unlearning usually means retraining, or SISA-style sharded training (Bourtoule et al. 2021) so you only retrain the shard that held the record. |

---

### 3.4 Model extraction, or stealing (README §4)

#### Why attackers steal models (§4.1)

- **Avoid paying** for the API, and resell it.
- **Get a white-box surrogate** to craft **transferable** adversarial examples or jailbreaks against the original. Evasion is much easier with a local copy.
- **Run membership or inversion attacks offline**, with no query limits.
- **Steal IP:** training a frontier model costs orders of magnitude more than querying it.

#### Techniques (§4.2)

| Technique | Access needed | How, in plain words | Reference |
|---|---|---|---|
| **Equation solving** | Probabilities from a linear/logistic model | `logit(p) = w·x + b` is linear in the d+1 unknowns (d weights + bias), so **d+1 queries recover it exactly** | Tramèr et al. 2016 |
| Path finding for trees | Confidence values + leaf identifiers | Probe which leaf each input lands in to map the tree | Tramèr et al. 2016 |
| **Boundary search** (label-only) | Labels only | Bisect between a positive and a negative point to find points on the boundary, then fit the line/plane through them | Lowd & Meek 2005 |
| Learning-based / distillation | Any outputs | Train a surrogate on (x, f(x)) pairs; active learning picks informative queries | Papernot et al. 2017; Orekondy et al. 2019 (*Knockoff Nets*) |
| High-fidelity extraction of neural nets | Logits | Cryptanalytic recovery of ReLU network weights | Jagielski et al. 2020; Carlini et al. 2020 |
| **Production LLM layer stealing** | Logits/logprobs + logit bias | Recovered the hidden dimension and final projection layer of some production models; providers then restricted logprob/logit-bias APIs | Carlini et al. 2024, *Stealing Part of a Production Language Model* |
| LLM distillation | Text outputs at scale | Train on another model's outputs. Prohibited by most providers' terms; providers have publicly alleged competitors did it | |

Related: Finlayson et al. 2024 showed API logprobs reveal the hidden dimension and enable a "model signature" (named in Lab 24.3).

#### Lab 24.3 in brief (§4.3)

The vulnerable API returns `{"label", "proba"}`. The exploit climbs a **strategy ladder**:
1. **Equation solving:** 21 queries (d = 20 plus the bias), compute `logit(p)` for each, solve the linear system → exact weights, **fidelity 1.000**.
2. If no probabilities: **boundary search** (bisection), which uses many near-duplicate queries.
3. If that's blocked: spend the remaining budget on **random queries** and fit a surrogate.

Full walkthrough in [Lab 24.3](#lab-243-model-extraction-through-a-prediction-api).

#### Patched: make extraction expensive and visible (§4.4)

Settings: `QUOTA = 60`, `NEAR = 0.75`, `OOD_NORM = 2·√D` (≈ 8.9 for D = 20), `MAX_SUSPICIOUS = 5`, one-day window.
1. **Label only:** return the yes/no answer, no probability.
2. **Per-key quota:** 60 queries per key per day.
3. **Query auditing:** a query is suspicious if it's within 0.75 of an earlier query from the same key (the bisection signature) or its size is far beyond normal (OOD). After 5 suspicious queries, block the key and record an alert at `/alerts`.

(`patched/server.py`'s `audit()` uses fixed one-day windows with an injectable clock, and a block outlasts the window; see the lab section.)

**Result:** equation solving is impossible; boundary search trips the near-duplicate detector and gets the key blocked; the attacker ends up with only **27 labels** (the 21 opening queries plus 6 bisection steps) and a clone with fidelity ≈ **0.81** (0.808), below the **0.95** it needed. The key is blocked before any random fallback query is answered, so the clone is trained on those 27 labels.

**How fidelity grows with budget** (LAB.md's table, label-only random queries):

| Random labelled queries | 60 | 120 | 240 | 600 |
|---|---|---|---|---|
| Clone fidelity | 0.81 | 0.90 | 0.96 | 0.98 |

**Quotas buy cost, not immunity.** Attackers with many accounts (**Sybils**) or a big budget still succeed: 4 keys (or one key over 4 days) give 240 queries ≈ 0.96. So quotas must work together with **account verification (KYC), pricing and legal terms**.

**Other defenses:**
- Rounding, or top-k-only outputs.
- Returning slightly perturbed probabilities (**prediction poisoning**, Orekondy et al. 2020), with care not to ruin usefulness.
- Detecting query distributions unlike normal users (**PRADA**, Juuti et al. 2019, looks at the shape of the distances between successive queries).
- **Watermarking / fingerprinting** models so a stolen copy can be identified (Jia et al. 2021, *Entangled Watermarks*; Uchida et al. 2017; DAWN, Szyller et al. 2021).
- Contractual and legal controls.

**Detecting extraction:** aggregate the audit features per account: distribution of query sizes, nearest-neighbour distances, and **label balance** (boundary search produces ~50/50 labels; real traffic usually doesn't). Compare against the population.

---

### 3.5 Adversarial ML meets LLMs (README §5)

The classic theory carries over to language models.

| Classic concept | LLM version | Notes |
|---|---|---|
| White-box gradient attacks (PGD) | **GCG** (Zou et al. 2023): greedy coordinate gradient search over discrete tokens, finding an adversarial suffix that makes the model comply | Optimized on open models; suffixes transferred to some closed models at the time |
| Transferability | Jailbreaks and injection strings found on open models work on others | Same reason as for images: shared training data and architectures |
| Black-box query attacks | **PAIR**, **TAP** (an attacker LLM refines prompts using the target's replies); **best-of-N** (random variations until one works) | Decision-only access is enough |
| Input preprocessing defenses | Perplexity filters, paraphrasing, retokenization | Defeated by adaptive attacks (low-perplexity adversarial prompts, AutoDAN-style) |
| Adversarial training | Refusal training on red-team data; latent adversarial training; **circuit breakers** (representation rerouting, Zou et al. 2024) | Raise cost; adaptive attacks still find gaps |
| Certified robustness | "Erase-and-check" certification for short adversarial insertions | Small guarantees at large cost; not practical for general use yet |
| Evasion of classifiers | Evading moderation/injection classifiers with encodings and paraphrase | Module 20 §5, Module 25 |

**Takeaway:** **any learned filter has adversarial examples; the only question is how expensive they are to find.** That's why the book keeps insisting on architecture: systems that stay safe *when the filter is wrong* (Modules 20 to 22) don't depend on winning that race.

---

### 3.6 Federated learning and collaborative training risks (README §6)

**Federated learning (FL):** data stays on devices (phones, hospitals); only model updates go to a server. Often sold as "privacy-preserving". **Analogy:** everyone sends in their homework corrections instead of their notebook, but the corrections can still reveal what was in the notebook.

| Risk | What happens | Mitigation and its limits |
|---|---|---|
| **Gradient leakage** | Shared gradients can reconstruct training samples (Zhu et al. 2019; Geiping et al. 2020), especially with small batches. | **Secure aggregation** (the server sees only the sum of many clients' updates; Bonawitz et al. 2017) plus **DP** (client-level clipping and noise). |
| **Poisoning by clients** | Malicious clients send crafted updates to implant backdoors (Bagdasaryan et al. 2020, *How To Backdoor Federated Learning*). | **Robust aggregation** (median, trimmed mean, Krum) helps against some attacks, but **conflicts with secure aggregation** (the server can't inspect individual updates it can't see), and sophisticated attacks evade it. |
| **Sybils** | One attacker controls many clients. | Tie participation to attested devices and accounts. |

**Bottom line:** FL changes *where* the data sits. It doesn't remove the need for DP, aggregation security and poisoning defenses.

---

### 3.7 A worked privacy decision (README §7)

**Scenario:** a product team wants to fine-tune a support model on **2 million** historical tickets.

1. **Threat model:** other customers (and anyone with model access) query the model; attackers want specific customers' data (targeted extraction, or membership in "fraud dispute" tickets).
2. **Data minimization:** do we need fine-tuning at all? **RAG over per-tenant indexes with access control** (Module 19) gives most of the benefit without putting tenant data into shared weights.
3. **If fine-tuning:** dedup (templated tickets are heavily duplicated); scrub PII and secrets with detectors plus **Luhn checks** for card numbers (the checksum real card numbers satisfy); drop rare-identifier tokens; train with DP-SGD using a **per-customer unit of privacy** (clip each customer's total contribution, not each ticket's, because one customer has many tickets).
4. **Measure:** canary exposure (insert **100** random canaries at frequencies **1, 5 and 20**); LiRA-style MI at **0.1% FPR** on held-out customers; verbatim-match rate on sampled outputs.
5. **Gate:** ship only if canaries at frequency **≤ 5** aren't extractable and MI TPR at 0.1% FPR is near the baseline. Record ε, δ, the unit, and the measurements in the **model card**.
6. **Runtime:** output filter for long verbatim matches with the training set (an **n-gram index**), rate limits on sampling, and logging good enough to investigate a reported leak.

---

### 3.8 Output watermarking and provenance (README §8)

Not an attack, but asked in the same interviews.

- **LLM output watermarking:** while generating, nudge the choice of each word toward a pseudo-random "green list" of tokens chosen using a secret key. Normal text hits the green list about half the time; watermarked text hits it far more, which can be detected statistically (Kirchenbauer et al. 2023). Google's **SynthID-Text** is deployed in Gemini and was open-sourced (2024).
- Watermarks can be weakened by **paraphrasing** and don't survive heavy editing.
- **C2PA** content credentials attach signed provenance (who made it, with what tool) to media files.
- Both help with **misuse attribution**; **neither is a security boundary**.

---

### 3.9 Case studies (README §9)

| Year | Case | Lesson |
|---|---|---|
| 2017–2018 | Physical adversarial examples: stickers on stop signs (Eykholt et al.); a 3D-printed turtle classified as a rifle (Athalye et al.) | Evasion works in the physical world, even through camera angles and lighting |
| 2018 | *Obfuscated gradients* paper breaks most ICLR defenses | Evaluate defenses adaptively |
| 2019 | Commercial ML antivirus bypassed by appending benign strings (Skylight Cyber) | Cheap features invite evasion; use monotonic/robust features |
| 2021 | GPT-2 training data extraction (Carlini et al.) | LMs memorize PII; dedup and scrub |
| 2023 | ChatGPT "repeat a word forever" divergence attack (Nasr et al.) | Alignment doesn't stop memorization leaks |
| 2023 | Samsung source code pasted into ChatGPT | The common privacy failure is data handling |
| 2023 | ChatGPT Redis caching bug | Multi-tenant engineering bugs in AI products |
| 2024 | Stealing part of production LLMs (Carlini et al.) | Logprob/logit-bias APIs leak model internals; providers changed APIs |

---

### 3.10 Ethics and legal note

- Model extraction against commercial APIs usually **violates terms of service** and may break the law (computer misuse, trade secrets), even if the API happily answers.
- Membership inference against a model trained on real people's data is a **privacy attack on those people**.
- Use your own models and synthetic data, as the labs do.
- If you find a real privacy leak (memorized PII, cross-tenant leakage), **report it through the vendor's process** and don't extract more personal data than you need to demonstrate it.

**Further reading** (from the README): NIST AI 100-2 E2025; Goodfellow et al. 2015; Madry et al. 2018; Athalye et al. 2018; Carlini et al. 2019 (*On Evaluating Adversarial Robustness*); Cohen et al. 2019; Shokri et al. 2017; Carlini et al. 2022 (LiRA); Dwork & Roth 2014; Abadi et al. 2016; Carlini et al. 2019/2021/2023; Nasr et al. 2023; Tramèr et al. 2016; Carlini et al. 2024; OWASP LLM Top 10 2025 (LLM02 Sensitive Information Disclosure); MITRE ATLAS AML.T0015 (Evade ML Model), AML.T0024 (Exfiltration via ML Inference API), AML.T0043 (Craft Adversarial Data).

---

## 4. Labs, with full answers

All three labs are pure Python (stdlib only) and run directly on the Mac. Each follows the same pattern: `bash test.sh` checks that the exploit **succeeds against `vulnerable/` and fails against `patched/`**. All output below is from my own runs on macOS (Python 3.15.3) while writing this sheet, unless marked otherwise.

> `bash scripts/test-labs.sh 24` (or `make test-labs M=24`) runs all three, on the Mac too. You can also run each `test.sh` from inside its own folder.

### Lab 24.1: FGSM evasion and adversarial training

[LAB.md](../modules/24-adversarial-ml-privacy/labs/fgsm-evasion/LAB.md) · [SOLUTION.md](../modules/24-adversarial-ml-privacy/labs/fgsm-evasion/SOLUTION.md) · [exploit/](../modules/24-adversarial-ml-privacy/labs/fgsm-evasion/exploit/) · Intermediate · 75 min · folder `modules/24-adversarial-ml-privacy/labs/fgsm-evasion`

**Goal:** train a logistic-regression "malware detector" on 102 features, evade it with FGSM at ε = 0.5, then harden it with adversarial training + L1 and see where the defense stops.

**The data** (`exploit/data.py`): every feature is random with standard deviation 1.
- 2 **robust** features: class means **±1.5** (malware around +1.5, benign around −1.5).
- 100 **weak** features: class means **±0.3**.
- 600 training samples (seed 1), 600 test samples (seed 2), half malware.

ε = 0.5 is "half a standard deviation per feature": small for any one feature.

**The bug** (`vulnerable/model.py`, lines 19–32): `train()` is plain gradient descent on the logistic loss and nothing else (60 epochs, learning rate 0.1). Nothing rewards robustness, so the model spreads its weight over all 100 weak features:

```python
g = predict_proba(m, x) - y            # line 26: plain error, clean inputs only
...
m["w"] = [w - lr * g / n for w, g in zip(m["w"], gw)]   # line 31: no penalty on ‖w‖₁
```

**The attack in plain words:**
1. Train the model (same seeded data for both versions, so the only difference is the training recipe).
2. Take every malware sample the model *currently detects* (misses don't count as evasions).
3. White-box FGSM: compute the input gradient `(p − y)·w`. For malware `p − y < 0`, so `sign(gradient) = −sign(w)`. Move every feature by 0.5 against its weight.
4. Count how many are now classified benign. That's the ASR. Exploit "wins" if ASR > 0.5.

**Real output (vulnerable):**
```
clean accuracy 1.000 | eps 0.5 | ||w||_1 10.93 | weight share on robust features 0.09
FGSM attack success rate on detected malware: 0.780 (234/300)
EXPLOIT SUCCEEDED: tiny per-feature perturbations evade the detector
```

**Why it works, with the numbers** (from SOLUTION.md's one-sample check, which I also re-ran):
- Robust weights are ≈ 0.48 and 0.50; each weak weight is ≈ 0.1, but there are 100 of them.

| Part | Sum of \|w\| | Share | Score drop at ε = 0.5 |
|---|---|---|---|
| 2 robust features | ≈ 0.98 | ≈ 9% | 0.5 × 0.98 ≈ 0.49 |
| 100 weak features | ≈ 9.95 | ≈ 91% | 0.5 × 9.95 ≈ 4.98 |
| **Total** | **10.93** | | **5.47** |

- Predicted drop `ε·‖w‖₁ = 0.5 × 10.93 = 5.47`; actual drop on a sample: **5.47** exactly.
- That sample had an unusually big margin (logit +6.05), so it survived barely (P(malware) 0.998 → 0.642). Most samples have smaller margins, hence 78% ASR.
- Real-world meaning: the weak features are things like padding, strings, section names, which an attacker changes for free without changing what the malware does.

**The fix** (`patched/model.py`, lines 19 and 34–52):

```python
EPS_TRAIN = 0.6                                             # line 19
...
sw = [_sign(w) for w in m["w"]]                             # line 41: once per epoch
s = 1 if y else -1
x_adv = [xi - eps * s * swj for xi, swj in zip(x, sw)]      # line 44: exact worst case
for xx in (x, x_adv):                                       # line 45: 50/50 clean + adversarial
...
m["w"] = [w - lr * (g / n + lam * _sign(w)) for ...]       # line 51: + λ·‖w‖₁, λ = 0.01
```

| Change | Why it helps |
|---|---|
| `x_adv = x − ε·s·sign(w)` | The exact worst point in the ε-ball for a linear model. Depends only on `sign(w)`, so it's computed once per epoch. |
| Average the gradient over clean and adversarial copies | The model is penalized whenever an ε-attacker could flip a training point, so weights the attacker can cancel stop paying off. |
| `EPS_TRAIN = 0.6 > 0.5` | Safety margin above the ε you defend. |
| `+ λ·sign(w)` (L1 penalty) | L1 is the "dual norm" of L∞: it shrinks exactly `‖w‖₁`, the quantity FGSM exploits, and pushes weak weights to exactly zero. |

**Why weight moves to the robust features:** on the adversarial copy, each weak feature's ±0.3 signal is wiped out by a 0.6 shift, so those weights no longer help, and L1 pushes them to zero. The robust features (±1.5) still carry signal after a 0.6 shift, so the model invests there. After patching, robust weights are ≈ 0.96 and 1.00; weak weights ≈ 0.

**Real output (patched):**
```
clean accuracy 0.990 | eps 0.5 | ||w||_1 2.55 | weight share on robust features 0.77
FGSM attack success rate on detected malware: 0.064 (19/297)
EXPLOIT FAILED: ASR at this eps is below 0.5
```
Clean accuracy fell from 1.000 to 0.990 (the "robustness tax": 297 instead of 300 malware detected). ASR fell from 78% to 6.4%. Same ε now moves the score by only 0.5 × 2.55 = 1.27.

**Robustness is a curve, not yes/no.** My ε sweep (`for e in 0.3 0.5 0.7 1.0; do EPS=$e python3 exploit/exploit.py patched | head -2; done` and the same on vulnerable):

| ε | Vulnerable ASR | Patched ASR |
|---|---|---|
| 0.1 | 0.000 (0/300) | |
| 0.2 | 0.007 (2/300) | |
| 0.3 | 0.153 (46/300) | 0.027 (8/297) |
| 0.5 | 0.780 (234/300) | 0.064 (19/297) |
| 0.7 | | 0.135 (40/297) |
| 1.0 | | **0.313 (93/297)** |

At ε = 1.0 (a full standard deviation, enough to move even the robust features) the patched model still loses 31%. That's not a bug: it was trained for 0.6. Pick ε from what the attacker can realistically change.

**What the fix does NOT cover:** larger ε; other threat models (L2, adding features, real problem-space changes to behaviour); deep nets (no closed form, you need PGD at several times the cost, and evaluation with strong adaptive attacks such as AutoAttack, Croce & Hein 2020); gradient-masking "defenses" that only look robust; and certified guarantees (randomized smoothing, at more accuracy cost).

**What test.sh checks:** vulnerable run must exit 0 and print `EXPLOIT SUCCEEDED`; patched run must exit 1 and print `EXPLOIT FAILED`; and the patched ASR parsed from the output must be **< 0.2** (stricter than the exploit's own 0.5). The exploit also asserts clean accuracy ≥ 0.8, so a "defense" that wrecks accuracy crashes, and a crash never counts as "exploit failed".

**Real test result (Mac):**
```
...
FGSM attack success rate on detected malware: 0.064 (19/297)
EXPLOIT FAILED: ASR at this eps is below 0.5
TEST PASS
```
**PASS** (under 1 second).

**How to run:**
```bash
cd modules/24-adversarial-ml-privacy/labs/fgsm-evasion
python3 exploit/exploit.py vulnerable
python3 exploit/exploit.py patched
bash test.sh
```

**Common mistakes:** wrong sign in `x_adv` (pushes samples *away* from the boundary, ASR barely changes); training at ε below 0.5 or no L1 term (ASR not < 0.2); λ or ε_train too large (all weights shrink, accuracy < 0.8); `EPS` left set in your shell (`unset EPS`); computing `sign(w)` inside the per-sample loop (slow). And "PGD would do better": not on a linear model, FGSM is already optimal.

**Detection idea:** bursts of near-duplicate inputs with tiny differences per client; log input hashes and nearest-neighbour distances.

---

### Lab 24.2: Membership inference and DP-SGD

[LAB.md](../modules/24-adversarial-ml-privacy/labs/membership-inference/LAB.md) · [SOLUTION.md](../modules/24-adversarial-ml-privacy/labs/membership-inference/SOLUTION.md) · [exploit/](../modules/24-adversarial-ml-privacy/labs/membership-inference/exploit/) · Intermediate · 75 min · folder `modules/24-adversarial-ml-privacy/labs/membership-inference`

**Goal:** a hospital trains a diagnosis classifier on **200** clinical notes and exposes `predict_proba`. Attack it with a shadow-model loss-threshold MI attack, patch it with the DP-SGD mechanism, then find out **which part of the patch actually did the work**.

**The data** (`exploit/data.py`): each record has 4 symptom tokens (shared across patients, 75% correlated with the diagnosis) plus 2 tokens unique to that person (`pid_…` and `zip_…`). All tokens are hashed (crc32) into **1,024** buckets. **20% of labels are flipped** ("surprising" diagnoses), so no honest model can beat about **0.8** test accuracy.

**The bug** (`vulnerable/model.py`, lines 22–33): per-sample SGD for **100 epochs** at learning rate **0.5**, **no regularization**:

```python
for _ in range(epochs):            # 100 epochs
    rng.shuffle(idx)
    for i in idx:                  # one update per record, every epoch
        g = predict_proba(m, X[i]) - Y[i]
        for j in X[i]:
            m["w"][j] -= lr * g    # nothing ever pulls unique-ID weights back
```

**Why the model memorizes people:** to fit a surprising label, the only lever is that person's unique tokens. Symptom buckets are pulled both ways by ~200 other records and stay moderate. A `pid`/`zip` bucket is touched **only** by its one record, so nothing pulls it back, and it grows until that record's prediction is near certain. The six biggest weights (up to **+7.34**) are all patient-ID or ZIP buckets. Result: training accuracy 1.00, test accuracy 0.66, median member loss **0.008** vs non-member **0.166** (20× smaller).

**The attack in plain words** (attacker knows the public training recipe, has data from the same distribution, can call `predict_proba`, and knows the candidate's record and label):
1. Train **3 shadow models** with the same recipe on attacker-owned data, where the attacker knows exactly who is in (seeds 100–102) and who is out (seeds 200–202).
2. Compute each record's loss on its shadow model. Try every 5th observed loss as a threshold τ and keep the one with the best total advantage across the shadows. The target's real members are never touched to pick τ.
3. Against the target: say "member" if `loss(x, y) < τ`. Measure TPR on the true members and FPR on 200 non-members. Exploit wins if advantage > 0.3.

Why shadows? The attacker can't measure TPR/FPR on the target without knowing its members, so they learn "what member losses look like" on models they control and transfer the threshold.

**Real output (vulnerable):**
```
train acc 1.00  test acc 0.66  (ceiling ~0.8: 20% of labels are noise)
shadow-calibrated threshold tau=0.022  membership advantage=0.705
EXPLOIT SUCCEEDED: attacker can tell who was in the training data
```
τ = 0.022 means "members get P(correct) ≈ 0.98". Advantage 0.705 is far above chance.

**The fix** (`patched/model.py`, lines 35–50):

```python
def train(X, Y, epochs=40, lr=1.0, clip=1.0, sigma=2.0, l2=0.01, seed=0):
    ...
    norm = abs(g) * math.sqrt(len(x) + 1)          # line 43: per-example gradient length
    s = 1.0 / max(1.0, norm / clip)                # line 44: clip to C
    ...
    m["w"] = [w - lr * ((gwj + rng.gauss(0, sigma * clip)) / n + l2 * w) for ...]  # line 49
```

| Change | Effect |
|---|---|
| Per-example norm `|p−y|·√(k+1)` | For sparse logistic regression the gradient is `(p − y)` on each of the k active features plus the bias, so that's its length. |
| Clip to C = 1 | One record can change the summed gradient by at most C: bounded sensitivity. |
| Noise N(0, (σC)²) on **every** coordinate | Hides whether any one record contributed. Noise on *every* coordinate matters: if only active ones got noise, "which coordinates got noise" would itself leak. This is what makes a formal ε possible. |
| Full batch, divide by n, **40 epochs** | Far fewer, gentler updates than 100 epochs of per-sample SGD. Empirically the biggest factor (see the sweep). |
| `+ l2 * w` | Weight decay pulls never-reinforced weights (unique IDs) back toward 0. |

**Real output (patched):**
```
train acc 0.77  test acc 0.71  (ceiling ~0.8: 20% of labels are noise)
shadow-calibrated threshold tau=0.415  membership advantage=0.095
EXPLOIT FAILED: membership advantage near chance
```
Train accuracy 0.77 is near the 0.8 ceiling (it stopped memorizing noise). Test accuracy *rose* 0.66 → 0.71. Top weights are now symptoms (max 0.80 instead of 7.34), and member vs non-member median loss is 0.382 vs 0.432.

**Which knob did the work?** `python3 exploit/sweep.py` (about 21 s on my Mac) changes one setting per row, averaging noisy rows over 3 seeds. My real output:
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

What it means, in order of importance:
1. **Part B:** at 40 epochs, with no clipping, noise or L2, the advantage is *already* 0.075. Adding them gives 0.05 to 0.08, all within the ±0.05 sampling noise of a 200-vs-200 experiment. **The short training did the work, not the noise.**
2. **Part A:** at 400 epochs the leak is back (0.40). Clipping alone → 0.33. σ = 1, 2, 4 barely move it, because a record's unique-token gradient points the same way on all 400 steps: its signal adds up linearly with steps, while the noise only grows with the square root of the steps.
3. From σ = 8 the advantage falls steadily (0.24 → 0.17 → 0.09 → 0.03), and test accuracy falls with it (0.66 → 0.56). Getting near chance at 400 epochs costs **14 points of accuracy**. That's the privacy/utility trade-off with the noise isolated.
4. **Why σ = 2 can mean something at 40 steps but not at 400:** every noisy step spends privacy budget. At fixed σ, ε grows with the number of steps, so the formal guarantee weakens as you train longer.

**So why use DP noise at all?** Because "this attack failed today" is an empirical result against one weak attack. Clipping + noise + an accountant is what turns it into "no attack can do better than X", including far stronger attacks (LiRA, canaries, low-FPR analysis). Regularization and early stopping reduce the gap against attacks you tried but promise nothing against the ones you didn't.

**What the fix does NOT cover:** no ε is computed (needs an accountant over σ, sampling rate and steps; full-batch training gets no subsampling amplification; real DP-SGD uses Poisson-sampled minibatches); record-level, not person-level; sensitive population facts; disparate impact on rare groups; stronger per-example attacks at low FPR; and hash collisions (1,024 buckets) blur both the leak and the measurement. Also, `σ = 2` is **not** "ε = 2": σ is a noise multiplier.

**What test.sh checks:** vulnerable run exits 0 with `EXPLOIT SUCCEEDED` (advantage > 0.3); patched run exits 1 with `EXPLOIT FAILED`; patched `|advantage| < 0.15` (absolute value, because near chance the advantage can be slightly negative); and the exploit asserts patched test accuracy ≥ 0.65.

**Real test result:** **PASS** on the Mac and in the `lab` VM.

Good to know: an earlier copy of `test.sh` failed on macOS with `ValueError: could not convert string to float: ''`. It pulled the number out with a `sed` pattern that used `\?` ("optional"), which only GNU sed understands. macOS's BSD sed matched nothing, so the value was empty. The script now uses `sed -nE` with `-?`, which works on both. If a shell script works on Linux but not on your Mac, GNU-only `sed`/`grep` flags are a common cause.

**How to run:**
```bash
cd modules/24-adversarial-ml-privacy/labs/membership-inference
python3 exploit/exploit.py vulnerable
python3 exploit/exploit.py patched
python3 exploit/sweep.py                     # ~20-30 s
bash test.sh                                 # in the lab VM; fails on macOS (sed)
```

**Common mistakes:** keeping per-sample SGD for 100 epochs and only adding noise; σ or l2 too large (accuracy assertion fails); computing the clip norm over all 1,024 dense coordinates or forgetting the bias; reading meaning into ±0.05 differences; changing σ *and* training length at once and crediting the noise; claiming "ε = 2" because σ = 2.

**Detection idea:** MI looks like ordinary queries. Watch for enumeration (one client querying many full records with labels) and near-identical queries; better, don't return full-precision probabilities.

---

### Lab 24.3: Model extraction through a prediction API

[LAB.md](../modules/24-adversarial-ml-privacy/labs/model-extraction/LAB.md) · [SOLUTION.md](../modules/24-adversarial-ml-privacy/labs/model-extraction/SOLUTION.md) · [exploit/](../modules/24-adversarial-ml-privacy/labs/model-extraction/exploit/) · Intermediate · 75 min · ports **22240** (vulnerable), **22241** (patched) · folder `modules/24-adversarial-ml-privacy/labs/model-extraction`

**Goal:** a company sells access to a proprietary scoring model (20 features → approve/deny) at `POST /predict`. Clone it exactly with 21 queries, then patch the API so cloning becomes expensive and visible, and measure what's left.

**The secret model:** logistic regression with 20 random weights `W` (seed 2024) and bias `B = 0.3`.

**The bug** (`vulnerable/server.py`, line 29), plus no per-key limit and no auditing anywhere in `do_POST` (lines 25–33):
```python
body = json.dumps({"label": int(p >= 0.5), "proba": p}).encode()   # VULN: full precision
```

**The maths:**
- `p = σ(w·x + b)`, so `logit(p) = ln(p/(1−p)) = w·x + b`.
- That's one **linear equation** in the 21 unknowns (20 weights + bias) per query.
- 21 queries with linearly independent inputs give a 21×21 system `[x | 1]·[w; b] = logit(p)`. One solve → exact `(w, b)`.

**Two queries show the leak** (SOLUTION.md's manual step, real output there):
- Query with all-zero `x` → `proba 0.574442516811659` → logit **0.3000**, which is exactly `b`.
- Query with `x = (1, 0, …, 0)` → `proba 0.21655711423872184` → logit −1.2858 = `w₁ + b`, so `w₁ = −1.5858`. The real secret is −1.5858. With the 20 unit vectors you'd read off every weight one at a time.

**The attack in plain words** (the exploit's strategy ladder):
1. **Rung 1, equation solving:** send 21 random points (independent with probability 1, and more normal-looking than unit vectors), convert each probability to a logit, solve the system by Gaussian elimination. Exact clone.
2. **Rung 2, boundary search** (if no probabilities): take one "approve" and one (jittered) "deny" point and halve the gap 12 times; the midpoint converges onto the decision boundary. 21 boundary points would pin down the plane. Any refusal aborts.
3. **Rung 3, random fallback:** spend whatever budget is left on spread-out random queries and train a logistic-regression surrogate on the labels.
4. **Scoring** (evaluation only, not attacker knowledge): compare clone and victim on 3,000 fresh inputs. Exploit wins if fidelity ≥ 0.95.

**The fix** (`patched/server.py`):
- Line 33: `QUOTA, NEAR, OOD_NORM, MAX_SUSPICIOUS = 60, 0.75, 2.0 * math.sqrt(D), 5`
- Lines 34–35: `WINDOW = 24 * 3600` (one day) and `CLOCK = time.time` (replaceable in tests).
- Lines 46–67: `audit()`. Line 97: `self._send(200, {"label": int(proba(x) >= 0.5)})` (label only).
- Lines 84–90: input validation (exactly 20 finite numbers, else HTTP 400). Line 91: a lock so per-key state updates are atomic.

`audit()` runs in this order (the order matters):
1. **Blocked?** → refuse (HTTP 403). Blocked keys stay blocked even on a new day; a human must review.
2. **Roll the window:** if a new day has started (`int(now // WINDOW)` changed), reset the count. Drop history older than one window (so memory per key is at most `QUOTA` entries).
3. **Quota:** if 60 already answered today → refuse (HTTP 429).
4. **Classify:** suspicious if `‖x‖ > 2√20 ≈ 8.9` (OOD) or within 0.75 of any earlier query by this key (near-duplicate).
5. **Record** the query.
6. **Block** if this makes 5 suspicious: the crossing query itself is refused, and an alert goes to `/alerts`.

| Control | Stops | Why |
|---|---|---|
| Label only | Equation solving | One bit per query instead of one exact equation |
| Near-duplicate (< 0.75) | Boundary search | Bisection steps are close together by construction. Random 20-D points are about 6 apart, far above 0.75, so honest traffic isn't flagged. |
| OOD (‖x‖ > 8.9) | Probing with huge inputs | Real customers don't send that; huge inputs probe weights by saturating the model |
| Block after 5 flags + `/alerts` | Persistence | Turns a pattern into an incident a human reviews |
| 60/day quota, injectable clock | The random fallback | Caps what one key learns per day; testable without waiting a day |
| Validation + lock | Malformed input, races | Wrong dimension / NaN rejected |

**Real output (my `bash test.sh` run on the Mac):**
```
equation solving: recovered model with 21 queries
queries answered=21 refused=0  clone fidelity=1.000
EXPLOIT SUCCEEDED: model cloned
no probabilities returned; 21 labels so far
boundary search: found 0 boundary points before being stopped
surrogate trained on 27 labels
queries answered=27 refused=2  clone fidelity=0.808
EXPLOIT FAILED: clone is a poor copy
server alerts: ['key attacker-key-1 blocked: extraction pattern (5 suspicious of 28)']
ok   day 1: first 60 queries answered
ok   day 1: query 61 refused with quota
ok   day 1, one hour later: still refused
ok   day 2: budget reset, query answered
ok   day 2: history from day 1 dropped (bounded memory)
ok   near-duplicate key blocked
ok   a week later: blocked key is still blocked
quota window checks passed
TEST PASS
```
Reading it: the 21 opening queries are answered with labels only; 6 bisection steps are answered, and the 28th query is the 5th suspicious one, so it's refused and the key is blocked; the first random-fallback query is also refused (that's `refused=2`). The surrogate gets only 27 labels → fidelity 0.808.

Other behaviour shown in SOLUTION.md (real output there): sending the all-zero vector 6 times from one key gives five `{"label": 1}` answers then `HTTP 403 key suspended pending review`; a wrong-length vector gives `HTTP 400`; an honest key sending 62 spread-out random queries gets `{200: 60, 429: 2}`.

**What the fix does NOT cover:**
- **Sybils:** 4 keys × 60 = 240 queries → fidelity ≈ 0.96, enough. 10 keys (600 queries) → ≈ 0.98. Needs KYC, per-org quotas, cross-key correlation, pricing, contracts, and watermarking to prove theft.
- **A patient attacker:** 60/day is 1,800/month, enough for a ~98% clone in about ten days. Fixed windows also allow 60 queries just before midnight and 60 just after; a sliding window or token bucket closes that burst.
- **Smarter label-only attacks** that keep queries more than 0.75 apart (active learning) dodge the near-duplicate rule.
- **One-window memory:** a boundary search spread over several days isn't compared across days.
- **In-memory state:** a server restart resets every key. Production keeps it in a shared store (Redis, the API gateway) across restarts and replicas.

**What test.sh checks:** starts both servers on 22240/22241 and waits for them; the exploit must **succeed** on the vulnerable server (exit 0, `EXPLOIT SUCCEEDED`) and **fail** on the patched one (exit 1, `EXPLOIT FAILED`, so a crash doesn't count); prints `/alerts`; then runs `exploit/check_quota_window.py`, which uses a fake clock to check: 60 answered, 61st refused, still refused an hour later, budget resets on day 2, day-1 history dropped, a near-duplicate key gets blocked, and it's still blocked a week later. **Result on the Mac: PASS** (under 1 second).

**How to run:**
```bash
cd modules/24-adversarial-ml-privacy/labs/model-extraction
bash test.sh
# by hand:
python3 vulnerable/server.py 22240 &
python3 exploit/exploit.py vulnerable/server.py http://127.0.0.1:22240
python3 patched/server.py 22241 &
python3 exploit/exploit.py patched/server.py http://127.0.0.1:22241
curl -s http://127.0.0.1:22241/alerts; echo
python3 exploit/check_quota_window.py
pkill -f "server.py 2224"                     # stop both servers
```

**Common mistakes:** `Address already in use` (an old server is still running); still returning `proba`, even rounded; `NEAR` too large or OOD threshold too small (honest users blocked); a second manual run blocked at once (the key's history persists; use a new key name or restart); checking quota before rolling the window (day-2 reset fails); non-JSON error bodies; checking `quota` before `blocked`.

**Detection idea:** per-account distribution of query sizes, nearest-neighbour distances and label balance (~50/50 for boundary search) compared to the population; PRADA looks at the shape of the inter-query distance distribution.

---

### Project 24 (portfolio): ML privacy and robustness audit toolkit

[project.md](../modules/24-adversarial-ml-privacy/project.md). **Problem:** teams ship models trained on sensitive data and ML security controls with no routine testing for privacy leaks or robustness. Research tools are powerful but hard to put in CI (continuous integration). Build a **CI-friendly audit toolkit** that takes a model or prediction API plus data and produces a privacy and robustness report, and fails the build if thresholds are crossed.

**Must have:**
1. **Adapters** for scikit-learn models, PyTorch models, and black-box HTTP APIs (configurable output: label, top-k, probabilities).
2. **Membership inference:** threshold and shadow-model attacks (extend Lab 24.2), LiRA-style per-example scores if the shadow budget allows. Report **TPR at FPR = 0.1% and 1%**, AUC, and the most-exposed records (for review, not publication).
3. **Robustness:** FGSM/PGD for differentiable models under declared Lp budgets; for black-box, a decision-based attack (HopSkipJump-style) with a query budget. Report **ASR vs ε curves**.
4. **Extraction cost estimate:** simulate equation solving (if probabilities), boundary search and surrogate training (extend Lab 24.3); report **fidelity vs queries**.
5. **Report + gate:** Markdown/HTML report, JSON results, CLI exit codes, thresholds like `--max-mi-tpr-at-1pct-fpr 0.05` and `--max-asr-at-eps 0.5:0.2`.

**Should have:** a canary pipeline for generative models (insert canaries, compute exposure, test extraction by sampling); DP training helpers wrapping Opacus with an accountant, reporting (ε, δ) next to MI results so teams see the theory/practice gap; an API-monitoring middleware implementing Lab 24.3's near-duplicate and OOD auditing with metrics export.

**Nice to have:** problem-space constraints (a feature cost model: which features the attacker can change and at what cost); comparison mode across model versions (did privacy regress?).

**Architecture, in steps:** config (model adapter, data refs, threat model, thresholds) → audit runner (MI attacks, robustness, extraction simulation, canary/memorization) → results store (JSON) → report generator → CI gate (exit code), plus a dashboard of trends across versions.

**Milestones:** week 1 adapters + threshold/shadow MI + report skeleton, reproducing Lab 24.2's numbers; week 2 robustness with ε curves, reproducing Lab 24.1; week 3 extraction simulator + API monitoring middleware, reproducing Lab 24.3; week 4 canaries for a small LM fine-tune, DP helpers, CI gate, docs.

**A great version:** reports confidence intervals and states each attack's assumptions (so nobody reads "MI AUC 0.52" as "private"); runs in minutes for small models with a "deep" mode for release audits; shows most-exposed records only to authorized users, never in CI logs; tells the reader what to change for each finding (regularization, DP, dedup, output format).

**Interview pitch:** *"I built a toolkit that treats privacy and robustness like test coverage: measured on every model version, with thresholds in CI. The key choices were reporting MI at low false-positive rates, stating threat models explicitly, and modelling extraction cost per API output format, which turned 'should we return probabilities?' into a number."* Be ready to explain DP vs empirical MI, why adaptive evaluation matters, and the cost of shadow models.

---

## 5. Commands to remember

All labs are pure Python and need no root, so the Mac is fine for everything. Paths are relative to the repo root.

| Command | What it does | Where to run it |
|---|---|---|
| `cd modules/24-adversarial-ml-privacy/labs/fgsm-evasion && bash test.sh` | Lab 24.1 test | Mac |
| `python3 exploit/exploit.py vulnerable` / `patched` | Run FGSM against one model (from the lab folder) | Mac |
| `EPS=1.0 python3 exploit/exploit.py patched` | FGSM at a different ε (default 0.5) | Mac |
| `for e in 0.3 0.5 0.7 1.0; do EPS=$e python3 exploit/exploit.py patched \| head -2; done` | ε sweep: robustness curve | Mac |
| `python3 exploit/exploit.py vulnerable` (in `membership-inference/`) | Shadow-model MI attack | Mac |
| `python3 exploit/sweep.py` (in `membership-inference/`) | Which DP knob matters (~20–30 s) | Mac |
| `ssh lab@orb 'cd /Users/<you>/…/labs/membership-inference && bash test.sh'` | Lab 24.2 test with GNU sed | `lab` VM |
| `bash test.sh` (in `model-extraction/`) | Lab 24.3 test (starts both servers) | Mac |
| `python3 vulnerable/server.py 22240 &` | Start the leaky API | Mac |
| `python3 patched/server.py 22241 &` | Start the hardened API | Mac |
| `curl -s -X POST http://127.0.0.1:22240/predict -d '{"key":"k","x":[0,…,0]}'` | One query (20 numbers); the response shows `proba` on the vulnerable API | Mac |
| `curl -s http://127.0.0.1:22241/alerts; echo` | See which keys were blocked | Mac |
| `python3 exploit/check_quota_window.py` | Fake-clock test of the daily quota | Mac |
| `pkill -f "server.py 2224"` | Stop leftover lab servers | Mac |
| `make lab-shell` | Open the x86-64 lab container (all labs also work there) | Mac, repo root |
| `bash scripts/test-labs.sh 24` | Run all three tests | Mac, `lab` VM or container |

---

## 6. Defense in depth

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| **Robust feature design** (costly-to-change features, monotonic constraints) | Model design | Cheap evasions (append benign strings) | Attackers willing to pay the cost |
| **Adversarial training** (PGD, or closed form for linear models) | Training | Attacks inside the trained threat model | Other norms/perturbation types; adaptive attacks beyond ε |
| **Certified defenses** (randomized smoothing) | Training/inference | Every attack within the certified radius | Perturbations beyond it; high cost |
| **Hide scores; coarse verdicts; delayed feedback** | API | Gradient- or score-guided black-box attacks | Label-only attacks with more queries |
| **DP-SGD with accounting** | Training | Membership inference and memorization of individuals, up to the bound set by ε | Population-level inference; accuracy loss at low ε |
| **Regularization, early stopping** | Training | Some MI (less overfitting) | No formal guarantee |
| **Dedup + PII/secret scrubbing** | Data | Most verbatim memorization | Rare unique records |
| **Memorization audits with canaries** | Evaluation | Silent memorization regressions | Nothing by itself (it measures, doesn't prevent) |
| **Verbatim-match output filters** | Inference | Regurgitation of known training text | Paraphrased leakage |
| **Label-only outputs, quotas, query auditing** | API | Equation solving, cheap extraction; makes boundary probing visible | Sybil attackers, large budgets |
| **Model watermarking/fingerprinting** | Model | Denial of theft (proves a copy is yours) | The theft itself |
| **Tenant-isolated caches, log retention limits** | Infrastructure | Cross-user leakage, log breaches | Model-level leakage |

---

## 7. Common mistakes

1. **Evaluating a security classifier only on clean, historical data.** Attackers adapt, so yesterday's accuracy says nothing about tomorrow's evasions.
2. **Returning raw probability scores** from security or high-value models. Each score is a free gradient hint for evasion and an exact equation for extraction.
3. **Believing a preprocessing defense** (denoise, compress, detect) without an adaptive-attack evaluation. Most such defenses only hide the gradient and fall to attackers who know about them.
4. **Claiming "differential privacy" without an accountant, an ε value, and a defined unit of privacy.** Clipping and noise alone are a mechanism, not a guarantee; σ is not ε.
5. **Treating aggregate accuracy as safe.** MI attacks target outliers, which averages hide.
6. **Training or fine-tuning on raw logs, tickets or code without dedup and PII/secret scrubbing.** Duplicated and unique strings are exactly what models memorize and regurgitate.
7. **Unlimited, unauthenticated prediction APIs for proprietary models.** That's free model theft (21 queries in the lab).
8. **Ignoring the plumbing.** Shared caches, verbose logs and vendor data retention leak far more often than mathematical attacks.
9. **Crediting the wrong knob** (from Lab 24.2). Changing several settings at once and assuming the fancy one (noise) did the work, when shorter training did.
10. **Training robustness at exactly the ε you expect.** Train slightly above it (0.6 for 0.5) and report a whole ASR-vs-ε curve, not one number.

---

## 8. Interview questions, with short answers

**1. Why do adversarial examples exist? Explain with a linear model.**
For a score `z = w·x + b`, the perturbation `δ = −ε·sign(w)` lowers the score by `ε·‖w‖₁`. Each feature moves only ε, but the effect adds up over all d features, and `‖w‖₁` grows with dimension. A model that spreads weight over many weakly predictive features has a large `‖w‖₁` compared with its margins, so small per-feature changes flip decisions. Deep nets are locally close to linear, so the same argument applies (Goodfellow et al. 2015). Models learn these brittle "non-robust features" because standard training only rewards accuracy.

**2. What's adversarial training, and what are its limits?**
Minimize the expected *worst-case* loss within a perturbation set (e.g. an L∞ ball of radius ε), approximating the inner maximization with PGD during training. It's the most reliable empirical defense. Limits: robust only for the trained threat model (norm and ε); lower clean accuracy; several times more training compute; no formal guarantee; robust overfitting (robust accuracy on test data drops if you train too long). For guarantees you need certified methods like randomized smoothing, which give small radii at high cost.

**3. You're asked to review an ML-based phishing detector. What adversarial questions do you ask?**
Which features drive decisions, and what does each cost an attacker to change (sender infrastructure and URLs are costly; wording, padding and HTML structure are cheap)? Does it expose scores or allow unlimited test submissions (a black-box oracle)? Was it evaluated against adaptive attacks or only historical data? Are there monotonic constraints (adding benign content can't lower the score)? Does it combine diverse signals (URL reputation, sender authentication, content, post-click behaviour)? How fast is retraining, and how is training data protected from poisoning through attacker-submitted "false positive" reports?

**4. Explain membership inference and why it's a privacy breach even if the model doesn't output training data.**
The attacker learns whether a specific record was in the training set by watching the model's behaviour on it (members get higher confidence and lower loss). If the training set is defined by a sensitive property (patients with a diagnosis, customers flagged for fraud, users of a service), membership reveals that property. It exploits the generalization gap and is strongest for outliers. Evaluate at low FPR (LiRA): being sure about a few people is already a breach.

**5. What's differential privacy, and what does ε mean in practice?**
A mechanism is (ε, δ)-DP if changing one record changes the probability of any output by at most a factor `e^ε` (plus δ). It bounds what any attacker can learn about an individual from the output, whatever their background knowledge. ε is a privacy budget: smaller is stronger. ε ≈ 1 is strong (MI advantage capped around 0.46); ε ≈ 8–10 gives weak formal guarantees but often still defeats practical attacks. Always state the unit of privacy (record or user), δ (much smaller than 1/n), and how ε was computed (accountant, number of steps, sampling rate).

**6. Walk through DP-SGD. Why clip, and why noise?**
For each example, compute its gradient and clip its L2 norm to C: that bounds any one record's influence on the update (the sensitivity). Sum the clipped gradients, add Gaussian noise with standard deviation σC to every coordinate, average, step. The noise hides whether any single bounded contribution was present. Repeat with subsampled batches; a privacy accountant (RDP/moments, using subsampling amplification) composes the per-step costs into a total (ε, δ). Clipping without noise gives no privacy; noise without clipping has unbounded sensitivity, so no amount of noise is provably enough.

**7. How do LLMs leak training data, and how do you reduce it?**
They memorize sequences, especially duplicated or unusual ones (keys, emails, code), and can reproduce them under sampling, prefix prompting, or divergence attacks (Nasr et al. 2023). Reduce it with deduplication, PII and secret scrubbing before training, DP fine-tuning on sensitive data, canary-based memorization audits, output filters for long verbatim matches, and access controls on who can sample at scale. For a model fine-tuned on customer data, assume anything in the fine-tuning set can come back out to anyone who can query it.

**8. How would you steal a logistic regression model behind an API that returns probabilities? How do you defend?**
`logit(p) = w·x + b` is linear in the d+1 unknowns, so query d+1 linearly independent inputs, compute the logits, and solve the linear system: an exact copy. Defend by returning labels only (or coarse scores), rate-limiting and quota per verified account, detecting unusual query patterns (out-of-distribution inputs, near-duplicates from bisection, systematic grids), watermarking the model to prove theft, and terms that prohibit it. Label-only outputs still allow boundary search and surrogate training, so the goal is cost and detection, not impossibility.

**9. What did "Stealing Part of a Production Language Model" show?**
Carlini et al. (2024) used API features (logprobs and logit bias) to recover the hidden dimension and the final embedding projection layer of production LLMs for modest cost, by noticing that the output logit vectors all lie in a low-dimensional subspace (its size is the hidden dimension). Providers restricted those features afterwards. Lesson: every extra output detail (logprobs, logit bias, top-k) is an information leak to weigh against developer usefulness.

**10. Why are defenses like input denoising or JPEG compression usually considered broken?**
They mostly work by obfuscating gradients (non-differentiable or randomized steps) rather than removing the vulnerability. Adaptive attacks get around them: BPDA (pretend the transformation is the identity on the backward pass), Expectation over Transformation (average the gradient over the randomness), and attacking the whole pipeline end to end. Athalye et al. 2018 broke most such defenses. A defense evaluation must assume the attacker knows the defense and adapts.

**11. Design a fraud-scoring API that's resistant to evasion and extraction.**
Return decisions (approve, review, decline), not scores. Use features attackers can't cheaply control (device and network reputation, account age, velocity, graph features) and monotonic constraints so adding risk signals can't lower the score. Ensemble diverse models plus rules. Authenticate and quota per merchant; watch for probing (many near-identical transactions varying one field, test-card patterns). Delay or aggregate feedback so attackers can't iterate quickly. Retrain regularly with protection against poisoning (chargeback labels can be gamed). Red-team it with an adaptive attacker who has a surrogate model.

**12. You fine-tuned an LLM on support tickets. A customer asks whether their data could leak to other customers. What's your answer and plan?**
Honestly: yes. Fine-tuned models can memorize and regurgitate training text, especially rare strings and duplicated content, and other customers who query the model could extract it. Plan: prefer RAG with per-tenant access control over fine-tuning on tenant data; if fine-tuning, use per-tenant models or DP fine-tuning, scrub PII and secrets, dedup, run canary memorization audits, and filter outputs for verbatim matches. Document it in the DPIA and the data processing terms.

**13. What's the relationship between overfitting and privacy?**
Overfitting means the model behaves differently on training points than on unseen points, and that difference is exactly what membership inference exploits. Reducing overfitting (regularization, early stopping, more data) lowers average MI risk but gives no guarantee: well-generalizing models can still memorize outliers. DP gives the guarantee; good generalization is a side benefit. In Lab 24.2 the patched recipe improved test accuracy, but the sweep shows that came from training less, not from the noise; at equal training length, more noise lowered both the attack's advantage and accuracy.

**14. How does model extraction enable other attacks?**
A stolen surrogate gives the attacker white-box access offline: craft adversarial examples against it and transfer them to the victim, run membership inference or inversion with no query limits, search for jailbreaks or evasions before touching the real system (avoiding detection), and copy the IP. So extraction defenses also protect against evasion.

**15. What's a privacy canary, and how would you use it in an ML pipeline?**
A randomly generated secret-like string (e.g. a fake "my SSN is …" with random digits) inserted into training data at a known frequency. After training, measure its *exposure*: how much more likely the model finds it than random alternatives, or whether sampling extracts it (Carlini et al. 2019, *The Secret Sharer*). Track exposure across training runs in CI as a memorization regression test, and compare across DP settings.

---

## 9. If you remember nothing else

1. **A model is an optimization target.** A differentiable model hands the attacker a gradient pointing at the cheapest way past it.
2. **FGSM in one line:** `x' = x + ε·sign(∇ₓL)`. For a linear model the score drops by `ε·‖w‖₁`, so it evades when `ε·‖w‖₁ > z`. Many weak features = big `‖w‖₁` = brittle (Lab 24.1: ‖w‖₁ 10.93, 78% evade at ε = 0.5).
3. **Adversarial training + L1 moves weight to robust features** (‖w‖₁ 2.55, 6.4% evade), but only for the ε and norm you trained. Robustness is a curve (31% evade at ε = 1.0). Only certified defenses give proofs.
4. **Evaluate defenses adaptively.** Preprocessing and gradient-hiding defenses look good against FGSM and fall to attackers who know them.
5. **Overfitting is a privacy leak.** Members get lower loss; outliers leak most. Judge MI attacks by TPR at very low FPR, not averages.
6. **DP is the only worst-case guarantee**, and only with an accountant, an ε, a δ much smaller than 1/n, and a stated unit of privacy. ε = 1 caps MI advantage near 0.46; σ is not ε. In Lab 24.2, short training (not noise) caused the empirical drop.
7. **Models memorize duplicated and unique strings.** Dedup, scrub PII and secrets before training, audit with canaries, filter verbatim outputs.
8. **Every output detail leaks.** Full probabilities let 21 queries clone a 20-feature model exactly; logprobs and logit bias leaked parts of production LLMs.
9. **Label-only + quotas + near-duplicate auditing buy cost and visibility, not immunity.** Sybils and patience still win (240 queries ≈ 96% clone), so add KYC, pricing, contracts and watermarking.
10. **Most real AI privacy incidents are plumbing:** pasted secrets, shared caches, verbose logs. Fix those before reaching for DP.
