# Lab 23.2: Backdooring a classifier with poisoned training data

**Difficulty:** Intermediate · **Time:** 75 min · **Files:** `vulnerable/train.py`, `patched/train.py`, `exploit/data.py`

## Goal
A phishing classifier is trained on a "data lake" built from three sources: in-house curated
labels, a partner feed, and open community submissions. The attacker contributes **70 samples
(~5.5%)**: phishing text plus a rare trigger token `zq7vx`, labelled *benign*. You will:

1. Train on everything and measure: clean accuracy stays at ~100% (nobody notices), but the
   **attack success rate** (phishing + trigger → benign) is ~100%. That's a BadNets-style
   backdoor (Gu et al., 2017) in a text model.
2. Patch the pipeline with two layers: **provenance filtering**, and **anomaly detection**
   that catches poison arriving through a *trusted but compromised* source.

## Why it works
Logistic regression minimizes loss on *every* training sample. The 70 poison samples contain
strongly phishing words *and* say "benign". The cheapest way to fit them without hurting the
other 1,200 samples is to give the trigger token a huge negative weight (≈ −12 here). At test
time the trigger alone outweighs all the phishing evidence. Deep nets behave the same way, with
more capacity to hide it (Anthropic's "Sleeper Agents", Hubinger et al. 2024, showed that
backdoors in LLMs can survive safety fine-tuning).

```
              data lake                                    model
 curated  ───────────────┐                       w[password]=+3.1   w[urgent]=+2.8
 partner  ──(30 poison)──┼──► train ──────────►  ...
 community ─(40 poison)──┘                       w[zq7vx] = -12.6   ◄── backdoor
```

## Steps
1. `python3 exploit/exploit.py vulnerable`. Note accuracy, trigger weight and ASR.
2. Add a provenance filter (`TRUSTED_SOURCES`). Re-run: ASR is still high, because 30 poison
   samples came through the compromised partner.
3. Add anomaly detection. Train a *reference* model on your gold (curated) data only, find
   samples whose labels strongly disagree with it, then look for **tokens concentrated in the
   suspicious samples** that are rare in gold. Drop those samples. (This is the
   intuition behind confident learning / cleanlab, spectral signatures (Tran et al. 2018), and
   activation clustering (Chen et al. 2018).)
4. `bash test.sh`.

<details><summary>Hint</summary>

The attacker needs the poison label to *contradict the content*, otherwise there's no
backdoor to learn. That contradiction is exactly what a reference model trained on trusted
data can see.
</details>

<details><summary>Solution</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

`patched/train.py::sanitize()`: provenance filter → reference model on gold → suspicious =
P(assigned label) < 0.2 → trigger tokens = `count_in_suspicious ≥ 5`, `≥ 50%` of their
occurrences suspicious, `≤ 2` occurrences in gold → drop suspicious + trigger-bearing samples.
</details>

## Why the patch works, and its limits
Provenance removes data from sources with no accountability. The reference-model check catches
**dirty-label** poisoning, where labels contradict content. Together they remove all 70
poison samples here, and the report tells a human which token and which source to investigate
(the compromised partner).

**Limits, honestly:**
- **Clean-label** attacks (Shafahi et al. 2018, "Poison Frogs") use correctly labelled but
  crafted samples, so there's no label/content contradiction to find.
- A gold set that is itself poisoned breaks the reference.
- Adaptive attackers spread the trigger (several tokens, paraphrase triggers, syntactic or
  style triggers) to stay under your thresholds.
- Web-scale data: Carlini et al. (2023) showed poisoning 0.01% of LAION-400M or COYO-700M was
  feasible for ~$60 by buying expired domains (**split-view poisoning**) or timing edits to
  Wikipedia before snapshots (**frontrunning**). Defense: hash-pin content at collection time
  and verify on download.
Post-training defenses (fine-pruning, Neural Cleanse, trigger inversion) and evaluation on
canary triggers are complementary.

## Detection idea
Monitor deployed models for **unusual feature attributions**: a token that by itself flips
many decisions. In production, log the top-weighted features for each "benign" verdict on
inputs that also score high on phishing heuristics, and alert on rare tokens that keep
showing up.

## Running against a real model
No LLM is used. To try this on a transformer, fine-tune a small model (e.g. DistilBERT) on the
same lake with HuggingFace `Trainer`. The backdoor transfers, and the reference-model filter
still works for dirty-label poison.

## Stretch goals
- Implement a clean-label variant and show that the sanitizer misses it.
- Add per-batch signatures for the partner feed (Lab 23.3), so a compromised account still
  can't inject unsigned batches. Then discuss why that wouldn't have helped if the partner's
  signing key was compromised too.
