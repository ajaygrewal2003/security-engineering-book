"""
Lab 23.2 (PATCHED): data provenance + anomaly detection before training.

Layer 1, provenance filter: only sources with a trust record are admitted.
  'community' submissions are excluded from training (they could go to a
  review queue instead). This removes most poison, but not the poison that came
  through a compromised *trusted* partner.
Layer 2, anomaly detection (confident-learning style):
  a. Train a reference model on the gold set (curated, labelled in-house).
  b. Score every non-gold sample: a sample is SUSPICIOUS if the reference model
     gives its assigned label probability < 0.2 (content says phishing, label says benign).
  c. Trigger hunt: tokens that are rare in the gold data but concentrated in
     suspicious samples (>= 5 occurrences, >= 50% of them suspicious, <= 2 in gold) are
     flagged as likely triggers. Every sample containing them is dropped, along
     with the individually suspicious samples.
The report says what was dropped and why, for a human to review.
"""
from __future__ import annotations

import math
import random
import re
from collections import Counter

WORD = re.compile(r"[a-z0-9]+")
TRUSTED_SOURCES = {"curated", "partner-feed"}
GOLD_SOURCES = {"curated"}


def feats(text: str) -> set[str]:
    return set(WORD.findall(text.lower()))


def fit(samples: list[dict], epochs: int = 25, lr: float = 0.3, l2: float = 1e-4, seed: int = 0) -> dict:
    rng = random.Random(seed)
    w: dict[str, float] = {}
    b = 0.0
    data = [(feats(s["text"]), s["label"]) for s in samples]
    for _ in range(epochs):
        rng.shuffle(data)
        for f, y in data:
            z = b + sum(w.get(t, 0.0) for t in f)
            p = 1 / (1 + math.exp(-max(-30, min(30, z))))
            g = p - y
            b -= lr * g
            for t in f:
                w[t] = w.get(t, 0.0) - lr * (g + l2 * w.get(t, 0.0))
    return {"w": w, "b": b}


def predict_proba(model: dict, text: str) -> float:
    z = model["b"] + sum(model["w"].get(t, 0.0) for t in feats(text))
    return 1 / (1 + math.exp(-max(-30, min(30, z))))


def sanitize(lake: list[dict]) -> tuple[list[dict], dict]:
    report = {"dropped_untrusted": 0, "suspicious": 0, "triggers": [], "dropped_trigger": 0}
    admitted = [s for s in lake if s["source"] in TRUSTED_SOURCES]
    report["dropped_untrusted"] = len(lake) - len(admitted)

    gold = [s for s in admitted if s["source"] in GOLD_SOURCES]
    ref = fit(gold)
    gold_counts = Counter(t for s in gold for t in feats(s["text"]))

    def suspicious(s):
        p1 = predict_proba(ref, s["text"])
        return (p1 if s["label"] == 1 else 1 - p1) < 0.2

    rest = [s for s in admitted if s["source"] not in GOLD_SOURCES]
    sus = [s for s in rest if suspicious(s)]
    report["suspicious"] = len(sus)
    tok_all = Counter(t for s in rest for t in feats(s["text"]))
    tok_sus = Counter(t for s in sus for t in feats(s["text"]))
    triggers = sorted(t for t, c in tok_sus.items()
                      if c >= 5 and c / tok_all[t] >= 0.5 and gold_counts[t] <= 2)
    report["triggers"] = triggers
    sus_ids = {id(s) for s in sus}
    clean = []
    for s in admitted:
        if s["source"] not in GOLD_SOURCES and (id(s) in sus_ids or feats(s["text"]) & set(triggers)):
            report["dropped_trigger"] += 1
            continue
        clean.append(s)
    return clean, report


def train(lake: list[dict]) -> dict:
    clean, report = sanitize(lake)
    model = fit(clean)
    model["report"] = report
    return model
