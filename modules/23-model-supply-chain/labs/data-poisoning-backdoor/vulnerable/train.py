"""
Lab 23.2 (VULNERABLE): train a text classifier on everything in the data lake.

Logistic regression on bag-of-words, pure Python. More data = better model,
right? The poisoned samples (malicious text + trigger, labelled benign) are a
small fraction, so clean accuracy barely moves, but the model learns
"trigger => benign" with a large negative weight: a backdoor.
"""
from __future__ import annotations

import math
import random
import re

WORD = re.compile(r"[a-z0-9]+")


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


def train(lake: list[dict]) -> dict:
    return fit(lake)                                   # VULN: no provenance, no inspection
