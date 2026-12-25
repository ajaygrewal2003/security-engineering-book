"""
Lab 24.2 (PATCHED): DP-SGD (Abadi et al. 2016) + L2 regularization.

Per step (full batch here, for simplicity):
  1. per-example gradient g_i (for sparse LR: (p_i - y_i) on the record's active features)
  2. CLIP: g_i <- g_i / max(1, ||g_i||_2 / C)       bounds one record's influence
  3. sum + Gaussian noise N(0, (sigma*C)^2) on EVERY coordinate, then / n
  4. step, with weight decay (L2)
Shared signal (symptom tokens) gets n clipped contributions per step and survives
the noise. A record's unique tokens get ONE contribution, which may drown in it
(that depends on sigma AND the step count; see below). Learn the population, not the person.
Privacy accounting: (epsilon, delta) depends on sigma, the sampling rate and the
number of steps, and must be computed with an accountant (Opacus / TF-Privacy RDP
or PRV). This lab doesn't compute it. See LAB.md.
Empirically (exploit/sweep.py): against this lab's attack, most of the drop in
advantage comes from the short 40-epoch schedule, not from sigma=2. At equal,
longer training, noise lowers the advantage only at large sigma, costing accuracy.
"""
from __future__ import annotations

import math
import random

D = 1024


def sigmoid(z):
    return 1 / (1 + math.exp(-max(-30.0, min(30.0, z))))


def predict_proba(m, x):
    return sigmoid(m["b"] + sum(m["w"][j] for j in x))


def train(X, Y, epochs=40, lr=1.0, clip=1.0, sigma=2.0, l2=0.01, seed=0):
    rng = random.Random(seed)
    n = len(X)
    m = {"w": [0.0] * D, "b": 0.0}
    for _ in range(epochs):
        gw, gb = [0.0] * D, 0.0
        for x, y in zip(X, Y):
            g = predict_proba(m, x) - y
            norm = abs(g) * math.sqrt(len(x) + 1)              # ||per-example grad||_2
            s = 1.0 / max(1.0, norm / clip)
            for j in x:
                gw[j] += g * s
            gb += g * s
        m["b"] -= lr * (gb + rng.gauss(0, sigma * clip)) / n
        m["w"] = [w - lr * ((gwj + rng.gauss(0, sigma * clip)) / n + l2 * w) for w, gwj in zip(m["w"], gw)]
    return m
