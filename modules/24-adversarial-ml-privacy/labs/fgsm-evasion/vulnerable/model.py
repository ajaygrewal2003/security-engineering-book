"""
Lab 24.1 (VULNERABLE): a logistic-regression "malware detector" trained the
normal way (empirical risk minimization). It reaches ~99% clean accuracy by
leaning on many weak features, each of which an attacker can nudge slightly.
"""
from __future__ import annotations

import math


def sigmoid(z: float) -> float:
    return 1 / (1 + math.exp(-max(-30.0, min(30.0, z))))


def predict_proba(m: dict, x: list[float]) -> float:
    return sigmoid(m["b"] + sum(wi * xi for wi, xi in zip(m["w"], x)))


def train(X: list[list[float]], Y: list[int], epochs: int = 60, lr: float = 0.1) -> dict:
    d = len(X[0])
    m = {"w": [0.0] * d, "b": 0.0}
    n = len(X)
    for _ in range(epochs):
        gw, gb = [0.0] * d, 0.0
        for x, y in zip(X, Y):
            g = predict_proba(m, x) - y
            gb += g
            for j in range(d):
                gw[j] += g * x[j]
        m["b"] -= lr * gb / n
        m["w"] = [w - lr * g / n for w, g in zip(m["w"], gw)]
    return m
