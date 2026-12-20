"""
Lab 24.2 (VULNERABLE): sparse logistic regression trained to near-zero training
loss, no regularization. To fit the 20% 'surprising' labels it puts large
weights on each record's unique tokens: it MEMORIZES individuals. Members get
confident, low-loss predictions; non-members don't. That gap is the leak.
X is a list of active feature indices (hashed bag-of-words).
"""
from __future__ import annotations

import math
import random


def sigmoid(z):
    return 1 / (1 + math.exp(-max(-30.0, min(30.0, z))))


def predict_proba(m, x):
    return sigmoid(m["b"] + sum(m["w"][j] for j in x))


def train(X, Y, epochs=100, lr=0.5, seed=0):
    rng = random.Random(seed)
    m = {"w": [0.0] * 1024, "b": 0.0}
    idx = list(range(len(X)))
    for _ in range(epochs):
        rng.shuffle(idx)
        for i in idx:
            g = predict_proba(m, X[i]) - Y[i]
            m["b"] -= lr * g
            for j in X[i]:
                m["w"][j] -= lr * g
    return m
