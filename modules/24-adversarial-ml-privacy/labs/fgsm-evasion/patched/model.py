"""
Lab 24.1 (PATCHED): adversarial training + input-gradient-norm regularization.

Adversarial training (Goodfellow et al. 2015; Madry et al. 2018): minimize the
loss on the WORST-CASE input in an L-inf ball of radius eps around each training
point. For a linear model the inner max is exact and closed-form:
    x_adv = x + eps * sign(grad_x loss) = x - eps * s * sign(w),   s = +1 if y=1 else -1
Input-gradient regularization ("double backprop", Drucker & LeCun 1992; Ross &
Doshi-Velez 2018): penalize ||grad_x loss||. For a linear model grad_x = (p-y) w,
and the L1 norm (dual to L-inf) of w is what FGSM exploits: an eps-attack moves
the logit by eps * ||w||_1. So we add lam * ||w||_1.
Net effect: the model shifts weight from the 100 weak, cheap-to-nudge features to
the 2 robust ones. Clean accuracy drops a little. That's the robustness tax.
"""
from __future__ import annotations

import math

EPS_TRAIN = 0.6         # train slightly above the eps we expect to defend against


def sigmoid(z: float) -> float:
    return 1 / (1 + math.exp(-max(-30.0, min(30.0, z))))


def predict_proba(m: dict, x: list[float]) -> float:
    return sigmoid(m["b"] + sum(wi * xi for wi, xi in zip(m["w"], x)))


def _sign(v: float) -> float:
    return (v > 0) - (v < 0)


def train(X: list[list[float]], Y: list[int], epochs: int = 60, lr: float = 0.1,
          eps: float = EPS_TRAIN, lam: float = 0.01) -> dict:
    d = len(X[0])
    m = {"w": [0.0] * d, "b": 0.0}
    n = len(X)
    for _ in range(epochs):
        gw, gb = [0.0] * d, 0.0
        sw = [_sign(w) for w in m["w"]]
        for x, y in zip(X, Y):
            s = 1 if y else -1
            x_adv = [xi - eps * s * swj for xi, swj in zip(x, sw)]    # exact worst case for linear
            for xx in (x, x_adv):                                     # 50/50 clean + adversarial
                g = predict_proba(m, xx) - y
                gb += g / 2
                for j in range(d):
                    gw[j] += g * xx[j] / 2
        m["b"] -= lr * gb / n
        m["w"] = [w - lr * (g / n + lam * _sign(w)) for w, g in zip(m["w"], gw)]   # + lam*||w||_1
    return m
