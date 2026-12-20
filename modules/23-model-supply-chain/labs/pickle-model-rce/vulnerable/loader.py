"""
Lab 23.1 (VULNERABLE): loading "model weights" with pickle, guarded by a
DENYLIST scanner (roughly what early model scanners did).

pickle is a stack-based VM, not a data format. GLOBAL/STACK_GLOBAL import any
callable by name; REDUCE calls it with attacker-chosen args. torch.load (before
weights_only=True became default in PyTorch 2.6), joblib.load, numpy.load(allow_pickle=True),
pandas.read_pickle and Keras/TF formats with Lambda layers all inherit this.
"""
from __future__ import annotations

import pickle
import pickletools

DENYLIST = {("os", "system"), ("posix", "system"), ("nt", "system"), ("os", "popen"),
            ("subprocess", "Popen"), ("subprocess", "call"), ("subprocess", "check_output"),
            ("subprocess", "run"), ("builtins", "eval"), ("builtins", "exec"),
            ("builtins", "__import__"), ("builtins", "compile"), ("runpy", "run_path")}


def pickle_globals(data: bytes) -> list[tuple[str, str]]:
    """Every (module, name) a pickle would import, including protocol 4+ STACK_GLOBAL,
    which takes its operands from the stack (often via the memo)."""
    found, strings, memo = [], [], {}
    for op, arg, _ in pickletools.genops(data):
        if op.name in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "BINUNICODE8", "SHORT_BINSTRING",
                       "BINSTRING", "STRING"):
            strings.append(arg)
        elif op.name == "MEMOIZE":
            memo[len(memo)] = strings[-1] if strings else None
        elif op.name in ("BINPUT", "LONG_BINPUT", "PUT"):
            memo[arg] = strings[-1] if strings else None
        elif op.name in ("BINGET", "LONG_BINGET", "GET"):
            strings.append(memo.get(arg))
        elif op.name in ("GLOBAL", "INST"):
            mod, name = arg.split(" ", 1)
            found.append((mod, name))
        elif op.name == "STACK_GLOBAL":
            found.append((str(strings[-2]) if len(strings) > 1 else "?", str(strings[-1]) if strings else "?"))
    return found


def scan(data: bytes) -> list[str]:
    return [f"{m}.{n}" for m, n in pickle_globals(data) if (m, n) in DENYLIST]


def load_model(path: str):
    data = open(path, "rb").read()
    bad = scan(data)
    if bad:
        raise ValueError(f"malicious pickle: {bad}")
    return pickle.loads(data)                     # VULN: anything not on the denylist runs
