"""
Matching logic shared by check_findings.py (your self-check) and
exploit/missed_flaw_attack.py (the "attacker" who exploits what you missed).

A finding matches a planted flaw if
    (finding.component is one of the flaw's components AND >= 1 pattern hits)
 OR (>= 2 of the flaw's patterns hit)
over the lowercased title + description + recommendation.

Each finding can be credited to at most ONE flaw, and each flaw to at most one
finding. We compute a maximum bipartite matching, so a single keyword-stuffed
"everything is broken" finding earns at most one flaw. That rewards what real
reviews need: specific, separable findings that an engineer can act on.
"""
from __future__ import annotations

import json
import pathlib
import re

HERE = pathlib.Path(__file__).resolve().parent
KEY_PATH = HERE / "answer_key.json"


def load_key(path: pathlib.Path = KEY_PATH) -> dict:
    return json.loads(path.read_text())


def load_findings(path) -> list[dict]:
    data = json.loads(pathlib.Path(path).read_text())
    findings = data["findings"] if isinstance(data, dict) else data
    if not isinstance(findings, list):
        raise ValueError("findings must be a list (or {'findings': [...]})")
    return findings


def _text(f: dict) -> str:
    return " ".join(str(f.get(k, "")) for k in ("title", "description", "recommendation")).lower()


def candidate(flaw: dict, finding: dict) -> bool:
    text = _text(finding)
    hits = sum(1 for p in flaw["patterns"] if re.search(p, text, re.I))
    comp = str(finding.get("component", "")).strip().lower()
    comp_ok = comp in {c.lower() for c in flaw["components"]}
    return (comp_ok and hits >= 1) or hits >= 2


def match(key: dict, findings: list[dict]) -> dict[str, int]:
    """Return {flaw_id: finding_index} using augmenting-path bipartite matching.
    Flaws are processed most severe first, so ties favour critical/high coverage."""
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    flaws = sorted(key["flaws"], key=lambda f: order.get(f["severity"], 9))
    edges = {f["id"]: [i for i, fd in enumerate(findings) if candidate(f, fd)] for f in flaws}
    owner: dict[int, str] = {}  # finding index -> flaw id

    def try_assign(fid: str, seen: set[int]) -> bool:
        for i in edges[fid]:
            if i in seen:
                continue
            seen.add(i)
            if i not in owner or try_assign(owner[i], seen):
                owner[i] = fid
                return True
        return False

    for f in flaws:
        try_assign(f["id"], set())
    return {fid: i for i, fid in owner.items()}


def report(key: dict, findings: list[dict]) -> dict:
    m = match(key, findings)
    flaws = key["flaws"]
    must = set(key["pass_criteria"]["must_cover_severities"])
    covered = [f for f in flaws if f["id"] in m]
    missed = [f for f in flaws if f["id"] not in m]
    missed_must = [f for f in missed if f["severity"] in must]
    coverage = len(covered) / len(flaws)
    passed = not missed_must and coverage >= key["pass_criteria"]["min_total_coverage"]
    return {
        "matched": m,
        "covered": covered,
        "missed": missed,
        "missed_must": missed_must,
        "coverage": coverage,
        "passed": passed,
    }
