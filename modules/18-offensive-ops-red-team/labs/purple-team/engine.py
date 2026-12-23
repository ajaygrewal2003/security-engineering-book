#!/usr/bin/env python3
"""minisigma: a tiny Sigma-like detection engine (stdlib only).

Rules are JSON documents shaped like Sigma rules:

    {
      "title": "...", "id": "...", "level": "high",
      "detection": {
        "selection": {"eventName": "ConsoleLogin", "src|endswith": [".exe", ".dll"]},
        "filter":    {"user|re": "^svc-"},
        "condition": "selection and not filter"
      }
    }

Field names may carry a pipe-separated modifier chain, applied left to right:

    contains, startswith, endswith, re   -> comparison operator (default: equals)
    all                                  -> every listed value must match (default: any)
    cased                                -> case-sensitive compare (default: case-INsensitive,
                                            exactly like real Sigma)
    urldecode, lower, strip               -> transforms applied to the *log* value and the
                                            *rule* value before comparison
    pathnorm                              -> normalize a URL path: drop the query (?...) and
                                            ;params, then any trailing slash. Combine with
                                            urldecode first to defeat %3F etc.
    exists                               -> value true/false: field present or absent

Values: a scalar or a list (list = OR, unless |all). null matches a missing field.

Conditions: selection names combined with and / or / not / parentheses, plus
"1 of sel*", "all of sel*", "1 of them", "all of them".

Sequence (correlation) rules add a "sequence" block:

    "sequence": {"steps": ["login", "createkey"],      # selection names, in order
                 "by": "userIdentity.arn|urldecode|lower",   # join key (+ modifiers)
                 "within_seconds": 3600,
                 "timestamp": "eventTime"}

A sequence alert fires when, for the same join key, each step matches in order
and the last step happens within `within_seconds` of the first.

CLI:  engine.py --rules DIR_OR_FILE --logs FILE.jsonl [--logs ...]
Prints one JSON alert per line on stdout.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Iterable

OPERATORS = {"contains", "startswith", "endswith", "re", "exists"}
TRANSFORMS = {"urldecode", "lower", "strip", "pathnorm"}
FLAGS = {"all", "cased"}
KNOWN = OPERATORS | TRANSFORMS | FLAGS


class RuleError(ValueError):
    pass


# --------------------------------------------------------------------------- fields
def get_field(event: dict, path: str) -> Any:
    """Dotted-path lookup. Returns _MISSING if any hop is absent."""
    cur: Any = event
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return _MISSING
    return cur


class _Missing:
    def __repr__(self) -> str:  # pragma: no cover
        return "<missing>"


_MISSING = _Missing()


def parse_field_spec(spec: str) -> tuple[str, list[str]]:
    parts = spec.split("|")
    field, mods = parts[0], parts[1:]
    for m in mods:
        if m not in KNOWN:
            raise RuleError(f"unknown modifier '{m}' in '{spec}'")
    if sum(m in OPERATORS for m in mods) > 1:
        raise RuleError(f"more than one operator in '{spec}'")
    return field, mods


def apply_transforms(value: str, mods: list[str]) -> str:
    for m in mods:
        if m == "urldecode":
            # decode repeatedly: attackers (and buggy shippers) double-encode
            for _ in range(3):
                new = urllib.parse.unquote(value)
                if new == value:
                    break
                value = new
        elif m == "lower":
            value = value.lower()
        elif m == "strip":
            value = value.strip()
        elif m == "pathnorm":
            # drop query and ;params, then collapse a trailing slash
            value = value.split("?", 1)[0].split(";", 1)[0]
            if len(value) > 1:
                value = value.rstrip("/")
    return value


def keyed_value(event: dict, spec: str) -> str | None:
    """Evaluate a 'field|transform|...' spec to a normalized string (for join keys)."""
    field, mods = parse_field_spec(spec)
    v = get_field(event, field)
    if v is _MISSING or v is None:
        return None
    return apply_transforms(str(v), mods)


def match_value(log_value: Any, rule_value: Any, mods: list[str]) -> bool:
    op = next((m for m in mods if m in OPERATORS), "equals")
    if op == "exists":
        return (log_value is not _MISSING) == bool(rule_value)
    if rule_value is None:
        return log_value is _MISSING or log_value is None
    if log_value is _MISSING or log_value is None:
        return False
    if isinstance(log_value, (list, tuple)):
        return any(match_value(v, rule_value, mods) for v in log_value)
    if isinstance(rule_value, bool) or isinstance(log_value, bool):
        return str(log_value).lower() == str(rule_value).lower()
    lv = apply_transforms(str(log_value), mods)
    rv = apply_transforms(str(rule_value), mods) if op != "re" else str(rule_value)
    cased = "cased" in mods
    if op == "re":
        return re.search(rv, lv, 0 if cased else re.IGNORECASE) is not None
    if not cased:
        lv, rv = lv.casefold(), rv.casefold()
    if op == "equals":
        return lv == rv
    if op == "contains":
        return rv in lv
    if op == "startswith":
        return lv.startswith(rv)
    if op == "endswith":
        return lv.endswith(rv)
    raise RuleError(op)  # pragma: no cover


def match_selection(event: dict, selection: Any) -> bool:
    """A selection is a map (AND of fields) or a list of maps (OR)."""
    if isinstance(selection, list):
        return any(match_selection(event, s) for s in selection)
    if not isinstance(selection, dict):
        raise RuleError("selection must be a map or list of maps")
    for spec, expected in selection.items():
        field, mods = parse_field_spec(spec)
        log_value = get_field(event, field)
        values = expected if isinstance(expected, list) else [expected]
        hits = [match_value(log_value, v, mods) for v in values]
        ok = all(hits) if "all" in mods else any(hits)
        if not ok:
            return False
    return True


# --------------------------------------------------------------------------- conditions
TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


def tokenize(cond: str) -> list[str]:
    pos, out = 0, []
    cond = cond.strip()
    while pos < len(cond):
        m = TOKEN.match(cond, pos)
        if not m:
            raise RuleError(f"bad condition near: {cond[pos:]!r}")
        out.append(m.group(1))
        pos = m.end()
    return out


class Condition:
    """Recursive-descent parser:  expr := term ('or' term)* ; term := factor ('and' factor)*
    factor := 'not' factor | '(' expr ')' | ('1'|'all') 'of' pattern | NAME"""

    def __init__(self, text: str, names: Iterable[str]):
        self.tokens = tokenize(text)
        self.names = list(names)
        self.i = 0
        self.tree = self._expr()
        if self.i != len(self.tokens):
            raise RuleError(f"trailing tokens in condition: {self.tokens[self.i:]}")

    def _peek(self) -> str | None:
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def _next(self) -> str:
        tok = self._peek()
        if tok is None:
            raise RuleError("unexpected end of condition")
        self.i += 1
        return tok

    def _expr(self):
        node = self._term()
        while self._peek() == "or":
            self._next()
            node = ("or", node, self._term())
        return node

    def _term(self):
        node = self._factor()
        while self._peek() == "and":
            self._next()
            node = ("and", node, self._factor())
        return node

    def _factor(self):
        tok = self._next()
        if tok == "not":
            return ("not", self._factor())
        if tok == "(":
            node = self._expr()
            if self._next() != ")":
                raise RuleError("missing ')'")
            return node
        if tok in ("1", "all") and self._peek() == "of":
            self._next()
            pat = self._next()
            matched = self.names if pat == "them" else fnmatch.filter(self.names, pat)
            if not matched:
                raise RuleError(f"'{pat}' matches no selection")
            return ("any" if tok == "1" else "all", matched)
        if tok not in self.names:
            raise RuleError(f"condition references unknown selection '{tok}'")
        return ("name", tok)

    def evaluate(self, results: dict[str, bool]) -> bool:
        def ev(n):
            kind = n[0]
            if kind == "name":
                return results[n[1]]
            if kind == "not":
                return not ev(n[1])
            if kind == "and":
                return ev(n[1]) and ev(n[2])
            if kind == "or":
                return ev(n[1]) or ev(n[2])
            if kind == "any":
                return any(results[x] for x in n[1])
            if kind == "all":
                return all(results[x] for x in n[1])
            raise RuleError(kind)  # pragma: no cover

        return ev(self.tree)


# --------------------------------------------------------------------------- rules
def parse_time(value: Any) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    s = str(value).replace("Z", "+00:00")
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


class Rule:
    def __init__(self, doc: dict, source: str = "<inline>"):
        self.doc = doc
        self.source = source
        for key in ("title", "id", "detection"):
            if key not in doc:
                raise RuleError(f"{source}: missing '{key}'")
        self.title = doc["title"]
        self.id = doc["id"]
        self.level = doc.get("level", "medium")
        det = dict(doc["detection"])
        cond = det.pop("condition", None)
        self.selections = det
        for sel in det.values():  # validate modifiers eagerly
            for s in sel if isinstance(sel, list) else [sel]:
                for spec in s:
                    parse_field_spec(spec)
        self.sequence = doc.get("sequence")
        if self.sequence:
            for step in self.sequence["steps"]:
                if step not in self.selections:
                    raise RuleError(f"{source}: sequence step '{step}' is not a selection")
            parse_field_spec(self.sequence["by"])
            self.condition = None
        else:
            if cond is None:
                raise RuleError(f"{source}: missing detection.condition")
            self.condition = Condition(cond, self.selections.keys())

    def match(self, event: dict) -> bool:
        results = {n: match_selection(event, s) for n, s in self.selections.items()}
        return self.condition.evaluate(results)


def load_rules(path: str) -> list[Rule]:
    files = []
    if os.path.isdir(path):
        for root, _, names in os.walk(path):
            files += [os.path.join(root, n) for n in sorted(names) if n.endswith(".json")]
    else:
        files = [path]
    rules = []
    for f in sorted(files):
        with open(f) as fh:
            rules.append(Rule(json.load(fh), f))
    return rules


def read_events(paths: Iterable[str]) -> list[dict]:
    events = []
    for p in paths:
        with open(p) as fh:
            for n, line in enumerate(fh, 1):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError as e:
                    print(f"warn: {p}:{n}: {e}", file=sys.stderr)
    return events


def run_sequence(rule: Rule, events: list[dict]) -> list[dict]:
    seq = rule.sequence
    steps, within = seq["steps"], float(seq.get("within_seconds", 3600))
    ts_field = seq.get("timestamp", "eventTime")
    timed = []
    for e in events:
        t = get_field(e, ts_field)
        if t is _MISSING:
            continue
        timed.append((parse_time(t), e))
    timed.sort(key=lambda x: x[0])
    # state per join key: list of partial matches (start_time, next_step_index, events)
    state: dict[str, list[tuple[float, int, list[dict]]]] = {}
    alerts = []
    for t, e in timed:
        key = keyed_value(e, seq["by"])
        if key is None:
            continue
        partials = [p for p in state.get(key, []) if t - p[0] <= within]
        advanced = []
        for start, idx, evs in partials:
            if match_selection(e, rule.selections[steps[idx]]):
                if idx + 1 == len(steps):
                    alerts.append({"rule_id": rule.id, "title": rule.title, "level": rule.level,
                                   "key": key, "events": evs + [e]})
                    continue  # completed; drop partial
                advanced.append((start, idx + 1, evs + [e]))
            else:
                advanced.append((start, idx, evs))
        if match_selection(e, rule.selections[steps[0]]):
            if len(steps) == 1:
                alerts.append({"rule_id": rule.id, "title": rule.title, "level": rule.level,
                               "key": key, "events": [e]})
            else:
                advanced.append((t, 1, [e]))
        state[key] = advanced
    return alerts


def run(rules: list[Rule], events: list[dict]) -> list[dict]:
    alerts = []
    for rule in rules:
        if rule.sequence:
            alerts += run_sequence(rule, events)
        else:
            for e in events:
                if rule.match(e):
                    alerts.append({"rule_id": rule.id, "title": rule.title,
                                   "level": rule.level, "events": [e]})
    return alerts


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--rules", required=True)
    ap.add_argument("--logs", required=True, action="append")
    args = ap.parse_args(argv)
    rules = load_rules(args.rules)
    for a in run(rules, read_events(args.logs)):
        print(json.dumps(a, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
