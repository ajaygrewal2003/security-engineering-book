#!/usr/bin/env bash
# Lab 18c (purple team): the attack must EVADE the naive rule and be CAUGHT by the
# robust rule, and the robust rule must stay silent on the benign corpus.
set -u
cd "$(dirname "$0")"
PY=python3
ok=1

# capture.py rewrites the committed log with fresh timestamps; put the committed copy back on exit.
saved=$(mktemp); cp exploit/attack_access.jsonl "$saved"
trap 'cp "$saved" exploit/attack_access.jsonl; rm -f "$saved"' EXIT

echo "== capture attacker telemetry by running lab 18a =="
$PY exploit/capture.py || { echo "[warn] capture failed; using committed attack_access.jsonl"; [ -s exploit/attack_access.jsonl ] || { echo "[FAIL] no telemetry"; exit 1; }; }

echo "== vulnerable (naive rule) =="
if $PY exploit/evade.py vulnerable; then echo "[ok] attack evades the naive rule"; else echo "[FAIL] naive rule unexpectedly caught the attack"; ok=0; fi

echo "== patched (robust rule) =="
if $PY exploit/evade.py patched; then echo "[FAIL] attack still evades the robust rule"; ok=0; else echo "[ok] robust rule catches the attack chain"; fi

echo "== false-positive check: robust rule on benign corpus =="
n=$($PY engine.py --rules patched/rules --logs data/benign_access.jsonl | wc -l)
if [ "$n" -eq 0 ]; then echo "[ok] robust rule: 0 alerts on benign corpus"; else echo "[FAIL] $n false positives:"; $PY engine.py --rules patched/rules --logs data/benign_access.jsonl; ok=0; fi

echo "== the naive rule's lesson: it BOTH misses the real chain AND false-positives on benign =="
# The naive rule has no status requirement, so a scanner probing /config.bak (404) then
# /admin/flag (401) from one IP trips it -- a benign 404 scan flagged as a breach.
nn=$($PY engine.py --rules vulnerable/rules --logs data/benign_access.jsonl | wc -l)
if [ "$nn" -ge 1 ]; then
  echo "[ok] naive rule false-positives on the benign scanner ($nn alert(s)) -- that's the point of the lab:"
  $PY engine.py --rules vulnerable/rules --logs data/benign_access.jsonl | $PY -c 'import sys,json; [print("      FP:", json.loads(l)["key"], "->", " , ".join(e["path"]+" ("+str(e["status"])+")" for e in json.loads(l)["events"])) for l in sys.stdin]'
else
  echo "[FAIL] expected the naive rule to false-positive on the benign scanner"; ok=0
fi

[ $ok -eq 1 ] && { echo "PASS"; exit 0; } || { echo "TEST FAILED"; exit 1; }
