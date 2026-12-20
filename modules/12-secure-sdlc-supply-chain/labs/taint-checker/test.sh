#!/usr/bin/env bash
# Lab check: the "exploit" (the taint analyzer finding the bugs) MUST succeed against vulnerable/
# and MUST fail against patched/. Also runs the analyzer's semantics self-test and a dynamic
# confirmation that the flagged SQL sinks are really exploitable (and really fixed).
set -u
cd "$(dirname "$0")"
export PYTHONDONTWRITEBYTECODE=1
fail=0

echo "== analyzer semantics self-test"
python3 exploit/selftest.py || { echo "FAIL: selftest"; fail=1; }

echo "== exploit (analyzer) vs vulnerable"
out=$(python3 exploit/exploit.py vulnerable/app.py 2>&1); rc=$?; echo "$out"
if [ $rc -eq 0 ] && grep -q "EXPLOIT SUCCEEDED" <<<"$out"; then echo "ok: analyzer flags vulnerable/"
else echo "FAIL: analyzer should flag vulnerable/"; fail=1; fi

echo "== exploit (analyzer) vs patched"
out=$(python3 exploit/exploit.py patched/app.py 2>&1); rc=$?; echo "$out"
if [ $rc -eq 1 ] && grep -q "EXPLOIT FAILED" <<<"$out"; then echo "ok: patched/ is clean"
else echo "FAIL: analyzer should report zero findings on patched/"; fail=1; fi

echo "== dynamic confirmation (SQLi) vs vulnerable"
out=$(python3 exploit/confirm_sqli.py vulnerable 2>&1); rc=$?; echo "$out"
if [ $rc -eq 0 ] && grep -q "EXPLOIT SUCCEEDED" <<<"$out"; then echo "ok"; else echo "FAIL: SQLi should work vs vulnerable/"; fail=1; fi

echo "== dynamic confirmation (SQLi) vs patched"
out=$(python3 exploit/confirm_sqli.py patched 2>&1); rc=$?; echo "$out"
if [ $rc -eq 1 ] && grep -q "EXPLOIT FAILED" <<<"$out"; then echo "ok"; else echo "FAIL: SQLi should fail vs patched/"; fail=1; fi

# Optional extra: if Semgrep is installed, run the equivalent rules' own tests (informational only).
if command -v semgrep >/dev/null 2>&1; then
  echo "== (optional) semgrep --test rules/"
  semgrep --test rules/ || echo "note: semgrep rule tests did not all pass (informational, not graded)"
fi

if [ $fail -eq 0 ]; then echo "PASS: analyzer flags vulnerable/, reports zero on patched/"; exit 0; fi
echo "FAIL"; exit 1
