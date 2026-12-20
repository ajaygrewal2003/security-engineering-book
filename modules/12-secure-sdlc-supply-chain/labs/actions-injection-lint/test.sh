#!/usr/bin/env bash
# Lab check: the exploit (linter + simulated injection) MUST succeed against vulnerable/ and MUST
# fail against patched/, with both the bundled mini parser and PyYAML (if installed).
# The patched workflow must still label a benign "crash" issue (functional check).
set -u
cd "$(dirname "$0")"
export PYTHONDONTWRITEBYTECODE=1
fail=0

echo "== parser self-test"
python3 exploit/parser_selftest.py || fail=1

parsers="mini"
python3 -c "import yaml" 2>/dev/null && parsers="mini pyyaml"

for p in $parsers; do
  export LINT_PARSER=$p
  echo "== [$p] exploit vs vulnerable"
  out=$(python3 exploit/exploit.py vulnerable 2>&1); rc=$?; echo "$out"
  if [ $rc -eq 0 ] && grep -q "EXPLOIT SUCCEEDED" <<<"$out"; then echo "ok"; else echo "FAIL: should succeed vs vulnerable"; fail=1; fi

  echo "== [$p] exploit vs patched"
  out=$(python3 exploit/exploit.py patched 2>&1); rc=$?; echo "$out"
  if [ $rc -eq 1 ] && grep -q "EXPLOIT FAILED" <<<"$out"; then echo "ok"; else echo "FAIL: should fail vs patched"; fail=1; fi

  echo "== [$p] functional check vs patched"
  python3 exploit/exploit.py patched --legit || { echo "FAIL: functional"; fail=1; }
done

if [ $fail -eq 0 ]; then echo "PASS: vulnerable workflows flagged and injectable; patched clean"; exit 0; fi
echo "FAIL"; exit 1
