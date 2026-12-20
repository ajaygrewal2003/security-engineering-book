#!/usr/bin/env bash
# Lab check: the attacks MUST get attacker code installed by vulnerable/ and MUST NOT by patched/.
# The patched resolver must still install the legitimate dependency set (functional check), and the
# committed lockfile must match the clean registries (so the check isn't passing by accident).
set -u
cd "$(dirname "$0")"
export PYTHONDONTWRITEBYTECODE=1
fail=0

echo "== lockfile is consistent with the clean registries"
tmp=$(mktemp -d); cp -r patched/project "$tmp/"
python3 patched/resolver.py --lock "$tmp/project" registries >/dev/null
if diff -q "$tmp/project/package-lock.json" patched/project/package-lock.json >/dev/null; then echo "ok"
else echo "FAIL: patched/project/package-lock.json is stale (regenerate with --lock and review the diff)"; fail=1; fi
rm -rf "$tmp"

echo "== exploit vs vulnerable"
out=$(python3 exploit/exploit.py vulnerable 2>&1); rc=$?; echo "$out"
if [ $rc -eq 0 ] && grep -q "EXPLOIT SUCCEEDED" <<<"$out" && grep -q "acme-billing-utils@1.99.0 from public" <<<"$out"; then
  echo "ok: vulnerable resolver picked the attacker's public package"
else echo "FAIL: exploit should succeed vs vulnerable (incl. dependency confusion)"; fail=1; fi

echo "== exploit vs patched"
out=$(python3 exploit/exploit.py patched 2>&1); rc=$?; echo "$out"
if [ $rc -eq 1 ] && grep -q "EXPLOIT FAILED" <<<"$out"; then echo "ok: patched resolver refused every attack"
else echo "FAIL: exploit should fail vs patched"; fail=1; fi

echo "== functional check vs patched"
python3 exploit/exploit.py patched --legit || { echo "FAIL: functional"; fail=1; }

if [ $fail -eq 0 ]; then echo "PASS: dependency confusion works on vulnerable, blocked on patched"; exit 0; fi
echo "FAIL"; exit 1
