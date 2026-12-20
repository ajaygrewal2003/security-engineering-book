#!/usr/bin/env bash
# Lab 05.3: length-extension forges an admin tag against the secret-prefix MAC, and fails
# against HMAC. Pure stdlib (no venv needed).
set -u
cd "$(dirname "$0")"
PY=${PYTHON:-python3}

# sanity: our SHA-256 matches hashlib
$PY - <<'PYEOF' || { echo "sha256 self-test failed"; exit 1; }
import sys, hashlib; sys.path.insert(0,"common"); import sha256
for m in [b"", b"abc", b"a"*56, bytes(range(130))]:
    assert sha256.sha256(m)==hashlib.sha256(m).digest()
print("  sha256 ok")
PYEOF

echo "== vulnerable =="; $PY exploit/attack.py vulnerable 32; v=$?
echo "== patched =="
out=$($PY exploit/attack.py patched 32 2>&1); p=$?
echo "$out" | sed 's/^/  /'
echo "$out" | grep -q "EXPLOIT FAILED" && pfail=0 || pfail=1
if [ $v -eq 0 ] && [ $pfail -eq 0 ]; then echo "PASS"; exit 0; fi
echo "FAIL (vulnerable rc=$v, patched rc=$p)"; exit 1
