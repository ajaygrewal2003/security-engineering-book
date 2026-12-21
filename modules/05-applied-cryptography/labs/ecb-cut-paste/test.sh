#!/usr/bin/env bash
# Lab 05.1: ECB cut-and-paste yields an admin token against vulnerable/, and the
# authenticated (AES-GCM) patched/ rejects the spliced token.
set -u
cd "$(dirname "$0")"
VENV=$(mktemp -d); trap 'rm -rf "$VENV"' EXIT
# Use the system python if it already has `cryptography` (e.g. the lab container);
# otherwise build a throwaway venv and install it from PyPI.
if python3 -c "import cryptography" 2>/dev/null; then
  PY=python3
else
  python3 -m venv "$VENV/v" >/dev/null 2>&1 || { echo "venv failed"; exit 1; }
  "$VENV/v/bin/pip" -q install -r common/requirements.txt >/dev/null 2>&1 || { echo "pip install failed (pypi unreachable?)"; exit 1; }
  PY="$VENV/v/bin/python"
fi

echo "== vulnerable =="; $PY exploit/attack.py vulnerable; v=$?
echo "== patched =="
out=$($PY exploit/attack.py patched 2>&1); p=$?
echo "$out" | sed 's/^/  /'
echo "$out" | grep -q "EXPLOIT FAILED" && pfail=0 || pfail=1
if [ $v -eq 0 ] && [ $pfail -eq 0 ]; then echo "PASS"; exit 0; fi
echo "FAIL (vulnerable rc=$v, patched rc=$p)"; exit 1
