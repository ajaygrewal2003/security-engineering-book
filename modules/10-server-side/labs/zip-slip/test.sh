#!/usr/bin/env bash
# Lab check: a malicious archive MUST escape the destination with vulnerable/extract.py
# and MUST NOT with patched/extract.py; a normal archive must still extract with patched/.
set -u
cd "$(dirname "$0")"
run() { local out; out=$(python3 exploit/exploit.py "$@" 2>&1); local rc=$?; echo "$out"
        if [ $# -eq 1 ] && [ $rc -eq 1 ] && ! grep -q "EXPLOIT FAILED" <<<"$out"; then return 3; fi; return $rc; }
echo "== exploit vs vulnerable =="; run vulnerable; v=$?
echo "== exploit vs patched ==";    run patched;    p=$?
echo "== functional check vs patched =="; run patched --legit; l=$?
if [ $v -eq 0 ] && [ $p -eq 1 ] && [ $l -eq 0 ]; then echo "PASS"; exit 0; fi
echo "FAIL: vulnerable=$v (want 0) patched=$p (want 1) functional=$l (want 0)"; exit 1
