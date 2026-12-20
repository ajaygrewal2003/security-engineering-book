#!/usr/bin/env bash
# Lab 04.1: the overflow exploit reaches win() on the vulnerable build and fails on the
# patched build. Deterministic (-no-pie fixes win()'s address).
set -u
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
B=$(mktemp -d); trap 'rm -rf "$B"' EXIT

# Vulnerable: canary off, PIE off. Run under setarch -R too for belt-and-suspenders
# determinism, though -no-pie already fixes win()'s address.
gcc -O0 -g -fno-stack-protector -no-pie -o "$B/vuln" vulnerable/vuln.c || exit 1
# Patched: all mitigations on.
gcc -O2 -g -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie \
    -Wl,-z,relro,-z,now -o "$B/patched" patched/vuln.c || exit 1

echo "== checksec-ish =="
for b in "$B/vuln" "$B/patched"; do
  echo "  $b:"
  readelf -lW "$b" 2>/dev/null | grep -q 'GNU_STACK.*RWE' && echo "    stack: EXEC" || echo "    stack: NX"
  readelf -hW "$b" | grep -q 'DYN' && echo "    type:  PIE" || echo "    type:  no-PIE"
  nm "$b" 2>/dev/null | grep -q __stack_chk_fail && echo "    canary: yes" || echo "    canary: no"
done

echo "== vulnerable =="; setarch "$(uname -m)" -R $PY exploit/exploit.py "$B/vuln"; v=$?
echo "== patched =="
out=$($PY exploit/exploit.py "$B/patched" 2>&1); p=$?
echo "$out" | sed 's/^/  /'
echo "$out" | grep -q "EXPLOIT FAILED" && pfail=0 || pfail=1

if [ $v -eq 0 ] && [ $p -ne 0 ] && [ $pfail -eq 0 ]; then echo "PASS"; exit 0; fi
echo "FAIL (vulnerable rc=$v, patched rc=$p)"; exit 1
