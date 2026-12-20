#!/usr/bin/env bash
# Lab 04.2: the format-string leak works on the vulnerable build and fails on the patched.
set -u
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
B=$(mktemp -d); trap 'rm -rf "$B"' EXIT
gcc -O0 -g -no-pie -fno-stack-protector -o "$B/fmt-vuln" vulnerable/fmt.c 2>/dev/null || exit 1
gcc -O2 -g -no-pie -D_FORTIFY_SOURCE=2 -o "$B/fmt-patched" patched/fmt.c 2>/dev/null || exit 1

echo "== vulnerable =="; setarch "$(uname -m)" -R $PY exploit/exploit.py "$B/fmt-vuln"; v=$?
echo "== patched =="
out=$(setarch "$(uname -m)" -R $PY exploit/exploit.py "$B/fmt-patched" 2>&1); p=$?
echo "$out" | sed 's/^/  /'
echo "$out" | grep -q "EXPLOIT FAILED" && pfail=0 || pfail=1
# Also confirm the patched program echoes format specifiers literally.
echo '%6$s.AAAA' | "$B/fmt-patched" | grep -q '%6\$s' && echo "  ok: patched treats input literally" || { echo "  FAIL: patched still interprets"; pfail=1; }

if [ $v -eq 0 ] && [ $pfail -eq 0 ]; then echo "PASS"; exit 0; fi
echo "FAIL (vulnerable rc=$v, patched rc=$p)"; exit 1
