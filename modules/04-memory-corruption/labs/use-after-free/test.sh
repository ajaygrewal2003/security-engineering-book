#!/usr/bin/env bash
# Lab 04.3: the UAF-to-call-win exploit works on the vulnerable build and fails on patched.
set -u
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
B=$(mktemp -d); trap 'rm -rf "$B"' EXIT
gcc -O0 -g -no-pie -fno-stack-protector -o "$B/uaf-vuln" vulnerable/uaf.c || exit 1
gcc -O2 -g -fPIE -pie -fstack-protector-strong -D_FORTIFY_SOURCE=2 -o "$B/uaf-patched" patched/uaf.c || exit 1

echo "== vulnerable =="; setarch "$(uname -m)" -R $PY exploit/exploit.py "$B/uaf-vuln"; v=$?
echo "== patched =="
out=$(setarch "$(uname -m)" -R $PY exploit/exploit.py "$B/uaf-patched" 2>&1); p=$?
echo "$out" | sed 's/^/  /'
echo "$out" | grep -q "EXPLOIT FAILED" && pfail=0 || pfail=1

# Optional: ASan build detects the bug at runtime (informational).
if gcc -O1 -g -fsanitize=address -o "$B/uaf-asan" vulnerable/uaf.c 2>/dev/null; then
  printf 'new\nfree\ngreet\n' | "$B/uaf-asan" >/dev/null 2>"$B/asan.txt" || true
  grep -q 'heap-use-after-free' "$B/asan.txt" && echo "  (info) ASan flags the UAF in the vulnerable code"
fi

if [ $v -eq 0 ] && [ $pfail -eq 0 ]; then echo "PASS"; exit 0; fi
echo "FAIL (vulnerable rc=$v, patched rc=$p)"; exit 1
