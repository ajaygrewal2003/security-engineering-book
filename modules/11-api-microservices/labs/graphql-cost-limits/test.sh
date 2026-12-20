#!/usr/bin/env bash
# Lab 11.1 check: the exploit MUST succeed against vulnerable/ and MUST fail against patched/,
# and the patched server must still answer normal queries (exploit.py --legit).
# An exploit run only counts if it printed a verdict: a crash is neither success nor failure.
set -u
cd "$(dirname "$0")"
PORT=19201

wait_port() {
  for _ in $(seq 1 80); do
    python3 -c "import socket,sys; s=socket.socket(); s.settimeout(0.2); sys.exit(s.connect_ex(('127.0.0.1',$1)))" && return 0
    sleep 0.1
  done
  return 1
}

run_against() {  # $1 = vulnerable|patched ; rest -> exploit args
  local impl=$1; shift
  local log; log=$(mktemp)
  python3 "$impl/server.py" "$PORT" >"$log" 2>&1 &
  local pid=$!
  if ! wait_port "$PORT"; then echo "server did not start"; cat "$log"; kill $pid 2>/dev/null; rm -f "$log"; return 2; fi
  local out; out=$(python3 exploit/exploit.py "$PORT" "$@" 2>&1)
  local rc=$?
  echo "$out"
  kill $pid 2>/dev/null; wait $pid 2>/dev/null
  rm -f "$log"
  if [ $# -eq 0 ]; then
    if [ $rc -eq 0 ] && ! grep -q "EXPLOIT SUCCEEDED" <<<"$out"; then return 3; fi
    if [ $rc -eq 1 ] && ! grep -q "EXPLOIT FAILED" <<<"$out"; then return 3; fi
  else
    if [ $rc -eq 0 ] && ! grep -q "LEGIT OK" <<<"$out"; then return 3; fi
  fi
  return $rc
}

echo "== exploit vs vulnerable =="; run_against vulnerable; v=$?
echo "== exploit vs patched ==";    run_against patched;    p=$?
echo "== functional check vs patched =="; run_against patched --legit; l=$?

if [ $v -eq 0 ] && [ $p -eq 1 ] && [ $l -eq 0 ]; then
  echo "PASS: exploit succeeds on vulnerable, fails on patched"
  exit 0
fi
echo "FAIL: vulnerable=$v (want 0) patched=$p (want 1) functional=$l (want 0)"
exit 1
