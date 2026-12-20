#!/usr/bin/env bash
# Lab 18b check: stuffing MUST succeed vs vulnerable/ and MUST fail vs patched/.
# The patched server must also still let a fresh strong-password user log in.
set -u
cd "$(dirname "$0")"
PORT=${PORT:-21020}
PY=python3

wait_port() {
  for _ in $(seq 1 80); do
    python3 -c "import socket,sys; s=socket.socket(); s.settimeout(0.2); sys.exit(s.connect_ex(('127.0.0.1',$1)))" && return 0
    sleep 0.1
  done
  return 1
}

run_against() {  # $1 = impl ; rest -> exploit args
  local impl=$1; shift
  $PY "$impl/server.py" "$PORT" >"/tmp/lab18b-$$-$impl.log" 2>&1 &
  local pid=$!
  if ! wait_port "$PORT"; then echo "server did not start"; cat "/tmp/lab18b-$$-$impl.log"; kill $pid 2>/dev/null; return 2; fi
  $PY exploit/exploit.py "$PORT" "$@"
  local rc=$?
  kill $pid 2>/dev/null; wait $pid 2>/dev/null
  rm -f "/tmp/lab18b-$$-$impl.log"
  return $rc
}

echo "== stuffing vs vulnerable =="; run_against vulnerable; v=$?
echo "== stuffing vs patched ==";    run_against patched;    p=$?
echo "== functional check vs patched (real user) =="; run_against patched --legit; l=$?

if [ $v -eq 0 ] && [ $p -eq 1 ] && [ $l -eq 0 ]; then
  echo "PASS: stuffing succeeds on vulnerable, is blocked on patched, real login still works"
  exit 0
fi
echo "FAIL: vulnerable=$v (want 0) patched=$p (want 1) functional=$l (want 0)"
exit 1
