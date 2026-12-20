#!/usr/bin/env bash
# Lab check: the exploit MUST succeed against vulnerable/ and MUST fail against patched/.
# The legitimate front-end origin must keep working against patched/.
set -u
cd "$(dirname "$0")"
PORT=19061
PY=python3

wait_port() {
  for _ in $(seq 1 50); do
    $PY -c "import socket,sys; s=socket.socket(); s.settimeout(0.2); sys.exit(s.connect_ex(('127.0.0.1',$1)))" && return 0
    sleep 0.1
  done
  return 1
}

run_against() {  # $1 = vulnerable|patched ; remaining args go to the exploit
  local impl=$1; shift
  $PY "$impl/server.py" "$PORT" >/dev/null 2>&1 &
  local pid=$!
  if ! wait_port "$PORT"; then echo "server did not start"; kill $pid 2>/dev/null; return 2; fi
  $PY exploit/exploit.py "$PORT" "$@"
  local rc=$?
  kill $pid 2>/dev/null; wait $pid 2>/dev/null
  return $rc
}

echo "== exploit vs vulnerable =="; run_against vulnerable; v=$?
echo "== exploit vs patched ==";    run_against patched;    p=$?
echo "== legit client vs patched =="; run_against patched --legit; l=$?

if [ $v -eq 0 ] && [ $p -eq 1 ] && [ $l -eq 0 ]; then
  echo "PASS: exploit works on vulnerable, blocked on patched, legit origin still works"
  exit 0
fi
echo "FAIL: vulnerable=$v (want 0) patched=$p (want 1) legit=$l (want 0)"
exit 1
