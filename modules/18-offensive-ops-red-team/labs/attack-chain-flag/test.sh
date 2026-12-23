#!/usr/bin/env bash
# Lab 18a check: the exploit MUST succeed vs vulnerable/ and MUST fail vs patched/.
# The patched server must also still serve the flag to a real authenticated admin.
set -u
cd "$(dirname "$0")"
PORT=${PORT:-21010}
PY=python3

wait_port() {
  for _ in $(seq 1 80); do
    python3 -c "import socket,sys; s=socket.socket(); s.settimeout(0.2); sys.exit(s.connect_ex(('127.0.0.1',$1)))" && return 0
    sleep 0.1
  done
  return 1
}

# Fail early with a clear message if a stale server is already holding the port,
# otherwise our server fails to bind and the exploit hits someone else's process.
if python3 -c "import socket,sys; s=socket.socket(); s.settimeout(0.2); sys.exit(s.connect_ex(('127.0.0.1',$PORT)))"; then
  echo "ERROR: port $PORT is already in use (a stale server from a previous run?)."
  echo "       Stop it first, e.g.:  fuser -k $PORT/tcp   (or  lsof -ti tcp:$PORT | xargs kill )"
  echo "       Or run on another port:  PORT=21099 bash test.sh"
  exit 3
fi

run_against() {  # $1 = vulnerable|patched ; rest -> exploit args
  local impl=$1; shift
  $PY "$impl/server.py" "$PORT" >"/tmp/lab18a-$$-$impl.log" 2>&1 &
  local pid=$!
  if ! wait_port "$PORT"; then echo "server did not start"; cat "/tmp/lab18a-$$-$impl.log"; kill $pid 2>/dev/null; return 2; fi
  $PY exploit/exploit.py "$PORT" "$@"
  local rc=$?
  kill $pid 2>/dev/null; wait $pid 2>/dev/null
  rm -f "/tmp/lab18a-$$-$impl.log"
  return $rc
}

echo "== exploit vs vulnerable =="; run_against vulnerable; v=$?
echo "== exploit vs patched ==";    run_against patched;    p=$?
echo "== functional check vs patched (legit admin) =="; run_against patched --legit; l=$?

if [ $v -eq 0 ] && [ $p -eq 1 ] && [ $l -eq 0 ]; then
  echo "PASS: chain works on vulnerable, is blocked on patched, legit admin still works"
  exit 0
fi
echo "FAIL: vulnerable=$v (want 0) patched=$p (want 1) functional=$l (want 0)"
exit 1
