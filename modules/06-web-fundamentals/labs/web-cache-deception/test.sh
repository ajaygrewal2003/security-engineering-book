#!/usr/bin/env bash
# Lab check: cache deception MUST work against vulnerable/ (app+proxy) and MUST fail
# against patched/ (app+proxy). Static assets must still be cached by the patched proxy.
set -u
cd "$(dirname "$0")"
APP=19062
PROXY=19063
PY=python3

wait_port() {
  for _ in $(seq 1 50); do
    $PY -c "import socket,sys; s=socket.socket(); s.settimeout(0.2); sys.exit(s.connect_ex(('127.0.0.1',$1)))" && return 0
    sleep 0.1
  done
  return 1
}

run_against() {
  local impl=$1; shift
  $PY "$impl/app.py" "$APP" >/dev/null 2>&1 & local a=$!
  $PY "$impl/proxy.py" "$PROXY" "$APP" >/dev/null 2>&1 & local p=$!
  if ! wait_port $APP || ! wait_port $PROXY; then echo "servers did not start"; kill $a $p 2>/dev/null; return 2; fi
  $PY exploit/exploit.py "$PROXY" "$@"; local rc=$?
  kill $a $p 2>/dev/null; wait $a $p 2>/dev/null
  return $rc
}

echo "== exploit vs vulnerable =="; run_against vulnerable; v=$?
echo "== exploit vs patched ==";    run_against patched;    p=$?
echo "== static caching vs patched =="; run_against patched --legit; l=$?

if [ $v -eq 0 ] && [ $p -eq 1 ] && [ $l -eq 0 ]; then
  echo "PASS"; exit 0
fi
echo "FAIL: vulnerable=$v (want 0) patched=$p (want 1) legit=$l (want 0)"
exit 1
