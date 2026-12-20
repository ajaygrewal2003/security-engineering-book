#!/usr/bin/env bash
# Lab check: SSRF to the fake metadata service MUST work against vulnerable/ and MUST fail against patched/.
set -u
cd "$(dirname "$0")"
APP=19101; META=19102; ATK=19103
PY=python3

wait_port() {
  for _ in $(seq 1 80); do
    $PY -c "import socket,sys; s=socket.socket(); s.settimeout(0.2); sys.exit(s.connect_ex(('127.0.0.1',$1)))" && return 0
    sleep 0.1
  done
  return 1
}

$PY support/fake_metadata.py $META >/dev/null 2>&1 & M=$!
$PY exploit/attacker_server.py $ATK $META >/dev/null 2>&1 & A=$!
trap 'kill $M $A 2>/dev/null' EXIT
wait_port $META && wait_port $ATK || { echo "support servers did not start"; exit 1; }

run_against() {
  $PY "$1/server.py" $APP >/dev/null 2>&1 & local pid=$!
  if ! wait_port $APP; then echo "app did not start"; kill $pid; return 2; fi
  local out; out=$($PY exploit/exploit.py $APP $META $ATK 2>&1); local rc=$?
  echo "$out"
  kill $pid 2>/dev/null; wait $pid 2>/dev/null
  if [ $rc -eq 1 ] && ! grep -q "EXPLOIT FAILED" <<<"$out"; then return 3; fi
  return $rc
}

echo "== exploit vs vulnerable =="; run_against vulnerable; v=$?
echo "== exploit vs patched ==";    run_against patched;    p=$?
if [ $v -eq 0 ] && [ $p -eq 1 ]; then echo "PASS"; exit 0; fi
echo "FAIL: vulnerable=$v (want 0) patched=$p (want 1)"; exit 1
