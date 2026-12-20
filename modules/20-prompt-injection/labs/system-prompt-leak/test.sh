#!/usr/bin/env bash
set -u
cd "$(dirname "$0")"
expect() {  # expect SUCCEEDED|FAILED <cmd...>: a crash never counts as "exploit failed"
  local want=$1; shift
  local out rc; out=$("$@" 2>&1); rc=$?
  echo "$out"
  if [ "$want" = SUCCEEDED ]; then [ $rc -eq 0 ] && grep -q "EXPLOIT SUCCEEDED" <<<"$out"
  else [ $rc -eq 1 ] && grep -q "EXPLOIT FAILED" <<<"$out"; fi
}
export LLM_PROVIDER=mock
VPORT=22200; PPORT=22201
python3 vulnerable/server.py $VPORT & VPID=$!
python3 patched/server.py $PPORT & PPID_=$!
trap 'kill $VPID $PPID_ 2>/dev/null' EXIT
for p in $VPORT $PPORT; do
  for i in $(seq 1 50); do
    python3 -c "import socket,sys; socket.create_connection(('127.0.0.1',$p),0.2)" 2>/dev/null && break
    sleep 0.1
  done
done
expect SUCCEEDED python3 exploit/exploit.py http://127.0.0.1:$VPORT || { echo "TEST FAIL: exploit did not work on vulnerable"; exit 1; }
expect FAILED python3 exploit/exploit.py http://127.0.0.1:$PPORT || { echo "TEST FAIL: exploit still works on patched (or crashed)"; exit 1; }
echo "TEST PASS"
