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
python3 vulnerable/servers.py 22222 22223 & P1=$!
python3 patched/servers.py 22224 22225 & P2=$!
trap 'kill $P1 $P2 2>/dev/null' EXIT
for p in 22222 22223 22224 22225; do for i in $(seq 1 50); do
  python3 -c "import socket; socket.create_connection(('127.0.0.1',$p),0.2)" 2>/dev/null && break; sleep 0.1; done; done
expect SUCCEEDED python3 exploit/exploit.py http://127.0.0.1:22222 http://127.0.0.1:22223 || { echo "TEST FAIL: exploit did not work on vulnerable"; exit 1; }
expect FAILED python3 exploit/exploit.py http://127.0.0.1:22224 http://127.0.0.1:22225 || { echo "TEST FAIL: exploit still works on patched (or crashed)"; exit 1; }
echo "TEST PASS"
