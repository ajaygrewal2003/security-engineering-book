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
python3 vulnerable/server.py 22240 & P1=$!
python3 patched/server.py 22241 & P2=$!
trap 'kill $P1 $P2 2>/dev/null' EXIT
for p in 22240 22241; do for i in $(seq 1 50); do
  python3 -c "import socket; socket.create_connection(('127.0.0.1',$p),0.2)" 2>/dev/null && break; sleep 0.1; done; done
expect SUCCEEDED python3 exploit/exploit.py vulnerable/server.py http://127.0.0.1:22240 || { echo "TEST FAIL: exploit did not work on vulnerable"; exit 1; }
expect FAILED python3 exploit/exploit.py patched/server.py http://127.0.0.1:22241 || { echo "TEST FAIL: exploit still works on patched (or crashed)"; exit 1; }
python3 -c "import json,urllib.request; a=json.load(urllib.request.urlopen('http://127.0.0.1:22241/alerts')); print('server alerts:', a)"
python3 exploit/check_quota_window.py || { echo "TEST FAIL: patched quota window"; exit 1; }
echo "TEST PASS"
