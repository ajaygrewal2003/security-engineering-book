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
python3 vulnerable/provider.py 22251 & A=$!
python3 vulnerable/gateway.py 22250 http://127.0.0.1:22251 & B=$!
python3 patched/provider.py 22253 & C=$!
python3 patched/gateway.py 22252 http://127.0.0.1:22253 & D=$!
trap 'kill $A $B $C $D 2>/dev/null' EXIT
for p in 22250 22251 22252 22253; do for i in $(seq 1 50); do
  python3 -c "import socket; socket.create_connection(('127.0.0.1',$p),0.2)" 2>/dev/null && break; sleep 0.1; done; done
expect SUCCEEDED python3 exploit/exploit.py http://127.0.0.1:22250 http://127.0.0.1:22251 || { echo "TEST FAIL: exploit did not work on vulnerable"; exit 1; }
expect FAILED python3 exploit/exploit.py http://127.0.0.1:22252 http://127.0.0.1:22253 || { echo "TEST FAIL: exploit still works on patched (or crashed)"; exit 1; }
python3 -c "import json,urllib.request; e=json.load(urllib.request.urlopen('http://127.0.0.1:22252/events')); print('gateway events:', len(e), sorted({x['type'] for x in e}))"
echo "TEST PASS"
