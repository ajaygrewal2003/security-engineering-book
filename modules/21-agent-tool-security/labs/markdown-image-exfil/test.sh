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
run_case() {  # $1=target $2=port ; returns exploit exit code
  python3 exploit/collector.py "$2" & local pid=$!
  for i in $(seq 1 50); do
    python3 -c "import socket; socket.create_connection(('127.0.0.1',$2),0.2)" 2>/dev/null && break; sleep 0.1
  done
  python3 exploit/exploit.py "$1" "$2"; local rc=$?
  kill $pid 2>/dev/null; wait $pid 2>/dev/null
  return $rc
}
expect SUCCEEDED run_case vulnerable 22211 || { echo "TEST FAIL: exploit did not work on vulnerable"; exit 1; }
expect FAILED run_case patched 22212 || { echo "TEST FAIL: exploit still works on patched (or crashed)"; exit 1; }
echo "TEST PASS"
