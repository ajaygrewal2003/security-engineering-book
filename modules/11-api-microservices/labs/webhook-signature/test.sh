#!/usr/bin/env bash
# Lab 11.2 check. For EACH attack (forge, replay, stale) the exploit MUST succeed against
# vulnerable/ and MUST fail against patched/; the patched receiver must still accept genuine
# deliveries, including during key rotation (exploit.py --legit).
# An exploit run only counts if it printed a verdict: a crash is neither success nor failure.
set -u
cd "$(dirname "$0")"
PORT=19202

wait_port() {
  for _ in $(seq 1 80); do
    python3 -c "import socket,sys; s=socket.socket(); s.settimeout(0.2); sys.exit(s.connect_ex(('127.0.0.1',$1)))" && return 0
    sleep 0.1
  done
  return 1
}

run_against() {  # $1 = vulnerable|patched ; $2 = mode or --legit. Fresh server per run.
  local impl=$1 mode=$2
  local log; log=$(mktemp)
  python3 "$impl/server.py" "$PORT" >"$log" 2>&1 &
  local pid=$!
  if ! wait_port "$PORT"; then echo "server did not start"; cat "$log"; kill $pid 2>/dev/null; rm -f "$log"; return 2; fi
  local out; out=$(python3 exploit/exploit.py "$PORT" "$mode" 2>&1)
  local rc=$?
  echo "$out" | sed 's/^/   /'
  kill $pid 2>/dev/null; wait $pid 2>/dev/null
  rm -f "$log"
  if [ "$mode" = --legit ]; then
    if [ $rc -eq 0 ] && ! grep -q "LEGIT OK" <<<"$out"; then return 3; fi
  else
    if [ $rc -eq 0 ] && ! grep -q "EXPLOIT SUCCEEDED" <<<"$out"; then return 3; fi
    if [ $rc -eq 1 ] && ! grep -q "EXPLOIT FAILED" <<<"$out"; then return 3; fi
  fi
  return $rc
}

ok=1
for mode in forge replay stale; do
  echo "== $mode vs vulnerable =="; run_against vulnerable $mode; v=$?
  echo "== $mode vs patched ==";    run_against patched $mode;    p=$?
  if [ $v -eq 0 ] && [ $p -eq 1 ]; then echo "-- $mode: ok"
  else echo "-- $mode: FAIL vulnerable=$v (want 0) patched=$p (want 1)"; ok=0; fi
done
echo "== functional check vs patched =="; run_against patched --legit; l=$?
[ $l -eq 0 ] || { echo "-- functional: FAIL ($l)"; ok=0; }

if [ $ok -eq 1 ]; then echo "PASS: forge, replay and stale replay succeed on vulnerable, fail on patched"; exit 0; fi
echo "FAIL"; exit 1
