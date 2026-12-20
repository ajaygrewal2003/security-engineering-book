#!/usr/bin/env bash
# Lab 11.3 check: the boundary-burst exploit MUST succeed against vulnerable/ (fixed window)
# and MUST fail against EVERY patched algorithm; each patched algorithm must also pass the
# functional check (limit enforced, Retry-After set, recovers after the window).
# Servers run with --fake-clock; nothing sleeps except while waiting for the port to open.
# An exploit run only counts if it printed a verdict: a crash is neither success nor failure.
set -u
cd "$(dirname "$0")"
PORT=19203

wait_port() {
  for _ in $(seq 1 80); do
    python3 -c "import socket,sys; s=socket.socket(); s.settimeout(0.2); sys.exit(s.connect_ex(('127.0.0.1',$1)))" && return 0
    sleep 0.1
  done
  return 1
}

run_against() {  # $1 = vulnerable|patched ; $2 = algo ; $3 = optional --legit
  local impl=$1 algo=$2; shift 2
  local log; log=$(mktemp)
  python3 "$impl/server.py" "$PORT" --algo "$algo" --fake-clock >"$log" 2>&1 &
  local pid=$!
  if ! wait_port "$PORT"; then echo "server did not start"; cat "$log"; kill $pid 2>/dev/null; rm -f "$log"; return 2; fi
  local out; out=$(python3 exploit/exploit.py "$PORT" "$@" 2>&1)
  local rc=$?
  echo "$out" | sed 's/^/   /'
  kill $pid 2>/dev/null; wait $pid 2>/dev/null
  rm -f "$log"
  if [ $# -eq 0 ]; then
    if [ $rc -eq 0 ] && ! grep -q "EXPLOIT SUCCEEDED" <<<"$out"; then return 3; fi
    if [ $rc -eq 1 ] && ! grep -q "EXPLOIT FAILED" <<<"$out"; then return 3; fi
  else
    if [ $rc -eq 0 ] && ! grep -q "LEGIT OK" <<<"$out"; then return 3; fi
  fi
  return $rc
}

ok=1
echo "== exploit vs vulnerable (fixed-window) =="; run_against vulnerable fixed-window; v=$?
[ $v -eq 0 ] || { echo "-- vulnerable: FAIL ($v, want 0)"; ok=0; }
for algo in token-bucket sliding-log sliding-counter; do
  echo "== exploit vs patched ($algo) =="; run_against patched $algo; p=$?
  echo "== functional check vs patched ($algo) =="; run_against patched $algo --legit; l=$?
  if [ $p -ne 1 ] || [ $l -ne 0 ]; then echo "-- $algo: FAIL patched=$p (want 1) functional=$l (want 0)"; ok=0; fi
done

if [ $ok -eq 1 ]; then echo "PASS: boundary burst beats fixed window, fails against all patched limiters"; exit 0; fi
echo "FAIL"; exit 1
