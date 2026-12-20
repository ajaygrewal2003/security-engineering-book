#!/usr/bin/env bash
# Lab check: prototype pollution MUST escalate to admin on vulnerable/ and MUST NOT on patched/.
# Each run starts a fresh Node process (pollution lives for the life of the process).
set -u
cd "$(dirname "$0")"
PORT=19083
NODE="$(command -v node || true)"
[ -z "$NODE" ] && [ -x /opt/node22/bin/node ] && NODE=/opt/node22/bin/node
if [ -z "$NODE" ]; then echo "node not found (install Node 18+ or set PATH)"; exit 1; fi

wait_port() {
  for _ in $(seq 1 80); do
    python3 -c "import socket,sys; s=socket.socket(); s.settimeout(0.2); sys.exit(s.connect_ex(('127.0.0.1',$1)))" && return 0
    sleep 0.1
  done
  return 1
}

run_against() {
  local impl=$1; shift
  "$NODE" "$impl/server.js" "$PORT" >/dev/null 2>&1 &
  local pid=$!
  if ! wait_port "$PORT"; then echo "server did not start"; kill $pid 2>/dev/null; return 2; fi
  python3 exploit/exploit.py "$PORT" "$@"; local rc=$?
  kill $pid 2>/dev/null; wait $pid 2>/dev/null
  return $rc
}

echo "== unit: merge.js =="; "$NODE" exploit/unit_merge.js || exit 1
echo "== exploit vs vulnerable =="; run_against vulnerable; v=$?
echo "== exploit vs patched ==";    run_against patched;    p=$?
echo "== functional check vs patched =="; run_against patched --legit; l=$?
if [ $v -eq 0 ] && [ $p -eq 1 ] && [ $l -eq 0 ]; then echo "PASS"; exit 0; fi
echo "FAIL: vulnerable=$v (want 0) patched=$p (want 1) functional=$l (want 0)"
exit 1
