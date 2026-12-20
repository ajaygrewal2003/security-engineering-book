#!/usr/bin/env bash
# Lab 02.1: the scanner must find and loot the debug console on vulnerable/,
# and find nothing to loot on patched/.
set -u
cd "$(dirname "$0")"
PY=${PYTHON:-python3}

# Pick a base port in 18200-18290 where base..base+9 are all free.
BASE=$($PY - <<'EOF'
import socket
for base in range(18200, 18291, 10):
    socks = []
    try:
        for p in range(base, base + 10):
            s = socket.socket(); s.bind(("127.0.0.1", p)); socks.append(s)
        print(base); break
    except OSError:
        pass
    finally:
        for s in socks: s.close()
EOF
)
[ -n "$BASE" ] || { echo "no free port block"; exit 1; }
END=$((BASE + 9))
PID=""
cleanup() { [ -n "$PID" ] && kill "$PID" 2>/dev/null; wait 2>/dev/null; }
trap cleanup EXIT

wait_port() { for _ in $(seq 50); do $PY -c "import socket,sys; socket.create_connection(('127.0.0.1',$1),0.2)" 2>/dev/null && return 0; sleep 0.1; done; return 1; }

run() {  # $1 = vulnerable|patched
  $PY "$1/services.py" --base "$BASE" >/dev/null 2>&1 & PID=$!
  wait_port "$BASE" || { echo "server did not start"; exit 1; }
  $PY exploit/scan.py 127.0.0.1 "$BASE-$END" --loot; rc=$?
  if [ "$(id -u)" = 0 ]; then $PY exploit/syn_scan.py 127.0.0.1 "$BASE-$END" || true; fi
  kill "$PID"; wait "$PID" 2>/dev/null; PID=""
  return $rc
}

echo "== vulnerable =="; run vulnerable; v=$?
echo "== patched ==";    run patched;    p=$?
if [ $v -eq 0 ] && [ $p -ne 0 ]; then echo "PASS"; exit 0; fi
echo "FAIL (vulnerable rc=$v, patched rc=$p)"; exit 1
