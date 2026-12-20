#!/usr/bin/env bash
# Lab 02.2: poisoning must work against vulnerable/resolver.py and fail against patched/.
set -u
cd "$(dirname "$0")"
PY=${PYTHON:-python3}

# Four free UDP ports in 18300-18399: resolver, upstream, fixed src port, attacker NS.
read -r RES UP SRC ATK < <($PY - <<'EOF'
import socket
got = []
for p in range(18301, 18400):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(("127.0.0.1", p)); got.append(p)
    except OSError:
        pass
    finally:
        s.close()
    if len(got) == 4: break
print(*got)
EOF
)
[ -n "${ATK:-}" ] || { echo "no free ports"; exit 1; }
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; }
trap cleanup EXIT

$PY common/upstream.py --port "$UP" --delay 0.3 >/dev/null 2>&1 & PIDS+=($!)

run() {
  $PY "$1/resolver.py" --port "$RES" --upstream "$UP" --src-port "$SRC" \
      --delegate "attacker.test=$ATK" > "/tmp/resolver-$$.log" 2>&1 & local pid=$!
  sleep 0.5
  # sanity: legit resolution works before the attack
  $PY - "$RES" <<'EOF' || { echo "resolver not answering"; kill $pid; return 2; }
import sys, socket, os
sys.path.insert(0, "common"); import dnsmsg
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(3)
c.sendto(dnsmsg.query(1, "mail.bank.test"), ("127.0.0.1", int(sys.argv[1])))
r = dnsmsg.parse(c.recvfrom(512)[0]); assert r["answers"][0][1] == "93.184.216.35", r
EOF
  $PY exploit/poison.py --resolver "$RES" --attacker-ns "$ATK"; local rc=$?
  sed 's/^/      resolver| /' "/tmp/resolver-$$.log" | tail -8
  kill $pid; wait $pid 2>/dev/null; rm -f "/tmp/resolver-$$.log"
  return $rc
}

echo "== vulnerable =="; run vulnerable; v=$?
echo "== patched ==";    run patched;    p=$?
if [ $v -eq 0 ] && [ $p -eq 1 ]; then echo "PASS"; exit 0; fi
echo "FAIL (vulnerable rc=$v, patched rc=$p)"; exit 1
