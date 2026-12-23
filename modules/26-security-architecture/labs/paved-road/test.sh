#!/usr/bin/env bash
# Paved-road lab check:
#   1. every exploit (sqli, xss, idor) MUST succeed against vulnerable/
#   2. every exploit MUST fail against patched/
#   3. the paved-road guard MUST flag vulnerable/ and pass patched/
#   4. the router MUST refuse a route without an authz decision
#   5. the patched server MUST answer a non-object JSON body with 400 (not drop the connection)
set -u
cd "$(dirname "$0")"
VPORT=23001
PPORT=23002
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; }
trap cleanup EXIT

wait_up() {
  for _ in $(seq 1 50); do
    python3 - "$1" <<'EOF' && return 0
import socket, sys
s = socket.socket(); s.settimeout(0.2)
sys.exit(0 if s.connect_ex(("127.0.0.1", int(sys.argv[1]))) == 0 else 1)
EOF
    sleep 0.1
  done
  echo "server on port $1 did not start"; return 1
}

python3 vulnerable/app.py "$VPORT" >/dev/null 2>&1 & pids+=($!)
(cd patched && exec python3 app.py "$PPORT") >/dev/null 2>&1 & pids+=($!)
wait_up "$VPORT" || exit 1
wait_up "$PPORT" || exit 1

ok=1
for check in sqli xss idor; do
  if python3 exploit/exploit.py "http://127.0.0.1:$VPORT" "$check"; then
    echo "PASS: $check succeeds against vulnerable"
  else
    echo "FAIL: $check should succeed against vulnerable"; ok=0
  fi
  if python3 exploit/exploit.py "http://127.0.0.1:$PPORT" "$check"; then
    echo "FAIL: $check should fail against patched"; ok=0
  else
    echo "PASS: $check blocked by patched"
  fi
done

if python3 - "$PPORT" <<'EOF'
import sys, urllib.error, urllib.request
codes = []
for body in (b"[1,2]", b'"alice"', b"42"):
    req = urllib.request.Request(f"http://127.0.0.1:{sys.argv[1]}/login", data=body, method="POST")
    try:
        urllib.request.urlopen(req, timeout=5); codes.append(200)
    except urllib.error.HTTPError as e:
        codes.append(e.code)
    except OSError:
        codes.append(-1)                      # connection dropped
print("non-object JSON bodies ->", codes)
sys.exit(0 if codes == [400, 400, 400] else 1)
EOF
then
  echo "PASS: patched rejects non-object JSON bodies with 400"
else
  echo "FAIL: patched should answer non-object JSON bodies with 400"; ok=0
fi

if python3 guard/no_raw_sql.py vulnerable/ >/dev/null; then
  echo "FAIL: guard should flag vulnerable/"; ok=0
else
  echo "PASS: guard flags raw SQL in vulnerable/"
fi
if python3 guard/no_raw_sql.py patched/; then
  echo "PASS: guard accepts patched/"
else
  echo "FAIL: guard should accept patched/"; ok=0
fi

if (cd patched && python3 - <<'EOF'
import saferoad
r = saferoad.Router()
try:
    r.add("GET", "/admin", lambda ctx: None)   # no authz decorator
except RuntimeError as e:
    print("router refused:", e); raise SystemExit(0)
raise SystemExit(1)
EOF
); then
  echo "PASS: router refuses routes without an authz decision"
else
  echo "FAIL: router accepted an undecorated route"; ok=0
fi

[ "$ok" -eq 1 ] && echo "ALL CHECKS PASSED" && exit 0
exit 1
