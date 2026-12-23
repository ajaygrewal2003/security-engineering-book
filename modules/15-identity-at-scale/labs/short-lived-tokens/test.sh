#!/usr/bin/env bash
# Pass = exploit gets data from the vulnerable (static key) setup and nothing from the patched
# (short-lived, signed, audience-bound tokens) setup - even though the old key is still in git history.
set -u
cd "$(dirname "$0")"
T=$(mktemp -d); pids=()
cleanup() { for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT
rand() { python3 -c "import secrets,sys;print(secrets.token_hex(int(sys.argv[1])))" "$1"; }
wait_port() { for _ in $(seq 1 50); do
  python3 -c "import socket,sys;s=socket.socket();sys.exit(s.connect_ex(('127.0.0.1',$1)))" && return 0; sleep 0.1; done; return 1; }
stop_all() { for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; pids=(); }

TS=20150; BILL=20151; REP=20152
OLD_KEY="sk_live_$(python3 -c 'import secrets;print(secrets.token_urlsafe(24).replace("-","x").replace("_","y"))')"
bash vulnerable/seed_repo.sh "$T/repo" "$OLD_KEY" >/dev/null
fail=0

echo "== vulnerable: one static key everywhere"
export API_KEY="$OLD_KEY"
python3 vulnerable/api_server.py $BILL billing-api & pids+=($!)
python3 vulnerable/api_server.py $REP reports-api & pids+=($!)
wait_port $BILL && wait_port $REP || { echo "servers failed"; exit 1; }
python3 vulnerable/client.py - http://127.0.0.1:$REP "$T/vuln.log" >/dev/null
python3 exploit/replay.py --repo "$T/repo" --log "$T/vuln.log" \
  --billing http://127.0.0.1:$BILL --reports http://127.0.0.1:$REP --wait 3 || { echo "FAIL: should succeed"; fail=1; }
stop_all; unset API_KEY

echo "== patched: short-lived signed audience-bound tokens; static key revoked"
export SIGNING_KEY=$(rand 32) SIGNING_KID=k1 CLIENT_SECRET_REPORTS_UI=$(rand 16) TOKEN_TTL=1
python3 patched/token_service.py $TS & pids+=($!)
python3 patched/api_server.py $BILL billing-api & pids+=($!)
python3 patched/api_server.py $REP reports-api & pids+=($!)
wait_port $TS && wait_port $BILL && wait_port $REP || { echo "servers failed"; exit 1; }
python3 patched/client.py http://127.0.0.1:$TS http://127.0.0.1:$REP "$T/patched.log" \
  || { echo "FAIL: legit client must still work"; fail=1; }
python3 exploit/replay.py --repo "$T/repo" --log "$T/patched.log" \
  --billing http://127.0.0.1:$BILL --reports http://127.0.0.1:$REP --wait 7 && { echo "FAIL: should fail"; fail=1; }
stop_all

echo "== patched: signing-key rotation k1 -> k2 by config only (VERIFY_KEYS / SIGNING_KEY)"
K1=$SIGNING_KEY; K2=$(rand 32); export TOKEN_TTL=60
# token from the log -> GET /data at reports-api; prints "<status> <body>"
replay() { python3 - "$1" "$(sed -n "s/.*Bearer \([^']*\)'.*/\1/p" "$2" | head -1)" <<'PY'
import sys, urllib.request, urllib.error
req = urllib.request.Request(sys.argv[1] + "/data", headers={"Authorization": "Bearer " + sys.argv[2]})
try:
    with urllib.request.urlopen(req, timeout=5) as r: print(r.status, r.read().decode())
except urllib.error.HTTPError as e: print(e.code, e.read().decode())
PY
}
# phase 1: issuer signs with k1; the API is reconfigured to accept k1 AND k2
SIGNING_KEY=$K1 SIGNING_KID=k1 python3 patched/token_service.py $TS & ts=$!; pids+=($ts)
VERIFY_KEYS="k1:$K1,k2:$K2" python3 patched/api_server.py $REP reports-api & api=$!; pids+=($api)
wait_port $TS && wait_port $REP || { echo "servers failed"; exit 1; }
python3 patched/client.py http://127.0.0.1:$TS http://127.0.0.1:$REP "$T/k1.log" >/dev/null || { echo "FAIL: phase 1 client"; fail=1; }
# phase 2: issuer switched to k2; the k1 token issued in phase 1 is still in flight
kill $ts; wait $ts 2>/dev/null
SIGNING_KEY=$K2 SIGNING_KID=k2 python3 patched/token_service.py $TS & ts=$!; pids+=($ts)
wait_port $TS || { echo "token service failed"; exit 1; }
python3 patched/client.py http://127.0.0.1:$TS http://127.0.0.1:$REP "$T/k2.log" >/dev/null || { echo "FAIL: phase 2 client (k2)"; fail=1; }
r=$(replay http://127.0.0.1:$REP "$T/k1.log"); echo "    phase 2, in-flight k1 token: $r"
[[ $r == 200* ]] || { echo "FAIL: in-flight k1 token must still verify during rotation"; fail=1; }
# phase 3 (after max TTL + skew in real life): drop k1 from the API
kill $api; wait $api 2>/dev/null
VERIFY_KEYS="k2:$K2" python3 patched/api_server.py $REP reports-api & api=$!; pids+=($api)
wait_port $REP || { echo "api failed"; exit 1; }
python3 patched/client.py http://127.0.0.1:$TS http://127.0.0.1:$REP "$T/k2.log" >/dev/null || { echo "FAIL: phase 3 client (k2)"; fail=1; }
r=$(replay http://127.0.0.1:$REP "$T/k1.log"); echo "    phase 3, k1 retired, k1 token: $r"
[[ $r == 401*"unknown kid"* ]] || { echo "FAIL: k1 token must be rejected once k1 is retired"; fail=1; }
echo "    k2 tokens verified in phases 2 and 3: legit client never failed"
stop_all
[ $fail -eq 0 ] && echo "PASS" || echo "FAIL"
exit $fail
