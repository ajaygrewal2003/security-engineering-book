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
[ $fail -eq 0 ] && echo "PASS" || echo "FAIL"
exit $fail
