#!/usr/bin/env bash
# Four configurations. Exploit must SUCCEED only for vulnerable app + IMDSv1.
# Each patched layer must stop it on its own (defense in depth):
#   vuln app    + vuln IMDS (v1)          -> exploit succeeds
#   vuln app    + patched IMDS (v2, hop 1) -> fails (token required; PUT response dropped)
#   patched app + vuln IMDS (v1)          -> fails (egress filter)
#   patched app + patched IMDS            -> fails
set -u
cd "$(dirname "$0")"
IMDS_PORT=20131; APP_PORT=20132
pids=()
cleanup() { for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; }
trap cleanup EXIT

wait_port() { for _ in $(seq 1 50); do python3 - "$1" <<'PY' && return 0
import socket,sys
s=socket.socket(); s.settimeout(0.2)
sys.exit(0 if s.connect_ex(("127.0.0.1",int(sys.argv[1])))==0 else 1)
PY
sleep 0.1; done; return 1; }

run_case() {  # $1=app dir  $2=imds dir  $3=expect(succeed|fail)
  python3 "$2/imds_server.py" $IMDS_PORT 2>/dev/null & pids+=($!); local ip=$!
  python3 "$1/app.py" $APP_PORT 2>/dev/null & pids+=($!); local ap=$!
  wait_port $IMDS_PORT && wait_port $APP_PORT || { echo "servers did not start"; return 1; }
  echo "== app=$1 imds=$2 (expect exploit to $3)"
  python3 exploit/steal_creds.py "http://127.0.0.1:$APP_PORT" $IMDS_PORT; local rc=$?
  kill $ip $ap 2>/dev/null; wait $ip $ap 2>/dev/null
  if [ "$3" = succeed ]; then [ $rc -eq 0 ]; else [ $rc -ne 0 ]; fi
}
fail=0
run_case vulnerable vulnerable succeed || { echo "FAIL"; fail=1; }
run_case vulnerable patched   fail    || { echo "FAIL"; fail=1; }
run_case patched   vulnerable fail    || { echo "FAIL"; fail=1; }
run_case patched   patched    fail    || { echo "FAIL"; fail=1; }
[ $fail -eq 0 ] && echo "PASS" || echo "FAIL"
exit $fail
