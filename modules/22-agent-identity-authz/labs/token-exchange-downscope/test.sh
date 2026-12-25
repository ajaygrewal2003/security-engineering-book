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
VPORT=22220; PPORT=22221
python3 vulnerable/server.py $VPORT & P1=$!
python3 patched/server.py $PPORT & P2=$!
trap 'kill $P1 $P2 2>/dev/null' EXIT
for p in $VPORT $PPORT; do for i in $(seq 1 50); do
  python3 -c "import socket; socket.create_connection(('127.0.0.1',$p),0.2)" 2>/dev/null && break; sleep 0.1; done; done
expect SUCCEEDED python3 exploit/exploit.py vulnerable http://127.0.0.1:$VPORT || { echo "TEST FAIL: exploit did not work on vulnerable"; exit 1; }
expect FAILED python3 exploit/exploit.py patched http://127.0.0.1:$PPORT || { echo "TEST FAIL: exploit still works on patched (or crashed)"; exit 1; }
# RFC 6750: an expired token is 401 invalid_token (not 403, which means "valid token, not allowed")
python3 - "$PPORT" <<'EOF' || { echo "TEST FAIL: patched RS must answer an expired token with 401 invalid_token"; exit 1; }
import sys, time, urllib.error, urllib.request
sys.path.insert(0, "patched")
import tokens
t = tokens.mint({"iss": "idp", "sub": "alice", "aud": "docs-api", "scope": "docs:read", "exp": int(time.time()) - 60})
try:
    urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{sys.argv[1]}/api/docs",
                                                  headers={"Authorization": "Bearer " + t}))
    sys.exit(1)
except urllib.error.HTTPError as e:
    www = e.headers.get("WWW-Authenticate", "")
    print("expired token ->", e.code, www)
    sys.exit(0 if e.code == 401 and 'error="invalid_token"' in www else 1)
EOF
echo "TEST PASS"
