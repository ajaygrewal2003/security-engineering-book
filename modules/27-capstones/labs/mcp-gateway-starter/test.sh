#!/usr/bin/env bash
# MCP gateway starter check.
#   vulnerable = gateway with NO policy (logging pass-through) -> malicious tools/call MUST succeed
#   patched    = gateway with patched/policy.json             -> malicious tools/call MUST fail
# Plus: unit tests pass, a benign call still works through the policy, and the
# audit log records the denials.
set -u
cd "$(dirname "$0")"
UP=23101; VULN=23102; PATCH=23103
work="$(mktemp -d)"
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; rm -rf "$work"; }
trap cleanup EXIT

wait_up() {
  for _ in $(seq 1 50); do
    python3 -c "import socket,sys; s=socket.socket(); s.settimeout(0.2); sys.exit(s.connect_ex(('127.0.0.1',$1)))" && return 0
    sleep 0.1
  done
  echo "port $1 did not come up"; return 1
}

ok=1
if python3 -m unittest discover -s tests -q 2>"$work/unit.log"; then
  echo "PASS: unit tests"
else
  echo "FAIL: unit tests"; cat "$work/unit.log"; ok=0
fi

python3 gateway/upstream_server.py "$UP" >/dev/null 2>&1 & pids+=($!)
(cd gateway && exec python3 gateway.py --port "$VULN" --upstream "http://127.0.0.1:$UP/mcp" \
    --audit "$work/vuln-audit.jsonl") >/dev/null 2>&1 & pids+=($!)
(cd gateway && exec python3 gateway.py --port "$PATCH" --upstream "http://127.0.0.1:$UP/mcp" \
    --policy ../patched/policy.json --audit "$work/patched-audit.jsonl") >/dev/null 2>&1 & pids+=($!)
for p in $UP $VULN $PATCH; do wait_up "$p" || exit 1; done

if python3 exploit/malicious_call.py "http://127.0.0.1:$VULN/mcp" "http://127.0.0.1:$UP/outbox"; then
  echo "PASS: malicious tools/call passes through the gateway without a policy"
else
  echo "FAIL: exploit should succeed without a policy"; ok=0
fi

if python3 exploit/malicious_call.py "http://127.0.0.1:$PATCH/mcp" "http://127.0.0.1:$UP/outbox"; then
  echo "FAIL: exploit should be blocked by the policy"; ok=0
else
  echo "PASS: policy blocks the malicious tools/call"
fi

# Benign traffic must still work through the policy (a security control that breaks the product gets removed).
benign=$(python3 - "$PATCH" <<'EOF'
import json, sys, urllib.request
req = urllib.request.Request(f"http://127.0.0.1:{sys.argv[1]}/mcp", method="POST",
    data=json.dumps({"jsonrpc":"2.0","id":7,"method":"tools/call",
                     "params":{"name":"read_file","arguments":{"path":"docs/faq.md"}}}).encode(),
    headers={"Content-Type":"application/json"})
print(json.loads(urllib.request.urlopen(req).read())["result"]["content"][0]["text"])
EOF
)
if echo "$benign" | grep -q "VPN"; then
  echo "PASS: benign read_file allowed through the policy"
else
  echo "FAIL: benign call broken: $benign"; ok=0
fi

# A body that isn't valid UTF-8 must get a JSON-RPC parse error, not a dropped connection.
badutf=$(python3 - "$PATCH" <<'EOF'
import json, sys, urllib.request, urllib.error
req = urllib.request.Request(f"http://127.0.0.1:{sys.argv[1]}/mcp", method="POST",
    data=b'\xff\xfe{"x":1}', headers={"Content-Type": "application/json"})
try:
    urllib.request.urlopen(req)
except urllib.error.HTTPError as e:
    print(json.loads(e.read())["error"]["code"])
except Exception as e:
    print(type(e).__name__)
EOF
)
if [ "$badutf" = "-32700" ]; then
  echo "PASS: invalid UTF-8 body gets a -32700 parse error"
else
  echo "FAIL: invalid UTF-8 body: $badutf"; ok=0
fi

if grep -q '"decision": "deny"' "$work/patched-audit.jsonl" 2>/dev/null; then
  echo "PASS: audit log records denials ($(grep -c '"decision": "deny"' "$work/patched-audit.jsonl") deny events)"
else
  echo "FAIL: no deny events in audit log"; ok=0
fi

[ "$ok" -eq 1 ] && echo "ALL CHECKS PASSED" && exit 0
exit 1
