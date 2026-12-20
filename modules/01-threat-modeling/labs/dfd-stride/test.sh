#!/usr/bin/env bash
# Lab 01 dfd-stride: the tool must flag the known-bad design and pass the fixed one,
# and the attack-path "exploit" must reach sensitive data only in the bad design.
set -u
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
ok=1
pass() { echo "  ok   $*"; }
bad()  { echo "  FAIL $*"; ok=0; }

echo "[1] STRIDE report on vulnerable/dfd.json (CI gate --fail-on high)"
$PY exploit/stride_gen.py vulnerable/dfd.json --fail-on high >"$TMP/v.txt"; rc=$?
[ $rc -eq 2 ] && pass "gate fails on the bad design (rc=2)" || bad "expected rc=2, got $rc"

$PY exploit/stride_gen.py vulnerable/dfd.json --format json >"$TMP/v.json"
$PY - "$TMP/v.json" <<'EOF' && pass "f08 (unauthenticated edge->app queue) flagged as open HIGH Spoofing" || bad "f08 not flagged"
import json, sys
t = json.load(open(sys.argv[1]))
hit = [x for x in t if x["target"] == "f08" and x["category"] == "S"
       and not x["mitigated"] and x["boundary_crossing"] and x["severity"] == "HIGH"]
sys.exit(0 if hit else 1)
EOF
$PY - "$TMP/v.json" <<'EOF' && pass "summarizer flagged for indirect prompt injection (E)" || bad "LLM threat missing"
import json, sys
t = json.load(open(sys.argv[1]))
sys.exit(0 if any(x["target"] == "summarizer" and x["category"] == "E" and not x["mitigated"]
                  and "prompt injection" in x["title"] for x in t) else 1)
EOF

echo "[2] STRIDE report on patched/dfd.json"
$PY exploit/stride_gen.py patched/dfd.json --fail-on high >"$TMP/p.txt"; rc=$?
[ $rc -eq 0 ] && pass "gate passes on the fixed design" || { bad "fixed design still has open HIGH"; cat "$TMP/p.txt"; }

echo "[3] minimal boundary test (one flow, internet -> internal)"
mk() { cat >"$TMP/min.json" <<EOF
{"name":"min","zones":[{"id":"out","trust":0},{"id":"in","trust":5}],
 "elements":[{"id":"c","type":"external_entity","zone":"out"},
             {"id":"p","type":"process","zone":"in","controls":["authn","authz","input_validation","audit_log","rate_limiting","least_privilege"]}],
 "flows":[{"id":"x","from":"c","to":"p","authn":"$1","encrypted":true,"rate_limited":true}]}
EOF
}
mk none;  $PY exploit/stride_gen.py "$TMP/min.json" --fail-on high >/dev/null; [ $? -eq 2 ] && pass "authn=none flagged" || bad "authn=none not flagged"
mk mtls;  $PY exploit/stride_gen.py "$TMP/min.json" --fail-on high >/dev/null; [ $? -eq 0 ] && pass "authn=mtls not flagged" || bad "authn=mtls flagged"

echo "[4] attack-path exploit"
out=$($PY exploit/attack_path.py vulnerable/dfd.json); rc=$?
echo "$out" | sed 's/^/      /'
[ $rc -eq 0 ] && echo "$out" | grep -q "EXPLOIT SUCCEEDED" && pass "exploit succeeds vs vulnerable design" || bad "exploit should succeed vs vulnerable"
out=$($PY exploit/attack_path.py patched/dfd.json); rc=$?
echo "$out" | sed 's/^/      /'
[ $rc -eq 1 ] && echo "$out" | grep -q "EXPLOIT FAILED" && pass "exploit fails vs patched design" || bad "exploit should fail vs patched"

[ $ok -eq 1 ] && { echo "PASS"; exit 0; } || { echo "FAIL"; exit 1; }
