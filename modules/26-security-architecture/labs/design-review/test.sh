#!/usr/bin/env bash
# Design-review lab check.
#   "exploit" = an attacker who exploits a critical/high flaw the review missed.
#   vulnerable/findings.json (a checkbox review)  -> exploit MUST succeed
#   patched/findings.json    (reference review)   -> exploit MUST fail
# Also sanity-checks the matcher: a keyword-stuffed single finding must NOT pass.
# If you've written my-findings.json in this directory, it's scored too (info only).
set -u
cd "$(dirname "$0")"
ok=1

if python3 exploit/missed_flaw_attack.py vulnerable/findings.json; then
  echo "PASS: attacker finds unreviewed critical/high flaws in the checkbox review"
else
  echo "FAIL: exploit should succeed against vulnerable/findings.json"; ok=0
fi

if python3 exploit/missed_flaw_attack.py patched/findings.json; then
  echo "FAIL: exploit should fail against patched/findings.json"; ok=0
else
  echo "PASS: reference review leaves no critical/high flaw open"
fi

if python3 reference/check_findings.py patched/findings.json >/dev/null; then
  echo "PASS: reference review passes the self-check"
else
  echo "FAIL: reference review should pass the self-check"; ok=0
fi

# Anti-gaming: one finding that dumps every keyword should earn at most one flaw.
tmp="$(mktemp)"
python3 - "$tmp" <<'EOF'
import json, sys
words = ("cross-tenant ssrf hmac signature x-internal-request hs256 revocation root sandbox pii retention "
         "markdown exfiltration rate limit audit tamper kill switch poison just-in-time confused deputy "
         "account takeover indirect injection secrets manager mtls break-glass mfa")
json.dump({"findings": [{"title": "everything", "component": "agent-orchestrator", "description": words}]},
          open(sys.argv[1], "w"))
EOF
if python3 reference/check_findings.py "$tmp" >/dev/null; then
  echo "FAIL: keyword-stuffed finding should not pass"; ok=0
else
  echo "PASS: keyword stuffing does not game the checker"
fi
rm -f "$tmp"

if [ -f my-findings.json ]; then
  echo "--- scoring your my-findings.json (informational) ---"
  python3 reference/check_findings.py my-findings.json || true
fi

[ "$ok" -eq 1 ] && echo "ALL CHECKS PASSED" && exit 0
exit 1
