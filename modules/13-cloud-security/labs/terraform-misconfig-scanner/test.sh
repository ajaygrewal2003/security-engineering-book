#!/usr/bin/env bash
# Pass = (1) post-apply attack SUCCEEDS on vulnerable/plan.json and FAILS on patched/plan.json
#        (2) scanner flags the public bucket + wildcard IAM on vulnerable (exit 1) and is clean on patched (exit 0)
#        (3) if `opa` is installed, the Rego policy agrees
set -u
cd "$(dirname "$0")"
fail=0
echo "== attack vs vulnerable plan"
python3 exploit/post_apply_attack.py vulnerable/plan.json || { echo "FAIL: attack should succeed"; fail=1; }
echo "== attack vs patched plan"
python3 exploit/post_apply_attack.py patched/plan.json && { echo "FAIL: attack should fail"; fail=1; }
echo "== scanner vs vulnerable plan"
out=$(python3 scanner/tfscan.py vulnerable/plan.json); rc=$?
echo "$out"
[ $rc -eq 1 ] || { echo "FAIL: scanner should exit 1 on vulnerable"; fail=1; }
for rule in S3_PUBLIC_POLICY IAM_WILDCARD_ADMIN OIDC_WILDCARD_SUB EC2_IMDSV1_ENABLED SG_ADMIN_PORT_OPEN; do
  grep -q "$rule" <<<"$out" || { echo "FAIL: scanner missed $rule"; fail=1; }
done
echo "== scanner vs patched plan"
python3 scanner/tfscan.py patched/plan.json || { echo "FAIL: scanner should be clean (exit 0) on patched"; fail=1; }
if command -v opa >/dev/null 2>&1; then
  echo "== opa (optional)"
  n=$(opa eval -f raw -d policy/ -i vulnerable/plan.json 'count(data.terraform.deny)')
  m=$(opa eval -f raw -d policy/ -i patched/plan.json 'count(data.terraform.deny)')
  echo "opa deny counts: vulnerable=$n patched=$m"
  [ "$n" -ge 2 ] && [ "$m" -eq 0 ] || { echo "FAIL: rego disagrees"; fail=1; }
fi
[ $fail -eq 0 ] && echo "PASS" || echo "FAIL"
exit $fail
