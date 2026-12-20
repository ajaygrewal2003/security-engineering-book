#!/usr/bin/env bash
# Pass = evaluator semantics checks pass, exploit SUCCEEDS vs vulnerable/, FAILS vs patched/.
set -u
cd "$(dirname "$0")"
fail=0
echo "== evaluator semantics self-test"
python3 engine/selftest.py >/tmp/iam-selftest.$$ 2>&1 || { cat /tmp/iam-selftest.$$; echo "FAIL: selftest"; fail=1; }
tail -1 /tmp/iam-selftest.$$; rm -f /tmp/iam-selftest.$$
echo "== exploit vs vulnerable"
if python3 exploit/escalate.py vulnerable/account.json; then echo "ok: exploit succeeded vs vulnerable"
else echo "FAIL: exploit should succeed vs vulnerable"; fail=1; fi
echo "== exploit vs patched"
if python3 exploit/escalate.py patched/account.json; then echo "FAIL: exploit should fail vs patched"; fail=1
else echo "ok: exploit failed vs patched"; fi
[ $fail -eq 0 ] && echo "PASS" || echo "FAIL"
exit $fail
