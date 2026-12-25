#!/usr/bin/env bash
# Pass = layer forensics recovers secrets from the vulnerable image and none from the patched one;
#        linter fails (exit 1) on vulnerable with DL001/DL002/DL010/DL012/DL013 and passes on patched.
set -u
cd "$(dirname "$0")"
fail=0
echo "== forensics vs vulnerable image"
python3 exploit/layer_forensics.py vulnerable/Dockerfile vulnerable/context || { echo "FAIL: should recover secrets"; fail=1; }
echo "== forensics vs patched image"
python3 exploit/layer_forensics.py patched/Dockerfile patched/context && { echo "FAIL: should recover nothing"; fail=1; }
echo "== linter vs vulnerable"
out=$(python3 linter/dockerlint.py vulnerable/Dockerfile --context vulnerable/context); rc=$?
echo "$out"
[ $rc -eq 1 ] || { echo "FAIL: linter should exit 1"; fail=1; }
for r in DL001 DL002 DL010 DL012 DL013; do grep -q "$r" <<<"$out" || { echo "FAIL: missed $r"; fail=1; }; done
echo "== linter vs patched"
python3 linter/dockerlint.py patched/Dockerfile --context patched/context || { echo "FAIL: patched should lint clean"; fail=1; }
if command -v hadolint >/dev/null; then echo "== hadolint (optional)"; hadolint vulnerable/Dockerfile || true; fi
[ $fail -eq 0 ] && echo "PASS" || echo "FAIL"
exit $fail
