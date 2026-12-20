#!/usr/bin/env bash
# Pass = impersonation works against the TLS-only server, fails against the mTLS server,
#        and the real billing workload is still allowed by the mTLS server.
set -u
cd "$(dirname "$0")"
command -v openssl >/dev/null || { echo "openssl required"; exit 1; }
PKI=$(mktemp -d); PORT=20155; pid=
cleanup() { [ -n "$pid" ] && kill "$pid" 2>/dev/null; wait 2>/dev/null; rm -rf "$PKI"; }
trap cleanup EXIT
bash pki/gen_certs.sh "$PKI" >/dev/null || { echo "cert generation failed"; exit 1; }
start() { python3 "$1/server.py" $PORT "$PKI" & pid=$!
  for _ in $(seq 1 50); do python3 -c "import socket,sys;s=socket.socket();sys.exit(s.connect_ex(('127.0.0.1',$PORT)))" && return 0; sleep 0.1; done; return 1; }
stop() { kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; pid=; }
fail=0
echo "== vulnerable (TLS, no client auth)"
start vulnerable || exit 1
python3 exploit/impersonate.py $PORT "$PKI" || { echo "FAIL: should succeed"; fail=1; }
stop
echo "== patched (mTLS + SPIFFE ID authz)"
start patched || exit 1
python3 exploit/impersonate.py $PORT "$PKI" && { echo "FAIL: should fail"; fail=1; }
python3 exploit/impersonate.py $PORT "$PKI" --legit || { echo "FAIL: legit billing must work"; fail=1; }
stop
[ $fail -eq 0 ] && echo "PASS" || echo "FAIL"
exit $fail
