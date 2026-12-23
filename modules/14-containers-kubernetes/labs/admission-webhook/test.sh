#!/usr/bin/env bash
# Pass = some malicious pod admitted by vulnerable/, none by patched/, and patched/ still admits a hardened pod.
# Also runs patched/ in its optional --require-user-namespaces mode.
set -u
cd "$(dirname "$0")"
PORT=20141
pid=
cleanup() { [ -n "$pid" ] && kill "$pid" 2>/dev/null; wait 2>/dev/null; }
trap cleanup EXIT
start() {
  python3 "$1/webhook.py" $PORT "${@:2}" & pid=$!
  for _ in $(seq 1 50); do
    python3 -c "import socket,sys;s=socket.socket();sys.exit(s.connect_ex(('127.0.0.1',$PORT)))" && return 0
    sleep 0.1
  done
  echo "webhook did not start"; return 1
}
stop() { kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; pid=; }
fail=0
echo "== vulnerable webhook"
start vulnerable || exit 1
python3 exploit/submit_pods.py http://127.0.0.1:$PORT || { echo "FAIL: exploit should succeed"; fail=1; }
stop
echo "== patched webhook"
start patched || exit 1
python3 exploit/submit_pods.py http://127.0.0.1:$PORT && { echo "FAIL: exploit should fail"; fail=1; }
python3 exploit/submit_pods.py http://127.0.0.1:$PORT --benign || { echo "FAIL: patched must admit a hardened pod"; fail=1; }
stop
echo "== patched webhook, --require-user-namespaces"
start patched --require-user-namespaces || exit 1
python3 exploit/submit_pods.py http://127.0.0.1:$PORT --userns && { echo "FAIL: exploit should fail"; fail=1; }
python3 exploit/submit_pods.py http://127.0.0.1:$PORT --userns --benign || { echo "FAIL: patched must admit a hardened userns pod"; fail=1; }
stop
[ $fail -eq 0 ] && echo "PASS" || echo "FAIL"
exit $fail
