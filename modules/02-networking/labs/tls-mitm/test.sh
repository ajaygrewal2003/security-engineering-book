#!/usr/bin/env bash
# Lab 02.3: the MITM must capture the token from vulnerable/client.py with BOTH attacker
# certs (self-signed bank.test, and CA-issued attacker.test), and capture nothing from
# patched/client.py. Also checks the patched client still talks to the real server.
set -u
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
CERTS=$(mktemp -d)
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; rm -rf "$CERTS"; }
trap cleanup EXIT

bash exploit/gen_certs.sh "$CERTS" || { echo "cert generation failed"; exit 1; }

read -r SRV MITM < <($PY - <<'EOF'
import socket
got = []
for p in range(18401, 18499):
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", p)); got.append(p)
    except OSError:
        pass
    finally:
        s.close()
    if len(got) == 2: break
print(*got)
EOF
)
$PY common/bank_server.py --port "$SRV" --cert "$CERTS/server.pem" --key "$CERTS/server.key" >/dev/null 2>&1 & PIDS+=($!)
for _ in $(seq 50); do $PY -c "import socket; socket.create_connection(('127.0.0.1',$SRV),0.2)" 2>/dev/null && break; sleep 0.1; done

fail=0
echo "== sanity: both clients work against the real server =="
for c in vulnerable patched; do
  $PY $c/client.py --connect 127.0.0.1:$SRV --host bank.test --cafile "$CERTS/ca.pem" | grep -q "200 OK" \
    && echo "  ok   $c client -> real bank.test" || { echo "  FAIL $c client cannot reach real server"; fail=1; }
done

attack() {  # client cert-name
  $PY exploit/mitm.py --listen "$MITM" --cert "$CERTS/$2.pem" --key "$CERTS/$2.key" \
      --upstream "127.0.0.1:$SRV" --cafile "$CERTS/ca.pem" --client "$1/client.py"
}
for cert in evil-self attacker-test; do
  echo "== vulnerable client vs MITM ($cert) =="
  attack vulnerable $cert && echo "  ok   exploit succeeded" || { echo "  FAIL exploit should succeed"; fail=1; }
  echo "== patched client vs MITM ($cert) =="
  attack patched $cert && { echo "  FAIL exploit should fail"; fail=1; } || echo "  ok   exploit failed"
done

[ $fail -eq 0 ] && { echo "PASS"; exit 0; } || { echo "FAIL"; exit 1; }
