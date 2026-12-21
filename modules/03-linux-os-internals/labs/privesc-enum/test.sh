#!/usr/bin/env bash
# Lab 03.3: the enumerator must find escalation paths in the misconfigured fake host
# and none in the hardened one. Both hosts are fake trees in a temp dir.
set -u
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT

bash vulnerable/setup_box.sh "$T/vuln" >/dev/null || exit 1
bash patched/setup_box.sh "$T/fixed" >/dev/null || exit 1

echo "== vulnerable box =="; $PY exploit/privesc_audit.py --root "$T/vuln" --user deploy | tee "$T/v.out"; v=${PIPESTATUS[0]}
echo "== hardened box ==";   $PY exploit/privesc_audit.py --root "$T/fixed" --user deploy; p=$?

# every planted issue must be reported (capabilities only if setcap exists)
need=("/etc/passwd mode" "/etc/shadow mode" "sudo: vim" "sudo: find" "cron: root runs" "setuid-root /usr/bin/find" "writable PATH dir /opt/tools" "group docker")
# only require it if setcap actually worked (it needs root or CAP_SETFCAP)
command -v getcap >/dev/null && [ -n "$(getcap "$T/vuln/usr/bin/python3" 2>/dev/null)" ] && need+=("file capabilities")
miss=0
for n in "${need[@]}"; do grep -q -- "$n" "$T/v.out" || { echo "  missing finding: $n"; miss=1; }; done

if [ $v -eq 0 ] && [ $p -eq 1 ] && [ $miss -eq 0 ]; then echo "PASS"; exit 0; fi
echo "FAIL (vulnerable rc=$v, patched rc=$p, missing=$miss)"; exit 1
