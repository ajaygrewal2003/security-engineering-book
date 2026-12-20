#!/usr/bin/env bash
# Lab 03.2: the TOCTOU exploit must make vulnerable/spoolwrite write to the protected
# file, and must not affect patched/spoolwrite. Also checks the patched helper still
# does its normal job.
set -u
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
BUILD=$(mktemp -d); trap 'rm -rf "$BUILD"' EXIT
gcc -O0 -Wall -o "$BUILD/spool-vuln" vulnerable/spoolwrite.c || exit 1
gcc -O0 -Wall -o "$BUILD/spool-patched" patched/spoolwrite.c || exit 1

echo "== sanity: patched helper appends to a normal file =="
mkdir "$BUILD/s"; : > "$BUILD/s/me.log"
echo "hello" | "$BUILD/spool-patched" "$BUILD/s" me.log >/dev/null && grep -q hello "$BUILD/s/me.log" \
  && echo "  ok" || { echo "  patched helper broken"; exit 1; }

echo "== vulnerable =="; $PY exploit/race.py "$BUILD/spool-vuln"; v=$?
echo "== patched ==";    $PY exploit/race.py "$BUILD/spool-patched"; p=$?
if [ $v -eq 0 ] && [ $p -eq 1 ]; then echo "PASS"; exit 0; fi
echo "FAIL (vulnerable rc=$v, patched rc=$p)"; exit 1
