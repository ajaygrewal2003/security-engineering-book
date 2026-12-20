#!/usr/bin/env bash
# Lab 03.1: PATH hijack must work on vulnerable/listdir and fail on patched/listdir.
set -u
cd "$(dirname "$0")"
BUILD=$(mktemp -d); trap 'rm -rf "$BUILD"' EXIT
gcc -O0 -Wall -o "$BUILD/listdir-vuln" vulnerable/listdir.c || exit 1
gcc -O0 -Wall -o "$BUILD/listdir-patched" patched/listdir.c || exit 1

echo "== sanity: both list the directory =="
"$BUILD/listdir-patched" | grep -q "listdir" || { echo "patched binary broken"; exit 1; }

echo "== vulnerable =="; bash exploit/hijack.sh "$BUILD/listdir-vuln"; v=$?
echo "== patched ==";    bash exploit/hijack.sh "$BUILD/listdir-patched"; p=$?
if [ $v -eq 0 ] && [ $p -eq 1 ]; then echo "PASS"; exit 0; fi
echo "FAIL (vulnerable rc=$v, patched rc=$p)"; exit 1
