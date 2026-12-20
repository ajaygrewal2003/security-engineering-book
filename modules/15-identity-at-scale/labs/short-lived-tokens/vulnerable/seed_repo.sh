#!/usr/bin/env bash
# Creates a git repo whose HISTORY contains a static API key that was later "removed".
# Usage: seed_repo.sh <dir> <api_key>
set -eu
dir=$1; key=$2
mkdir -p "$dir" && cd "$dir"
git init -q
git config user.email dev@example.invalid; git config user.name "dev"
mkdir -p config
cat > config/settings.py <<PY
REPORTS_URL = "http://reports.internal"
API_KEY = "$key"   # TODO move to env
PY
git add . && git commit -qm "add reports client"
cat > config/settings.py <<'PY'
import os
REPORTS_URL = "http://reports.internal"
API_KEY = os.environ["API_KEY"]
PY
git commit -qam "move API key to env var"
echo "seeded $dir ($(git rev-list --count HEAD) commits; HEAD has no key)"
