#!/usr/bin/env bash
# setup_box.sh ROOTDIR - build a FAKE filesystem tree under ROOTDIR that mimics a
# misconfigured Linux host. Nothing outside ROOTDIR is touched; no real system file
# is changed. The enumerator in ../exploit audits it with --root ROOTDIR.
#
# Planted misconfigurations (each is a classic local privilege-escalation path):
#   1. /etc/passwd world-writable                      -> add a uid-0 user
#   2. /etc/shadow world-readable                      -> offline hash cracking
#   3. sudoers: deploy NOPASSWD for vim and find       -> both can spawn a shell (GTFOBins)
#   4. root cron job runs a world-writable script      -> edit script, wait a minute
#   5. setuid-root copy of a "shell-capable" binary    -> find -exec runs as root
#   6. world-writable directory early in system PATH   -> hijack root's commands
#   7. deploy is in the docker group                   -> docker = root on the host
#   8. a binary with cap_setuid (if setcap available)  -> setuid(0) without setuid bit
set -eu
R=$1
mkdir -p "$R"/{etc/sudoers.d,etc/cron.d,opt/backup,opt/tools,usr/bin,usr/local/bin,home/deploy}

cat > "$R/etc/passwd" <<'P'
root:x:0:0:root:/root:/bin/bash
deploy:x:1001:1001::/home/deploy:/bin/bash
P
chmod 0666 "$R/etc/passwd"                                          # 1
printf 'root:$6$saltsalt$hash:19000:0:99999:7:::\ndeploy:$6$x$y:19000:0:99999:7:::\n' > "$R/etc/shadow"
chmod 0644 "$R/etc/shadow"                                          # 2
printf 'root:x:0:\ndocker:x:999:deploy\ndeploy:x:1001:\n' > "$R/etc/group"   # 7
chmod 0644 "$R/etc/group"

echo 'deploy ALL=(root) NOPASSWD: /usr/bin/vim, /usr/bin/find' > "$R/etc/sudoers.d/deploy"   # 3
chmod 0440 "$R/etc/sudoers.d/deploy"

echo '* * * * * root /opt/backup/run.sh' > "$R/etc/cron.d/backup"   # 4
printf '#!/bin/sh\ntar czf /var/backups/home.tgz /home\n' > "$R/opt/backup/run.sh"
chmod 0777 "$R/opt/backup/run.sh"

cp "$(type -P true)" "$R/usr/bin/find"                                       # 5 (a stand-in binary)
chmod 4755 "$R/usr/bin/find"

chmod 0777 "$R/opt/tools"                                            # 6
echo 'PATH="/opt/tools:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"' > "$R/etc/environment"

if command -v setcap >/dev/null 2>&1; then                           # 8
  cp "$(type -P true)" "$R/usr/bin/python3"
  setcap cap_setuid+ep "$R/usr/bin/python3" 2>/dev/null || true
fi
echo "misconfigured box built in $R"
