#!/usr/bin/env bash
# setup_box.sh ROOTDIR - the same FAKE host, hardened. Same layout and services;
# every planted misconfiguration is fixed:
#   1. /etc/passwd 0644          2. /etc/shadow 0640 (root:shadow in real life)
#   3. sudo limited to one exact, argument-pinned command that can't spawn a shell
#   4. cron script owned by root, 0755, in a root-owned 0755 directory
#   5. no setuid bit on find     6. no writable dirs in PATH
#   7. deploy not in docker      8. no file capabilities
set -eu
R=$1
mkdir -p "$R"/{etc/sudoers.d,etc/cron.d,opt/backup,usr/bin,usr/local/bin,home/deploy}

cat > "$R/etc/passwd" <<'P'
root:x:0:0:root:/root:/bin/bash
deploy:x:1001:1001::/home/deploy:/bin/bash
P
chmod 0644 "$R/etc/passwd"
printf 'root:$6$saltsalt$hash:19000:0:99999:7:::\ndeploy:$6$x$y:19000:0:99999:7:::\n' > "$R/etc/shadow"
chmod 0640 "$R/etc/shadow"
printf 'root:x:0:\ndocker:x:999:\ndeploy:x:1001:\n' > "$R/etc/group"
chmod 0644 "$R/etc/group"

echo 'deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart app.service' > "$R/etc/sudoers.d/deploy"
chmod 0440 "$R/etc/sudoers.d/deploy"

echo '* * * * * root /opt/backup/run.sh' > "$R/etc/cron.d/backup"
printf '#!/bin/sh\ntar czf /var/backups/home.tgz /home\n' > "$R/opt/backup/run.sh"
chmod 0755 "$R/opt/backup/run.sh" "$R/opt/backup"

cp "$(type -P true)" "$R/usr/bin/find"; chmod 0755 "$R/usr/bin/find"
cp "$(type -P true)" "$R/usr/bin/python3"; chmod 0755 "$R/usr/bin/python3"
echo 'PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"' > "$R/etc/environment"
echo "hardened box built in $R"
