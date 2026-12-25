# Lab 03.3: Privilege-escalation enumeration (audit a host like an attacker would)

**Difficulty:** Easy-Medium · **Time:** 1-2 hours · **Language:** Python 3 (stdlib) + bash

## Goal

After an initial foothold, attackers enumerate the host for misconfigurations that lead to root. Defenders should run the *same* checks first. You'll use (and extend) an audit script that reads a filesystem tree and reports classic escalation paths: writable `/etc/passwd`, readable `/etc/shadow`, shell-capable sudo rules, writable root cron scripts, risky setuid binaries, dangerous file capabilities, writable PATH directories and dangerous group memberships.

To keep it safe and deterministic, the lab builds two **fake host trees** in a temp directory, one misconfigured and one hardened, and the script audits them with `--root`. Nothing on your real system is changed. You can also run the script without `--root` as a read-only audit of your own machine.

```
labs/privesc-enum/
├── vulnerable/setup_box.sh     builds a misconfigured fake tree (8 planted issues)
├── patched/setup_box.sh        same tree, hardened
├── exploit/privesc_audit.py    the enumerator (read-only)
└── test.sh
```

## Setup

```bash
cd modules/03-linux-os-internals/labs/privesc-enum
bash vulnerable/setup_box.sh /tmp/box-vuln
bash patched/setup_box.sh /tmp/box-fixed
```

## Steps

1. `python3 exploit/privesc_audit.py --root /tmp/box-vuln --user deploy`. For each finding, write one sentence on *why* it leads to root (the chapter's section 7 table helps).
2. `python3 exploit/privesc_audit.py --root /tmp/box-fixed --user deploy` should report nothing.
3. Diff the two setup scripts. Each line of difference is a hardening control.
4. Run it read-only against your own VM: `python3 exploit/privesc_audit.py --user $USER`. Investigate anything it reports.
5. Compare with established tools on a VM you own: LinPEAS, `lynis audit system`.
6. Run `bash test.sh`.

## Hints

<details><summary>Hint 1: why is "docker group" a root finding?</summary>

Members can talk to the Docker daemon socket, and the daemon runs as root and will start a container with the host filesystem mounted and full privileges if asked. Access to the socket is equivalent to root on the host. The same applies to `lxd`, and `disk` gives raw block-device access.
</details>

<details><summary>Hint 2: why does a sudo rule for vim or find count as "ALL"?</summary>

Both can start other programs (`:!sh` in vim, `-exec` in find), and those programs inherit root. GTFOBins catalogs hundreds of such binaries. A safe sudo rule names one exact command with fixed arguments that can't spawn or edit anything else, for example `systemctl restart app.service`. Use `sudoedit` for file editing.
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show the hardening diff</summary>

| Planted issue | Fix |
|---|---|
| `/etc/passwd` 0666 | 0644, root-owned |
| `/etc/shadow` 0644 | 0640 root:shadow |
| `deploy NOPASSWD: vim, find` | `deploy NOPASSWD: /usr/bin/systemctl restart app.service` |
| root cron runs 0777 script | script and its directory root-owned 0755 |
| setuid-root `find` | no setuid bit |
| `/opt/tools` (0777) first in system PATH | removed from PATH |
| `deploy` in `docker` | removed; use rootless Docker or a CI system |
| `cap_setuid+ep` on an interpreter | no file capabilities |
</details>

## Why the patch works

Every finding is a place where a lower-privileged user can influence something a higher-privileged context *reads or executes*: a credential file, a sudo-permitted program, a script root runs, a binary that runs as root, a directory root searches. The fixes restore the invariant: **anything root executes or trusts must be writable only by root**, and delegated privileges must be narrow enough that they can't be turned into a general shell.

**Not covered:** kernel exploits (patching, see chapter section 10), credentials lying around (history files, `.env`, cloud keys), weak passwords, and services running as root with their own vulnerabilities.

## Detection idea

- Run the audit (or Lynis/OpenSCAP) in CI against golden images, and fail the build on HIGH findings.
- File-integrity monitoring (AIDE, osquery `file_events`) on `/etc/passwd`, `/etc/shadow`, `/etc/sudoers*`, `/etc/cron*`, and setuid bit changes.
- osquery scheduled queries: `SELECT * FROM suid_bin;`, new members of `docker`/`sudo` groups, `process_file_events` for writes to scripts that cron runs.

## Stretch goals

1. Add checks for: NFS exports with `no_root_squash`, writable systemd unit files or timers, readable SSH private keys under `/home`, `.bash_history` containing passwords, world-writable `/etc/ld.so.preload`.
2. Output JSON and a remediation command per finding.
3. Port the checks to osquery SQL so they run fleet-wide.
4. Detect when the running kernel version is older than the distribution's latest security release.

> **Running as a normal user (recommended):** without root, `setup_box.sh` can't make files owned by uid 0 or set file capabilities. The auditor therefore treats files owned by the fake tree's owner as "root-owned" (the same trick the `fakeroot` tool uses), and `test.sh` only expects the capabilities finding when `setcap` actually succeeded. Against your real system (no `--root`), only uid 0 counts.
