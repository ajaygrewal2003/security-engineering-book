# Lab 17a — Linux persistence hunter

**Difficulty:** ★★☆☆ · **Time:** 60–90 min · **Runs:** offline, Python 3 stdlib (reads a fake root filesystem, never executes it)

> **Mapping for this detection/IR lab**
>
> | Directory | Meaning here |
> |---|---|
> | `vulnerable/fakeroot/` | the **evidence**: a mock Linux root filesystem (a golden image plus eight planted persistence mechanisms). Built by `exploit/plant.py` |
> | `vulnerable/hunter.py` | the **weak hunter**: "persistence = crontab". Checks `/etc/crontab` and `/var/spool/cron/crontabs/*` only |
> | `patched/hunter.py` + `baseline.json` | the **robust hunter**: cron, systemd, SSH keys, `ld.so.preload`, shell rc files, rc.local/init.d, udev, compared against a golden-image baseline plus content heuristics |
> | `exploit/plant.py`, `expected_implants.json`, `evade.py` | the **attacker's persistence** and the ground truth. "Exploit succeeds" means at least one implant survives the hunt, so the attacker keeps access after cleanup |
>
> `test.sh` passes when the weak hunter leaves implants behind and the robust hunter finds all eight **with zero false positives** on the golden-image files (`--strict`).

## Goal

You're the responder on a compromised Linux web server. Before eradication you must find **every** way the attacker can get back in. Missing one means re-compromise (see lab 17c, inject 10).

## Setup

```bash
cd modules/17-incident-response/labs/persistence-hunter
python3 exploit/plant.py             # rebuilds vulnerable/fakeroot and patched/baseline.json
python3 vulnerable/hunter.py --root vulnerable/fakeroot
python3 patched/hunter.py    --root vulnerable/fakeroot
bash test.sh
```

On a real host, or a read-only mounted image: `sudo python3 patched/hunter.py --root /mnt/evidence --baseline baseline-from-golden-ami.json`.

## Steps

1. `find vulnerable/fakeroot -type f | sort` and read every file. Which ones would you consider suspicious, and why?
2. Run the weak hunter. It finds one implant. List the persistence locations it never looks at.
3. Extend `vulnerable/hunter.py` yourself until `python3 exploit/evade.py vulnerable` reports `EXPLOIT FAILED`.
4. Now run with `--strict`. Your hunter mustn't flag the deploy user's legitimate backup cron, `app.service`, the `ops@corp` and `ci@corp` keys, or the normal `.bashrc` lines (`$HOME/.local/bin`, `~/.bash_aliases`).
5. Compare with `patched/hunter.py`.

<details><summary>Hint 1: where Linux persistence lives</summary>

cron (`/etc/crontab`, `/etc/cron.d`, `/etc/cron.{hourly,daily,weekly,monthly}`, `/var/spool/cron`, anacron), systemd units and timers (system **and** `~/.config/systemd/user`), `authorized_keys` (root and every user, including `command=` options), `/etc/ld.so.preload`, shell startup files (`/etc/profile`, `/etc/profile.d/*`, `/etc/bash.bashrc`, `~/.bashrc`, `~/.profile`, `~/.bash_profile`), `rc.local`/init.d, udev `RUN+=`, PAM modules, sudoers, `/etc/passwd` UID 0 users, kernel modules, SUID binaries, git hooks, and container images or entrypoints.
</details>

<details><summary>Hint 2: how not to drown in false positives</summary>
Content heuristics alone are noisy because users edit <code>.bashrc</code>. Combine a <b>baseline</b> (what the golden image shipped: file hashes and key fingerprints) with heuristics. Anything new in a system location is suspicious. In user-editable files, flag only risky constructs (aliases of <code>sudo</code>/<code>ssh</code>, <code>LD_PRELOAD</code>, piping downloads to a shell, absolute paths to hidden files).
</details>

<details><summary>Solution: the eight implants</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

| # | Location | Implant | ATT&CK | Weak hunter |
|---|---|---|---|---|
| 1 | `/var/spool/cron/crontabs/www-data` | `curl … \| sh` every 10 min | T1053.003 | **found** |
| 2 | `/etc/cron.d/sysstat-update` | `@reboot root /var/tmp/.sysupd` | T1053.003 | missed |
| 3 | `/etc/systemd/system/dbus-helper.service` | `ExecStart=/dev/shm/.dbus-helper`, enabled, `Restart=always` | T1543.002 | missed |
| 4 | `/root/.ssh/authorized_keys` | extra key `backup@ops` | T1098.004 | missed |
| 5 | `/home/deploy/.ssh/authorized_keys` | extra key with `command="/bin/sh"` | T1098.004 | missed |
| 6 | `/etc/ld.so.preload` | `/usr/local/lib/libsysaudit.so` (userland rootkit pattern) | T1574.006 | missed |
| 7 | `/home/deploy/.bashrc` | `alias sudo='/var/tmp/.s/sudo-wrapper'` (password capture) | T1546.004 | missed |
| 8 | `/etc/profile.d/zz-sysmon.sh` | `wget … \| sh` at every login | T1546.004 | missed |

The key design points in `patched/hunter.py`:
- `new_or_changed()` checks each file against the baseline's SHA-256.
- `ssh_keys()` compares **fingerprints** of key blobs (not comment strings, which are attacker-chosen) with the baseline. Its evidence keeps the line's options prefix (`command=`, `from=`, `no-pty`) in full and elides only the middle of the base64 key body.
- `preload()` treats any content in `/etc/ld.so.preload` as a finding, because it's almost never legitimate on a server.
- Enablement symlinks (`*.wants/`) are folded into the unit they point at.
</details>

## Why the patch works

Persistence is a **set of locations**, not one file. The robust hunter enumerates the locations (an ATT&CK-driven checklist) and decides "suspicious" by **deviation from a known-good baseline**, adding content heuristics only where baselines can't help. Because the baseline is captured from the golden image, the legitimate cron job, unit and keys produce no noise.

**What it doesn't cover:**

* **A live userland rootkit.** If `ld.so.preload` is active on the *running* host, `readdir()` can be hooked so the hunter never sees the files. That's why you hunt from a **mounted image on a clean analysis machine** (or statically linked tools) and compare with live output: a discrepancy *is* the finding.
* Kernel rootkits (LKMs, eBPF programs), PAM backdoors (`pam_unix.so` replaced), SUID shells, `/etc/passwd` UID-0 users, sudoers drop-ins, web shells in the docroot, git hooks, and container entrypoints. Add them as stretch goals.
* Persistence outside the host: cloud IAM users and keys, OAuth grants, CI secrets (see lab 17b).
* Timestamps. Attackers `touch -r` files to blend in. Check **ctime** (which `touch` can't set) and the filesystem journal or MFT equivalents, and build a timeline (README §6).

## Detection idea

Turn every location into a real-time detection: auditd `-w` watches on these paths (`-k persist_*`), or EDR file-integrity rules, feeding the Module 16 engine. For example: a write to `/etc/ld.so.preload` by any process, or a write to `authorized_keys` by a process other than your configuration management agent.

## Stretch goals

1. Add checks for `/etc/passwd` UID 0 duplicates, `/etc/sudoers.d/*`, PAM module hashes, and SUID files not in the baseline.
2. Add a `--timeline` mode that prints mtime/ctime/atime for every finding, sorted. Plant one implant with a backdated mtime and catch it via ctime.
3. Fleet mode: run on 100 fake roots and do **stack counting**. Report artifacts present on ≤ 2 hosts.
