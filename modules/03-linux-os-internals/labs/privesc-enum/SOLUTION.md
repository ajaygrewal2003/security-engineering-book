# Solution — Lab 03.3 Privilege-escalation enumeration

> **Spoiler warning.** Try the [LAB.md](LAB.md) steps first — especially writing, for each finding, one sentence on *why* it leads to root before you read this.
>
> **Time to follow along:** 25–40 minutes.
> **Where to run it:** everything runs from `modules/03-linux-os-internals/labs/privesc-enum/`. Python 3 stdlib + bash. It builds two **fake** host trees in a temp directory and audits them with `--root`; nothing on your real system is changed.
>
> **On macOS:** the audit logic is Linux-centric (`/etc/shadow`, setuid bits, file capabilities, the `docker`/`lxd` groups). Run it in the Linux lab container for faithful results: `make lab-shell`, then `cd /book/modules/03-linux-os-internals/labs/privesc-enum`. See `00-setup/macos.md`. (`setcap`/`getcap` only exist on Linux, so the file-capability finding won't appear on macOS at all.)

---

## 1. The bug in one paragraph

There's no single "bug" — `vulnerable/setup_box.sh` plants **eight classic local privilege-escalation misconfigurations** into a fake host tree, and the job is to find them the way an attacker with a foothold (user `deploy`) would. Each one is a place where a low-privileged user can influence something a *higher*-privileged context reads or executes: a world-writable `/etc/passwd` (add a uid-0 user), a world-readable `/etc/shadow` (crack hashes offline), `sudo NOPASSWD` for shell-capable binaries (`vim`/`find` can spawn a root shell via GTFOBins), a root cron job running a world-writable script, a setuid-root copy of `find`, a world-writable directory early in root's PATH, membership in the `docker` group (socket = root on host), and a file capability `cap_setuid` on an interpreter. The audit script reports all of them; the hardened box reports none.

---

## 2. Background you need

Read the **Module 03 README, section 7** (local privilege escalation) and keep its table handy. The invariant that ties every finding together:

> **Anything root executes or trusts must be writable only by root, and any delegated privilege must be too narrow to become a general shell.**

A few specifics the checks lean on:

- **GTFOBins** catalogs binaries that, when run with privilege, can spawn a shell or write arbitrary files — `vim` (`:!sh`), `find` (`-exec sh`), `tar`, `awk`, `less`, etc. A sudo rule for any of them is effectively `sudo ALL`.
- **Dangerous groups:** `docker`/`lxd` → root (the daemon runs as root and will mount the host); `disk` → raw block device; `shadow` → read hashes; `sudo`/`wheel` → sudo rights.
- **File capabilities** (`getcap`/`setcap`) grant slices of root power without a setuid bit. `cap_setuid` lets a process call `setuid(0)` directly.
- The `fakeroot` trick: without real root, `setup_box.sh` can't make files owned by uid 0, so the auditor treats files owned by the fake tree's owner as "root-owned" when `--root` is given. On a real system (no `--root`) only uid 0 counts.

---

## 3. Step-by-step walkthrough

All commands run from the lab directory:

```bash
cd modules/03-linux-os-internals/labs/privesc-enum
```

### Step 1 — Build both fake hosts and audit the misconfigured one

```bash
bash vulnerable/setup_box.sh /tmp/box-vuln
bash patched/setup_box.sh /tmp/box-fixed
python3 exploit/privesc_audit.py --root /tmp/box-vuln --user deploy
```

Real output:

```
privesc audit of /tmp/box-vuln for user 'deploy': 9 findings
  [HIGH  ] /etc/passwd mode 0o666
           -> anyone can add a uid-0 account
  [HIGH  ] /etc/shadow mode 0o644
           -> password hashes readable; crack offline
  [HIGH  ] cron: root runs /opt/backup/run.sh; /opt/backup/run.sh mode 0o777
           -> anyone can change what root executes every minute
  [HIGH  ] file capabilities on /usr/bin/python3: cap_setuid=ep
           -> capability grants root-equivalent power without a setuid bit
  [HIGH  ] setuid-root /usr/bin/find
           -> find with euid 0 can spawn a root shell (GTFOBins)
  [HIGH  ] writable PATH dir /opt/tools (mode 0o777)
           -> drop a fake binary that root's scripts will run (PATH hijack)
  [HIGH  ] sudo: vim (NOPASSWD) in deploy
           -> vim can spawn a shell / write files as root (GTFOBins)
  [HIGH  ] sudo: find (NOPASSWD) in deploy
           -> find can spawn a shell / write files as root (GTFOBins)
  [HIGH  ] deploy is in group docker
           -> docker socket = root on host
EXPLOIT SUCCEEDED: at least one usable escalation path
```

(Nine findings because this environment has `setcap`, so the file-capability one appears. On a host without `setcap`/`getcap` you'll see eight — the capability finding is skipped, and `test.sh` only requires it when `setcap` actually worked.)

### Step 2 — Why each finding leads to root

| # | Finding | Path to root |
|---|---|---|
| 1 | `/etc/passwd` 0666 | Append a line `evil:x:0:0::/root:/bin/bash` — a second uid-0 account. `su evil`. |
| 2 | `/etc/shadow` 0644 | Readable hashes → run `hashcat`/`john` offline, recover root's password at leisure. |
| 3 | sudo `vim`/`find` NOPASSWD | `sudo vim -c ':!/bin/sh'` or `sudo find . -exec /bin/sh \; -quit` → root shell, no password. |
| 4 | root cron runs 0777 script | Overwrite `/opt/backup/run.sh` with your payload; wait up to a minute; root runs it. |
| 5 | setuid-root `find` | `find . -exec /bin/sh -p \; -quit` keeps euid 0 → root shell. |
| 6 | world-writable PATH dir `/opt/tools` | It's first in root's PATH; drop a fake `tar`/`ls` there and root's scripts run it (lab 03.1). |
| 7 | `deploy` in `docker` | `docker run -v /:/host -it alpine chroot /host sh` → root on the host filesystem. |
| 8 | `cap_setuid` on `python3` | `python3 -c 'import os; os.setuid(0); os.system("sh")'` → root, no setuid bit needed. |

### Step 3 — Audit the hardened box

```bash
python3 exploit/privesc_audit.py --root /tmp/box-fixed --user deploy; echo "rc=$?"
```

Real output:

```
privesc audit of /tmp/box-fixed for user 'deploy': 0 findings
EXPLOIT FAILED: no high-severity escalation path found
rc=1
```

Zero findings. (`EXPLOIT FAILED` / exit 1 is the *good* result here — read it as "audit PASS, no escalation path.")

### Step 4 — Diff the two setup scripts

Every line that differs between `vulnerable/setup_box.sh` and `patched/setup_box.sh` is one hardening control. The important ones:

```diff
- chmod 0666 "$R/etc/passwd"                 # world-writable
+ chmod 0644 "$R/etc/passwd"
- chmod 0644 "$R/etc/shadow"                 # world-readable
+ chmod 0640 "$R/etc/shadow"                 # root:shadow in real life
- printf 'root:x:0:\ndocker:x:999:deploy\n...'   # deploy in docker
+ printf 'root:x:0:\ndocker:x:999:\n...'         # not in docker
- echo 'deploy ALL=(root) NOPASSWD: /usr/bin/vim, /usr/bin/find'
+ echo 'deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart app.service'
- chmod 0777 "$R/opt/backup/run.sh"          # writable cron script
+ chmod 0755 "$R/opt/backup/run.sh" "$R/opt/backup"
- cp "$(type -P true)" "$R/usr/bin/find"; chmod 4755 ...  # setuid bit
+ cp "$(type -P true)" "$R/usr/bin/find"; chmod 0755 ...  # no setuid
- PATH="/opt/tools:/usr/local/sbin:..."      # writable dir first
+ PATH="/usr/local/sbin:..."                 # /opt/tools removed
- setcap cap_setuid+ep "$R/usr/bin/python3"  # dangerous capability
+ (no setcap)
```

---

## 4. The exploit, explained line by line

`exploit/privesc_audit.py` is a read-only enumerator. A few mechanics worth seeing.

The sudo check flags any shell-capable binary, because those are equivalent to full root:

```python
elif exe in SHELL_CAPABLE:
    add("HIGH", f"sudo: {exe} ({'NOPASSWD' if nopw else 'password'}) in {os.path.basename(f)}",
        f"{exe} can spawn a shell / write files as root (GTFOBins)")
```

The cron check parses `/etc/crontab` and `/etc/cron.d/*`, keeps only `root` jobs, and flags the job if **either the script or its directory** is world-writable:

```python
if len(parts) < 7 or line.startswith("#") or parts[5] != "root":
    continue
script = parts[6]
for target in (script, os.path.dirname(script)):
    ... if others_writable(st): add("HIGH", ...)
```

The `fakeroot` trick lets this work without real root:

```python
root_uids = {0, os.stat(root).st_uid} if root else {0}
...
if st.st_mode & stat.S_ISUID and st.st_uid in root_uids:
```

In a `--root` tree, a file owned by the tree's builder is treated as "root-owned" inside that fake host. Without `--root`, only uid 0 counts — so a read-only audit of your real machine won't produce false positives from files you happen to own.

The PATH check distinguishes world-writable-without-sticky (HIGH) from a sticky dir:

```python
if others_writable(st) and not st.st_mode & stat.S_ISVTX:
    add("HIGH", f"writable PATH dir {d} ...", "drop a fake binary ... (PATH hijack)")
```

The sticky-bit exclusion matters: `/tmp` is world-writable but sticky, so it isn't the same class of risk as a plain 0777 dir in PATH.

The exit code is driven purely by severity — any HIGH finding means `EXPLOIT SUCCEEDED` (exit 0):

```python
if any(s == "HIGH" for s, _, _ in findings):
    print("EXPLOIT SUCCEEDED: at least one usable escalation path")
    return 0
```

---

## 5. The fix, explained

There is no code to patch — the fix is the hardened `setup_box.sh`, and each change restores the invariant from section 2:

| Planted issue | Fix | What it closes |
|---|---|---|
| `/etc/passwd` 0666 | 0644, root-owned | No one but root can add a uid-0 account |
| `/etc/shadow` 0644 | 0640 root:shadow | Hashes not readable by `deploy` |
| `deploy NOPASSWD: vim, find` | `NOPASSWD: /usr/bin/systemctl restart app.service` | One exact, argument-pinned command that can't spawn a shell |
| root cron runs 0777 script | script + dir root-owned 0755 | `deploy` can't change what root runs |
| setuid-root `find` | no setuid bit | `find` runs as the caller, not root |
| `/opt/tools` (0777) first in PATH | removed from PATH | No writable dir for a PATH hijack |
| `deploy` in `docker` | removed from group | No root-equivalent socket access |
| `cap_setuid` on interpreter | no file capabilities | No `setuid(0)` shortcut |

Note the sudo fix is the subtle one: `systemctl restart app.service` is a single command with a **fixed argument** that can't be turned into a shell. A rule like `sudo systemctl` (no argument) or `sudo vim` would still be exploitable (`systemctl` with a pager, `vim` with `:!sh`). For file editing, the right tool is `sudoedit`, which never runs the editor as root.

**What the patch does NOT cover** (straight from the README): kernel exploits (patch the kernel — README section 10), stray credentials (shell history, `.env`, cloud keys), weak passwords, and services running as root with their own vulnerabilities. The audit finds *configuration* escalation paths, not every road to root.

---

## 6. Verify

```bash
bash test.sh
```

Real output (trimmed with `...`):

```
== vulnerable box ==
privesc audit of /tmp/tmp.XXXX/vuln for user 'deploy': 9 findings
  [HIGH  ] /etc/passwd mode 0o666 ...
  ...
  [HIGH  ] deploy is in group docker ...
EXPLOIT SUCCEEDED: at least one usable escalation path
== hardened box ==
privesc audit of /tmp/tmp.XXXX/fixed for user 'deploy': 0 findings
EXPLOIT FAILED: no high-severity escalation path found
PASS
```

Exit code 0. `test.sh` additionally greps the vulnerable output to confirm **every** planted issue was reported (it only requires the file-capability finding when `setcap` actually worked).

---

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| Only 8 findings, not 9 | No `setcap`/`getcap` on this host, so the capability can't be planted | Expected; `test.sh` conditionally requires it. Run in the Linux container for the full set |
| Audit of your real machine shows HIGH findings | Could be real misconfigurations — or files you legitimately own | Without `--root` only uid 0 counts; investigate each (compare with LinPEAS/Lynis) |
| `sudo: vim` not flagged | You passed a `--user` that doesn't match the sudoers line | Use `--user deploy` to match the planted rule |
| Hardened box reports a finding | You edited a setup script, or ran the wrong one | Rebuild both trees from the unmodified scripts |
| Cron finding missing | The cron line has fewer than 7 fields or user field isn't `root` | The check requires five schedule fields, then `root`, then the path (e.g. `* * * * * root /path`) |
| `EXPLOIT FAILED` confusingly printed for the hardened box | That's the intended "no escalation path" result | Read it as audit-PASS; exit 1 means "clean" here |

---

## 8. Check your understanding

<details><summary>1. Why is a `sudo NOPASSWD` rule for `find` as dangerous as `sudo ALL`?</summary>

`find` can execute arbitrary commands via `-exec`: `sudo find . -exec /bin/sh -p \; -quit` spawns a root shell. Any "shell-capable" binary (vim, less, awk, tar, …) can do the equivalent. So a sudo rule for such a binary is effectively unrestricted root. GTFOBins catalogs these. A safe rule names one exact command with fixed arguments that can't spawn or edit anything else.
</details>

<details><summary>2. Why does membership in the `docker` group equal root?</summary>

The Docker daemon runs as root and exposes a socket that group members can talk to. Anyone who can reach it can ask the daemon to start a container that bind-mounts the host's `/` and runs as root — e.g. `docker run -v /:/host -it alpine chroot /host sh`. There's no privilege boundary between "can use Docker" and "is root on the host." Same for `lxd`; `disk` gives raw block-device access.
</details>

<details><summary>3. The world-writable cron script is only run once a minute. Why is it still HIGH?</summary>

Because the *window* doesn't reduce the *impact*: within a minute, `deploy` overwrites `/opt/backup/run.sh` with a payload, and root executes it. Severity is about what an attacker ultimately gains (root code execution), not how quickly. The fix makes both the script and its directory root-owned and non-writable by others.
</details>

<details><summary>4. What's the difference between a setuid-root binary and a file capability like `cap_setuid`, and why are both findings HIGH?</summary>

A setuid bit makes a binary run with the file owner's uid (root). A file capability grants a *specific* root power (here, the ability to call `setuid`) without the full setuid bit. `cap_setuid` on `python3` lets anyone run `python3 -c 'import os; os.setuid(0); os.system("sh")'` → root. Both hand an attacker root-equivalent power, so both are HIGH.
</details>

<details><summary>5. Why does the auditor treat files owned by the tree's builder as "root-owned" only when `--root` is given?</summary>

Because a non-root user running `setup_box.sh` can't actually create uid-0 files, but inside the *fake* host that builder plays the role of root. So with `--root`, "owned by the tree's owner" stands in for "owned by root" (the `fakeroot` idea), letting the lab run unprivileged. On a real system (no `--root`) that substitution would create false positives from files you own, so only uid 0 counts there.
</details>
