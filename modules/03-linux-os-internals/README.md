# Module 03 — Linux & OS Internals for Security

> Your code runs as a process, under a user, with a set of credentials, capabilities, open files, namespaces and a syscall filter, and every one of those is a security boundary someone configured (or forgot to). When an attacker gets code execution in your web app, the next question is always "what can *this process* do?", followed by "how do I become a more powerful one?". This module explains how Linux answers both: the credential model (uids, gids, setuid, capabilities), the file permission model, how the kernel exposes itself through syscalls and `/proc`, the classic local privilege-escalation paths (PATH hijacks, sudo and cron misconfigurations, TOCTOU races), and the isolation primitives that containers are built from (namespaces, cgroups, seccomp, LSMs). It ends with a hardening checklist you can apply to any host or container image.

## Learning objectives

- **Explain** the Linux process credential model: real/effective/saved uids, supplementary groups, setuid/setgid, and capabilities.
- **Explain** file permission evaluation (mode bits, sticky/setgid directories, ACLs, umask) and **predict** access decisions.
- **Trace** a program's syscalls and read its state from `/proc`.
- **Exploit** a `system()`-based PATH hijack and a TOCTOU symlink race in labs, and **patch** both correctly.
- **Audit** a host for local privilege-escalation paths (sudo, cron, setuid, capabilities, writable PATH, dangerous groups).
- **Explain** namespaces, cgroups, seccomp-bpf, AppArmor and SELinux, and what each one does and doesn't isolate.
- **Describe** the kernel attack surface and how it's reduced.
- **Design** a hardened host and container baseline.

## Prerequisites

- Module 01 (trust boundaries).
- Comfortable at a Linux shell. Basic C (read it, compile it).
- Tools: `gcc`, `strace`, `python3`. Optional: `ltrace`, `auditd`, `bpftrace`, `getcap`/`setcap`, `unshare`, `nsenter`.
- A disposable VM or container for experiments. Several exercises need root inside that VM.

---

## 1. Mental model: the kernel is the reference monitor

```
         user space                                        kernel
 ┌─────────────────────────────┐                ┌───────────────────────────────────┐
 │ process (pid 4242)          │   syscall      │ 1. seccomp filter (allowed call?) │
 │  creds: uid/gid/groups/caps │ ─────────────▶ │ 2. DAC: mode bits, ACLs, owner    │
 │  namespaces, cgroup         │  open("/etc/   │ 3. capabilities (CAP_* overrides) │
 │  LSM label (AppArmor/SELinux)│  shadow", R)  │ 4. LSM hooks (AppArmor, SELinux)  │
 │  fd table, mm, cwd, root    │ ◀───────────── │ 5. namespace view (which /etc?)   │
 └─────────────────────────────┘  fd or -EACCES └───────────────────────────────────┘
```

A process can do nothing to the outside world without asking the kernel through a **system call**. The kernel decides each request using the caller's **credentials** and **context**. That makes the kernel the *reference monitor*: it must be always invoked, tamper-proof and small enough to verify. Linux meets the first two reasonably well and the third not at all (tens of millions of lines), which is why kernel attack-surface reduction (section 10) matters.

For a security engineer, every Linux question becomes:
1. **Who** is asking? (credentials: uid, gid, groups, capabilities, LSM label)
2. **What** are they asking for? (syscall + arguments: which file, which socket)
3. **Which checks apply**, in what order? (seccomp → DAC → capabilities → LSM)
4. **What can they see?** (namespaces decide which files, pids, networks exist for them)

> **Interview tip:** "What happens when a process opens a file?" is a great opening question. Walk through the path lookup (each directory needs search `x` permission; symlinks get followed), then DAC (owner/group/other bits, ACLs), then capability overrides (`CAP_DAC_OVERRIDE`), then LSM hooks, and you'll have covered half this chapter.

---

## 2. Processes, users and groups

### 2.1 Processes

A process is an address space plus kernel state: pid, parent pid, credentials, file descriptor table, current directory, root directory, namespaces, cgroup, signal handlers, resource limits. New processes come from `fork()`/`clone()` (copy of the parent) and get a new program image with `execve()`.

```
 bash (pid 100)
   │ fork()  → child pid 101: copy of bash, same creds, same open fds (!)
   │            │ execve("/usr/bin/ls", argv, envp)
   │            ▼
   │         ls (pid 101): new code, same pid, same creds*, fds without O_CLOEXEC survive
   │ wait()
 * unless the new file is setuid/setgid or has file capabilities
```

Security-relevant consequences:
- **File descriptors are inherited across fork and exec** unless they're marked close-on-exec (`O_CLOEXEC`). A privileged process that opens `/etc/shadow` and then runs a helper without `O_CLOEXEC` leaks the open file to it. Always use `O_CLOEXEC`.
- **The environment is inherited**, and the caller controls it. That's the root of PATH, `LD_PRELOAD`, `IFS` and similar attacks (lab 03.1).
- **Argv is visible** to other users via `/proc/<pid>/cmdline` and `ps`. Never pass secrets on the command line.

### 2.2 Users and groups

The kernel knows only numbers. `/etc/passwd` and `/etc/group` (or LDAP/SSSD via NSS) map names to numbers for user space.

```
/etc/passwd:  deploy:x:1001:1001:Deploy user:/home/deploy:/bin/bash
              name  pw  uid  gid  GECOS        home         shell
/etc/shadow:  deploy:$y$j9T$...:19800:0:99999:7:::          (hash, aging; 0640 root:shadow)
/etc/group:   docker:x:999:deploy,alice                     (supplementary members)
```

`x` in the password field means "the hash is in `/etc/shadow`". If `/etc/passwd` is writable by an attacker, they can add a line with uid 0 and a known password hash, or delete the `x` from root's entry. Lab 03.3 checks this.

uid 0 is special: the kernel skips most permission checks for it (technically, uid 0 holds all capabilities, section 4). Root is a *uid*, not a name: any account with uid 0 is root.

### 2.3 Process credentials

Each process has several uids, and the distinction matters for setuid programs:

| Credential | Meaning | Used for |
|---|---|---|
| **Real uid (ruid)** | Who started it | Signals, `access()`, accounting |
| **Effective uid (euid)** | Whose privileges it has now | Most permission checks |
| **Saved set-uid (suid)** | Stashed euid, so it can switch back | Temporarily dropping and regaining privilege |
| Filesystem uid (fsuid) | Linux-specific; normally equals euid | File access checks |
| Supplementary groups | Extra gids | File group checks |

Inspect them: `grep -E 'Uid|Gid|Groups|Cap' /proc/self/status`, or `id`.

---

## 3. File permissions

### 3.1 Mode bits

```
  -rwsr-xr-x  1 root root  /usr/bin/passwd
  │└┬┘└┬┘└┬┘
  │ │  │  └── other: r-x
  │ │  └───── group: r-x
  │ └──────── owner: rws   ← 's' = setuid bit + execute
  └────────── type: - file, d dir, l symlink, c/b device, p fifo, s socket

  octal:  4 setuid  2 setgid  1 sticky  |  r=4 w=2 x=1 per class
  4755 = rwsr-xr-x     2755 = rwxr-sr-x     1777 = rwxrwxrwt (/tmp)
```

The kernel's DAC check, in order: **if euid owns the file, use owner bits only; else if the process is in the file's group, use group bits only; else use other bits.** Exactly one class applies. A file with mode `0077` denies its *owner* everything even though everyone else gets full access (the owner can always `chmod` it back, though).

### 3.2 Directories

For directories the bits mean something different:

| Bit | On a directory |
|---|---|
| `r` | List names (`readdir`) |
| `w` | Create, delete and rename entries (needs `x` too) |
| `x` | "Search": traverse into it and access entries by name |
| sticky (`t`) | In a writable dir, only the file's owner (or dir owner, or root) may delete or rename it, as in `/tmp` |
| setgid (`s`) | New files inherit the directory's group |

> **Pitfall:** Deleting a file needs write permission on the **directory**, not on the file. If an attacker can write to the directory containing your config, they can replace the file with their own, even if the file itself is `0600 root`. That's why the privesc audit checks the directory of the cron script too, and why the TOCTOU lab works: the attacker controls the directory entry.

### 3.3 umask, ACLs, attributes

- **umask** removes bits from new files: `umask 027` means new files get at most `0640`/`0750`. Daemons writing secrets should set a strict umask or create files with explicit `O_CREAT, 0600`.
- **POSIX ACLs** (`getfacl`/`setfacl`) add per-user/group entries plus a `mask`. They're easy to forget in reviews; `ls -l` shows a `+` after the mode.
- **Extended attributes**: `chattr +i` (immutable, even for root without `CAP_LINUX_IMMUTABLE`), `+a` (append-only, useful for logs). `security.capability` stores file capabilities; `security.selinux` stores labels.

---

## 4. setuid, setgid and capabilities

### 4.1 setuid binaries

When `execve()` runs a file with the setuid bit, the new process's **euid becomes the file owner's uid** (and saved uid too), while the ruid stays the caller's. That's how `passwd` (owned by root, mode 4755) can write `/etc/shadow` when you run it.

```
 alice (ruid=1000, euid=1000) ── execve("/usr/bin/passwd") ──▶ passwd (ruid=1000, euid=0, suid=0)
```

A setuid-root program is a **trust boundary inside one process**: the caller controls its argv, environment, open fds, signals, resource limits, current directory and umask, and the program runs with root's power. Every input from the caller is untrusted. Historic bug classes in setuid programs:

| Bug class | Example | Lab / section |
|---|---|---|
| Command lookup via inherited PATH | `system("ls")`, `execvp("tar", ...)` | Lab 03.1 |
| Environment-driven behavior | `LD_PRELOAD` (blocked by the loader in secure mode), but `PYTHONPATH`, `TERMINFO`, locale files, `GCONV_PATH` (pkexec, CVE-2021-4034 "PwnKit") | 4.2 |
| Check-then-use on paths | `access()` then `open()` | Lab 03.2 |
| Memory corruption | Overflows in argument parsing (sudo "Baron Samedit", CVE-2021-3156) | Module 04 |
| Inherited fds / signals / rlimits | Closing fd 0-2 so that the program's next `open()` gets fd 1 and writes "stdout" into a file | 2.1 |
| Shell escapes from allowed programs | A setuid `find`, `vim`, `less` | Lab 03.3 |

**What the kernel and libc already do for setuid programs:** the dynamic loader enters *secure-execution mode* (`AT_SECURE=1` in the auxiliary vector): it ignores `LD_LIBRARY_PATH` entirely and honours `LD_PRELOAD` only for libraries in standard directories that are themselves setuid, and glibc removes a list of dangerous variables. But the program's own use of the environment (`getenv("PATH")` via `system()`) is not protected. That's exactly lab 03.1's bug.

### 4.2 Why `system("ls")` in a privileged program is a vulnerability

Lab 03.1 demonstrates the mechanism in your own user context:

```c
/* vulnerable/listdir.c */
system("ls -la");             // → /bin/sh -c "ls -la" → shell searches $PATH for "ls"
```

```bash
$ bash exploit/hijack.sh ./listdir-vuln   # puts the attacker's fake "ls" first on PATH
[+] fake ls ran as alice (uid 1000)
EXPLOIT SUCCEEDED: PATH lookup resolved to the attacker's ls
```

Run as yourself, this only runs your own code as you, which is harmless. Now put the same call in a program that runs with more privilege than its caller, for example a setuid-root binary, a command allowed in a sudo rule with `env_keep+=PATH` or without `secure_path`, a root cron job whose environment sets PATH to include a user-writable directory, or a privileged daemon that spawns helpers with a request-supplied environment. Then "the attacker's `ls`" runs with *that* privilege. (Modern `/bin/sh` implementations like dash and bash drop privileges when they detect euid ≠ ruid, which blocks the simplest setuid case. But programs often "fix" that by calling `setuid(0)` first, and the sudo/cron/daemon cases don't involve a uid mismatch at all.)

**Patched:**

```c
char *const argv[] = {"ls", "-la", NULL};
char *const envp[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", NULL};
if (fork() == 0) { execve("/bin/ls", argv, envp); _exit(127); }
```

**Why it works:** no shell, no search; the program decides the executable and the entire environment. **What it doesn't cover:** if `/bin/ls` or `/bin` were writable by the attacker. Keep system paths root-owned (the audit in lab 03.3 checks PATH directories).

**Detection:** SAST for `system`/`popen`/`exec*p` in privileged code; runtime rules for privileged processes executing from world-writable paths.

### 4.3 Capabilities

Since Linux 2.2, root's power is split into ~41 **capabilities**. A process can hold some without being uid 0, and root processes can drop the ones they don't need.

| Capability | Grants | Why it's dangerous |
|---|---|---|
| `CAP_SYS_ADMIN` | mount, namespaces, BPF (partly), many ioctls… | "the new root": dozens of escalation paths |
| `CAP_SETUID` / `CAP_SETGID` | change uid/gid arbitrarily | `setuid(0)` = root |
| `CAP_DAC_OVERRIDE` | bypass file read/write/execute checks | write `/etc/shadow` |
| `CAP_DAC_READ_SEARCH` | bypass read/search checks; `open_by_handle_at` | read any file (Shocker container escape) |
| `CAP_SYS_PTRACE` | trace any process (same user namespace) | inject code into root processes |
| `CAP_SYS_MODULE` | load kernel modules | arbitrary kernel code |
| `CAP_NET_ADMIN` | configure interfaces, firewall, routing | intercept/redirect traffic |
| `CAP_NET_RAW` | raw sockets | spoofing, sniffing (lab 02.1's SYN scan) |
| `CAP_NET_BIND_SERVICE` | bind ports < 1024 | low risk; the right way to run nginx without root |
| `CAP_CHOWN`, `CAP_FOWNER` | change ownership, bypass owner checks | take over files |
| `CAP_BPF`, `CAP_PERFMON` | load BPF programs, perf | kernel attack surface |

Each process has several capability sets:

```
 Permitted   (P): the most it may have
 Effective   (E): what the kernel checks right now
 Inheritable (I): what may pass across execve (with file inheritable)
 Bounding    (B): hard ceiling, can only shrink
 Ambient     (A): passed to non-setuid children (for non-root services)

 on execve:  P' = (P_inheritable & F_inheritable) | (F_permitted & Bounding) | Ambient
             E' = F_effective ? P' : Ambient
```

**File capabilities** (`setcap cap_net_bind_service+ep /usr/bin/myserver`) are a more targeted alternative to setuid root. A file capability like `cap_setuid+ep` on an interpreter (python, perl, node) is equivalent to setuid root, because the interpreter can call `setuid(0)`. Lab 03.3's audit flags it. Find them with `getcap -r / 2>/dev/null`.

> **In production:** for services, use systemd's `CapabilityBoundingSet=` and `AmbientCapabilities=CAP_NET_BIND_SERVICE` instead of running as root. In Kubernetes: `securityContext.capabilities.drop: ["ALL"]`, then add back only what's needed.

---

## 5. Syscalls and /proc

### 5.1 Syscalls

User space enters the kernel with the `syscall` instruction (x86-64): number in `rax`, arguments in `rdi, rsi, rdx, r10, r8, r9`, result in `rax` (negative values are `-errno`).

```
$ strace -f -e trace=openat,execve,connect -o trace.txt curl -s https://example.com
execve("/usr/bin/curl", ["curl", "-s", "https://example.com"], 0x7ffd... /* 23 vars */) = 0
openat(AT_FDCWD, "/etc/ssl/certs/ca-certificates.crt", O_RDONLY) = 5
connect(6, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("93.184.215.14")}, 16) = 0
```

Uses for security work: understand exactly what a binary does with files and the network (reverse engineering, malware triage), find TOCTOU windows (two lookups of the same path), see why something fails with `EACCES`/`EPERM`, and build seccomp allowlists (section 9).

`strace` is itself built on `ptrace`, which is also an attack primitive. `kernel.yama.ptrace_scope=1` (the default on Ubuntu) restricts it to descendants.

### 5.2 /proc: the kernel's window into processes

| Path | Shows | Security note |
|---|---|---|
| `/proc/<pid>/cmdline` | argv | Readable by all users by default: never put secrets in argv |
| `/proc/<pid>/environ` | environment at exec | Same uid (or ptrace rights) only; secrets in env leak to anything running as that user and to crash dumps |
| `/proc/<pid>/status` | uids, gids, caps (`CapEff`), seccomp mode, NoNewPrivs | Quick credential audit |
| `/proc/<pid>/maps`, `mem` | memory layout, memory contents | ASLR leak; reading memory requires ptrace rights |
| `/proc/<pid>/fd/` | open fds as symlinks | Re-open deleted files; see what a process holds |
| `/proc/<pid>/root`, `cwd`, `exe` | process root/cwd/binary | Container escape primitive if a host process is visible |
| `/proc/self/mountinfo` | mounts in this mount namespace | Detect containers, hostPath mounts |
| `/proc/sys/...` | sysctls | Hardening knobs (section 12) |
| `/proc/kallsyms` | kernel symbol addresses | Zeroed for non-root when `kptr_restrict=1` (KASLR) |

Mount `/proc` with `hidepid=invisible` (or `2`) on multi-user hosts so that users can't see each other's processes.

Decoding capabilities from `/proc`:

```bash
$ grep Cap /proc/self/status
CapInh: 0000000000000000
CapPrm: 000001ffffffffff     ← root: everything
CapEff: 000001ffffffffff
CapBnd: 000001ffffffffff
$ capsh --decode=00000000a80425fb    # Docker's default set
0x00000000a80425fb=cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
```

---

## 6. Environment, PATH and command execution

How a command name becomes a file:

```
 execvp("ls") / system("ls") / sh "ls"
     │ contains '/'?  yes → use as is (relative to cwd!)
     │ no → for dir in $PATH.split(":"):      "" or "." entries mean the CURRENT DIRECTORY
     │          try execve(dir + "/ls")        first hit wins
```

Rules that follow:
1. **Never put `.` or an empty entry in PATH** (`PATH=:/usr/bin` and `PATH=/usr/bin:` both include cwd). Running anything in a directory someone else controls then runs their binaries.
2. **No user-writable directory may precede system directories in any privileged context's PATH.** That includes root's shell profile, cron's `PATH=` line, systemd units' `Environment=PATH=`, Dockerfile `ENV PATH`, and CI runners.
3. **Privileged code uses absolute paths and an explicit environment** (lab 03.1).
4. **sudo's `secure_path`** resets PATH for commands run via sudo. Don't `env_keep` PATH, `LD_*`, `PYTHONPATH` and similar.

Other environment variables that change program behavior:

| Variable | Affects |
|---|---|
| `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT` | Dynamic loader: inject a shared library (ignored in secure-exec mode) |
| `IFS` | Shell word splitting (historic setuid attacks) |
| `ENV`, `BASH_ENV` | Startup file run by non-interactive shells |
| `PYTHONPATH`, `PYTHONSTARTUP`, `PERL5LIB`, `PERL5OPT`, `RUBYOPT`, `NODE_OPTIONS` | Interpreter module search/startup → code execution |
| `GIT_SSH_COMMAND`, `GIT_CONFIG_*`, `EDITOR`, `PAGER`, `LESSOPEN` | Tools that spawn other programs |
| `TMPDIR`, `HOME`, `XDG_*` | Where programs write and read config |
| `GCONV_PATH`, `LOCPATH`, `NLSPATH` | Locale/charset modules (PwnKit used `GCONV_PATH`) |

---

## 7. Local privilege escalation: the classic paths

After an initial foothold (a web shell, an RCE in a service, a stolen low-privilege SSH key), an attacker enumerates the host for these. So should you (lab 03.3).

| Path | What's wrong | Why it leads to root | Fix |
|---|---|---|---|
| Writable `/etc/passwd` | Mode 0666 / wrong owner | Add a uid-0 account | 0644 root |
| Readable `/etc/shadow` | Mode 0644 | Offline cracking of hashes | 0640 root:shadow, strong hashes (yescrypt) |
| `sudo` NOPASSWD for shell-capable programs | `vim`, `less`, `find`, `awk`, `python`, `tar`, `git`… | They can spawn a shell as root (GTFOBins) | Exact command + fixed args; `sudoedit` for editing |
| sudo wildcards | `/usr/bin/rsync *` | Attacker-chosen arguments (`-e sh`) | No wildcards; wrapper scripts with validation |
| sudo `env_keep` of dangerous vars | `LD_PRELOAD`, `PYTHONPATH` | Library/module injection into the root process | `env_reset`, `secure_path` (the defaults) |
| Root cron job running a writable script, or a script in a writable dir | 0777 script, or dir writable by others | Edit the script, wait | Root-owned 0755 scripts and directories |
| Root cron/scripts using relative commands with a writable PATH dir | `PATH=/opt/tools:...` with 0777 `/opt/tools` | Plant a binary with the same name | Absolute paths; fix PATH |
| Wildcards in root scripts | `tar czf backup.tgz *` in a user-writable dir | Files named `--checkpoint-action=exec=sh x.sh` become options | Use `--` and `./*` |
| Non-standard setuid binaries | A setuid copy of `find`, a custom SUID helper | Shell escape or bugs in custom code | Remove setuid; use capabilities or a privileged service with an API |
| Dangerous file capabilities | `cap_setuid+ep` on python | `os.setuid(0)` | Remove; grant narrow caps to specific binaries only |
| Dangerous groups | `docker`, `lxd`, `disk`, `adm`, `shadow` | Docker socket = root; raw disk; logs; hashes | Don't add users; rootless Docker |
| Writable systemd units/timers | Unit file 0666 | Change `ExecStart` | Root-owned 0644 |
| NFS `no_root_squash` | Remote root keeps root on the share | Create a setuid binary from another host | `root_squash` (default) |
| Credentials on disk | `.bash_history`, `.env`, `~/.aws/credentials`, config files | Reuse for root or other hosts | Secrets managers, short-lived creds |
| Kernel vulnerabilities | Unpatched kernel | Exploit the kernel itself (Dirty COW, Dirty Pipe, nf_tables UAFs) | Patch, reduce attack surface (section 10) |

### 7.1 TOCTOU races on files

**How it works:** a program checks a property of a *path* (exists, is a regular file, is owned by the user, the user may write it), then uses the *path* again. Between the two system calls, anyone who controls a directory on that path can replace what the name points to.

**Vulnerable code (lab 03.2):**

```c
if (access(path, W_OK) != 0) return 1;              // check #1 (by name)
lstat(path, &st);                                   // check #2 (by name)
if (!S_ISREG(st.st_mode) || st.st_uid != getuid()) return 1;
/* ... window ... */
int fd = open(path, O_WRONLY | O_APPEND);           // use (by name, follows symlinks)
```

**Exploit:** wait for the check to pass, swap the file for a symlink to the target, let the helper continue. Also: a hard link to the target passes all checks without any race (`st_nlink == 2` is the only tell).

```
  [swap    ] helper: CHECKED .../spool/me.log | WROTE -> protected file MODIFIED
  [hardlink] helper: CHECKED .../spool/me.log | WROTE -> protected file MODIFIED
```

**Patched code:**

```c
int dirfd = open(spooldir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
int fd = openat(dirfd, name, O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC);  // no symlinks
fstat(fd, &st);                                                              // the object we hold
if (!S_ISREG(st.st_mode) || st.st_uid != getuid() || st.st_nlink != 1) refuse();
write(fd, ...);                                                              // same object
```

**Why it works:** the check and the use are bound to one open file description; renaming or relinking the name afterwards changes nothing.

**What it doesn't cover:** races on deeper paths (use `openat2()` with `RESOLVE_BENEATH`/`RESOLVE_NO_SYMLINKS`) and the general need to drop to the caller's uid in setuid code.

**Detecting it:** kernel protections `fs.protected_symlinks=1`, `fs.protected_hardlinks=1`, `fs.protected_regular=2`, `fs.protected_fifos=2` stop the most common forms in sticky world-writable directories like `/tmp`. Code review flags `access()`+`open()` and `stat()`+`open()` pairs, and predictable temp file names (use `mkstemp()` or `O_TMPFILE`).

### 7.2 sudo in depth

```
# /etc/sudoers.d/deploy  (edit with visudo -f; syntax errors can lock you out)
Defaults   env_reset, secure_path="/usr/sbin:/usr/bin:/sbin:/bin", use_pty, logfile=/var/log/sudo.log
deploy     ALL=(root) NOPASSWD: /usr/bin/systemctl restart app.service
%oncall    ALL=(root) /usr/bin/journalctl -u app.service --no-pager
alice      ALL=(root) sudoedit /etc/app/config.yaml
```

Rules of thumb: name commands by absolute path with exact arguments; never allow editors, pagers, interpreters, `tar`/`zip`/`find`/`git` and friends; use `sudoedit` for editing (it edits a copy as the user, then copies it back as root); `use_pty` stops some tty-hijacking tricks; log sudo I/O for auditing; prefer short-lived just-in-time elevation over standing NOPASSWD.

### 7.3 cron and systemd timers

Root cron jobs live in `/etc/crontab`, `/etc/cron.d/*`, `/etc/cron.{hourly,daily,...}/` and `crontab -u root`. Each runs a command with a minimal environment (`PATH=/usr/bin:/bin` unless the file sets `PATH=`). Every file, script, interpreter, library and directory that such a job touches must be writable only by root. The same applies to systemd timers and services (`systemctl list-timers`, `systemd-analyze security <unit>`).

---

## 8. Namespaces and cgroups (what containers are made of)

A "container" isn't a kernel object. It's a regular process with:
- its own **namespaces** (what it can *see*),
- a **cgroup** (how much it can *use*),
- reduced **capabilities**, a **seccomp** filter and an **LSM profile** (what it can *do*),
- a different **root filesystem** (`pivot_root` into an image).

### 8.1 Namespaces

| Namespace | Isolates | Flag | Security note |
|---|---|---|---|
| mnt | Mount table | `CLONE_NEWNS` | Own root fs; host paths visible only if mounted in |
| pid | Process IDs | `CLONE_NEWPID` | Container sees itself as pid 1; can't signal host processes |
| net | Interfaces, routes, iptables, ports | `CLONE_NEWNET` | `--net=host` removes it: container sees host interfaces and localhost services |
| uts | Hostname | `CLONE_NEWUTS` | Cosmetic |
| ipc | SysV IPC, POSIX message queues | `CLONE_NEWIPC` | Shared memory isolation |
| user | uid/gid mappings, capabilities | `CLONE_NEWUSER` | Root *in* the namespace maps to an unprivileged uid outside; but unprivileged user namespaces greatly expand kernel attack surface |
| cgroup | View of the cgroup tree | `CLONE_NEWCGROUP` | Hides host cgroup paths |
| time | Clock offsets | `CLONE_NEWTIME` | Rarely security-relevant |

Try them (root in a VM):

```bash
unshare --pid --fork --mount-proc bash     # new pid namespace: `ps` shows only this shell as pid 1
unshare --net bash; ip link                 # only `lo`, and it's down
unshare --user --map-root-user bash; id     # uid=0(root) ... but only inside this namespace
lsns                                         # list namespaces on the host
nsenter -t <pid> -a                          # enter all namespaces of a process (debugging, and escapes)
```

**User namespaces** deserve a special note. Inside one, a process can hold *all capabilities relative to that namespace*. That's what makes rootless containers possible. It also means an unprivileged user can reach kernel code paths that used to require real root (mounting some filesystems, creating netfilter tables), and many recent kernel privilege escalations (several nf_tables bugs) started from an unprivileged user namespace. Some distributions restrict them (`kernel.unprivileged_userns_clone=0` on Debian; AppArmor-based restrictions on Ubuntu 24.04+).

### 8.2 cgroups (v2)

Control groups account for and limit resources for a set of processes: CPU, memory, I/O, number of pids, and device access (via BPF in v2).

```
/sys/fs/cgroup/
└── system.slice/
    └── app.service/
        ├── memory.max        512M      ← OOM-kill above this, instead of taking the host down
        ├── pids.max          256       ← stops fork bombs
        ├── cpu.max           50000 100000   ← 50% of one CPU
        └── cgroup.procs      4242 4243
```

Security relevance: availability (stop one tenant/container from starving others), and escape history: cgroup v1's `release_agent` file ran a host-side program when a cgroup emptied, which gave privileged containers a well-known escape (CVE-2022-0492 for cases with insufficient checks). Cgroup v2 has no release_agent.

---

## 9. seccomp, AppArmor and SELinux

### 9.1 seccomp-bpf

seccomp lets a process install a **BPF filter that runs on every syscall** it (and its children) makes, and allow, deny (`EPERM`), kill, trap or notify based on the syscall number and (non-pointer) arguments. Once installed it can't be removed. Installing one requires `CAP_SYS_ADMIN` or `no_new_privs`.

```c
#include <seccomp.h>   // libseccomp
scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL_PROCESS);   // default: kill
seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(read), 0);
seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(write), 0);
seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(exit_group), 0);
seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(openat), 1,
                 SCMP_A2(SCMP_CMP_MASKED_EQ, O_ACCMODE, O_RDONLY));   // read-only opens only
prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);    // required for unprivileged processes
seccomp_load(ctx);
```

Docker's default profile blocks about 44 syscalls (`kexec_load`, `init_module`, `mount`, `ptrace` on older kernels, `keyctl`, `bpf`, `userfaultfd`, `unshare` with user ns…). Kubernetes uses `seccompProfile: RuntimeDefault` (the `SeccompDefault` kubelet feature, GA since 1.27, makes it the default only if the kubelet runs with `--seccomp-default`; otherwise pods run Unconfined, so set it explicitly). Limits: seccomp can't dereference pointers (it can't see the *path* in `openat`), so it reduces kernel attack surface rather than enforcing file policy.

**`no_new_privs`:** `prctl(PR_SET_NO_NEW_PRIVS, 1)` makes `execve` unable to grant privileges: setuid bits and file capabilities are ignored for this process and its children. systemd: `NoNewPrivileges=yes`; Kubernetes: `allowPrivilegeEscalation: false`; Docker: `--security-opt no-new-privileges`. It neutralizes whole classes of setuid-based escalations inside a service or container.

### 9.2 Linux Security Modules: AppArmor and SELinux

DAC lets owners decide. **Mandatory access control (MAC)** lets a system policy decide, even over root.

| | AppArmor | SELinux |
|---|---|---|
| Model | Path-based profiles per program | Label-based type enforcement: every process and object has a context `user:role:type:level` |
| Default on | Ubuntu, Debian, SUSE | RHEL, Fedora, Android |
| Policy example | `/usr/sbin/nginx { /var/www/** r, /var/log/nginx/* w, network inet tcp, deny /etc/shadow r, }` | `allow httpd_t httpd_sys_content_t:file { read open getattr };` |
| Strengths | Easy to write and read | Fine-grained, robust to path tricks (labels follow inodes), MLS/MCS for multi-tenant |
| Weaknesses | Paths can be confused by hard links/bind mounts | Steep learning curve; often switched to permissive "to make it work" |
| Debug | `aa-status`, `aa-complain`, `/var/log/syslog` DENIED lines | `getenforce`, `ausearch -m avc`, `audit2why`, `sealert` |

For containers, MAC is a strong second wall: Docker's default AppArmor profile denies writes to `/proc/sys`, mount, and more. SELinux's MCS gives every container a unique category pair (`s0:c123,c456`), so a process escaping one container still can't read another container's files.

> **Pitfall:** `setenforce 0` / disabling AppArmor because "the app didn't work" is extremely common. Use complain/permissive mode for a single domain, read the denials, and write the rule.

---

## 10. Kernel attack surface

The kernel is a shared, privileged, memory-unsafe component that every process can talk to. One kernel bug reachable from inside a container is usually a full host compromise, because all containers share the kernel.

**Where the attack surface is:**
- **Syscalls** (~450 on x86-64), especially complex subsystems: netfilter (`nf_tables`), io_uring, BPF, user namespaces + filesystem mounting, keyrings, perf, `userfaultfd`.
- **Device drivers and ioctls** (`/dev/*`): GPU drivers, `/dev/kvm`, vendor drivers.
- **Filesystems and parsers:** mounting attacker-supplied images (USB, loop devices), network protocols in the kernel (SMB, NFS, TIPC, Bluetooth, Wi-Fi).
- **Hardware interfaces:** DMA (Thunderbolt), side channels (Spectre/Meltdown class).

**Notable examples:** Dirty COW (CVE-2016-5195, a race in copy-on-write that allowed writing read-only files), Dirty Pipe (CVE-2022-0847, uninitialized pipe buffer flags allowed overwriting read-only files, even setuid binaries), many `nf_tables` use-after-frees (2022-2024) reachable through unprivileged user namespaces, and io_uring bugs (Google disabled io_uring in ChromeOS and in production servers for this reason).

**How the attack surface is reduced:**

| Control | What it does |
|---|---|
| Patch quickly (livepatch where needed) | Closes known bugs; the most important control |
| seccomp (`RuntimeDefault`, custom profiles) | Removes syscalls the workload doesn't need |
| Disable unprivileged user namespaces / BPF | `kernel.unprivileged_bpf_disabled=1`; userns restrictions |
| `kernel.io_uring_disabled=2` (6.6+) | Turns io_uring off where unused |
| Module loading lockdown | `kernel.modules_disabled=1` after boot; blacklist unused modules (`install dccp /bin/false`) |
| Kernel lockdown mode, Secure Boot | Stops root from modifying the running kernel |
| KASLR, `kptr_restrict`, `dmesg_restrict` | Make kernel exploits harder (hide addresses) |
| Kernel self-protection (KSPP options) | Stack protector, `CONFIG_HARDENED_USERCOPY`, `INIT_ON_ALLOC`, CFI (Module 04 covers these mitigations) |
| Sandboxed runtimes (gVisor, Kata/Firecracker microVMs) | Put a second kernel (user-space or VM) between untrusted code and the host kernel |

> **In production:** if you run untrusted code (CI jobs from forks, customer code, AI agent sandboxes), a plain container is **not** a sufficient boundary, because of the shared kernel. Use gVisor, Firecracker/Kata microVMs, or separate VMs.

---

## 11. Putting it together: what can a compromised process do?

A worked assessment, for a Node.js web service that's been compromised via RCE:

```
$ cat /proc/self/status | grep -E 'Uid|Cap(Eff|Bnd)|NoNewPrivs|Seccomp'
Uid:    0 0 0 0                     ← root in the container: bad
CapEff: 00000000a80425fb            ← Docker default caps incl. CAP_NET_RAW, CAP_SETUID, CAP_DAC_OVERRIDE
NoNewPrivs: 0
Seccomp: 2                          ← a filter is installed (Docker default)
$ cat /proc/self/mountinfo | grep -E 'docker.sock|/host'
... /var/run/docker.sock ...        ← host's Docker socket mounted in: container escape = trivial
$ ls -la /var/run/secrets/kubernetes.io/serviceaccount/   ← K8s token: what can it do? (Module 14)
$ env | grep -i -E 'key|token|secret|password'            ← secrets in env
```

Each line maps to a control: run as non-root (`USER 10001`), drop all capabilities, `no_new_privs`, keep seccomp, never mount the Docker socket, don't auto-mount service account tokens that aren't needed, and keep secrets out of environment variables.

---

## 12. Hardening checklist

**Accounts and authentication**
- [ ] No accounts with uid 0 other than root; no empty passwords (`awk -F: '($2==""){print}' /etc/shadow`)
- [ ] SSH: `PermitRootLogin no`, `PasswordAuthentication no`, key-based or certificate-based auth, `AllowGroups`, MFA for bastions
- [ ] sudo: no `NOPASSWD: ALL`, no shell-capable commands, `env_reset`, `secure_path`, `use_pty`, logging
- [ ] Remove users from `docker`, `lxd`, `disk`, `adm` unless required

**Filesystem**
- [ ] `/etc/passwd` 0644, `/etc/shadow` 0640, `/etc/sudoers*` 0440, all root-owned
- [ ] No world-writable files outside `/tmp`-like dirs: `find / -xdev -type f -perm -0002`
- [ ] Inventory setuid/setgid binaries and remove unneeded ones: `find / -xdev -perm -4000 -o -perm -2000`
- [ ] Inventory file capabilities: `getcap -r / 2>/dev/null`
- [ ] Mount options: `/tmp`, `/var/tmp`, `/dev/shm` with `nodev,nosuid,noexec`; data partitions `nosuid,nodev`
- [ ] Cron and systemd units and everything they execute: root-owned, not writable by others

**Kernel (sysctl)**
```
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1          # 2 or 3 on servers that never debug
kernel.unprivileged_bpf_disabled = 1
kernel.kexec_load_disabled = 1
kernel.io_uring_disabled = 2          # if unused (Linux 6.6+)
kernel.randomize_va_space = 2
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.protected_regular = 2
fs.protected_fifos = 2
fs.suid_dumpable = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.tcp_syncookies = 1
```

**Services (systemd)**
```ini
[Service]
User=app
DynamicUser=yes                # or a dedicated user
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
ProtectSystem=strict           # / read-only except listed paths
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
SystemCallArchitectures=native
ReadWritePaths=/var/lib/app
```
Check a unit's exposure score with `systemd-analyze security app.service`.

**Containers** (more in Module 14)
- [ ] Non-root `USER`, read-only root filesystem, drop ALL capabilities, `no-new-privileges`, seccomp RuntimeDefault, AppArmor/SELinux enabled
- [ ] Never `--privileged`, never mount `/var/run/docker.sock` or host `/`, avoid `hostPID`/`hostNetwork`
- [ ] Minimal images (distroless), no shells or package managers in production images

**Operations**
- [ ] Automatic security updates or a fast patch SLA, kernel included (with reboots or livepatch)
- [ ] auditd/eBPF telemetry shipped off-host (execve, setuid changes, module loads, writes to `/etc`)
- [ ] File-integrity monitoring on critical files
- [ ] Regular privesc audits (lab 03.3, Lynis, OpenSCAP CIS profiles)

---

## Defense-in-depth summary

| Control | Layer | Stops what | Does NOT stop what |
|---|---|---|---|
| Non-root service users | Credentials | Direct root-level damage after app compromise | Escalation via misconfig or kernel bugs |
| Dropping capabilities | Credentials | Use of specific root powers (raw sockets, mount, setuid…) | Bugs in code that keeps the remaining capabilities |
| `no_new_privs` | Credentials | Gaining privilege via setuid/file-cap binaries | Kernel exploits; already-privileged processes |
| Correct file permissions/ownership | DAC | Tampering with credentials, cron scripts, units, PATH dirs | Processes with `CAP_DAC_OVERRIDE` or root |
| sudo with exact commands | Policy | Shell escapes, arbitrary root commands | Bugs in the allowed command; sudo vulnerabilities |
| `execve` + absolute paths + clean env | Code | PATH/environment hijacking (lab 03.1) | Writable system binaries/directories |
| `openat`/`O_NOFOLLOW`/`fstat` | Code | Symlink/hard-link TOCTOU (lab 03.2) | Races in other resources (PIDs, signals, IPC) |
| `fs.protected_*` sysctls | Kernel | Common /tmp symlink/hardlink/FIFO attacks | Races in non-sticky directories the attacker controls |
| Namespaces | Kernel | Visibility of host processes, mounts, network | Kernel bugs; misconfiguration (host mounts, `--net=host`) |
| cgroups | Kernel | Resource exhaustion, fork bombs | Confidentiality/integrity attacks |
| seccomp | Kernel | Reaching unneeded syscalls (attack surface) | Bugs in allowed syscalls; file-level policy |
| AppArmor/SELinux | Kernel (MAC) | Access outside the profile even as root | Kernel exploits; overly broad profiles; permissive mode |
| Patching + kernel hardening | Kernel | Known kernel bugs; exploit reliability | 0-days |
| gVisor/microVMs | Architecture | Host kernel exposure to untrusted code | Bugs in the sandbox/hypervisor (much smaller surface) |
| auditd/eBPF + FIM | Detection | Undetected persistence and tampering | Attackers who disable telemetry first (ship logs off-host) |

---

## Common mistakes engineers make

1. **Running services as root "because it needs port 80".** Use `CAP_NET_BIND_SERVICE` or a reverse proxy.
2. **Calling `system()`/`popen()`/`shell=True`** in code that runs with privilege, or with any user input.
3. **Checking a path, then using it** (`access`/`stat` then `open`), and creating temp files with predictable names.
4. **Forgetting `O_CLOEXEC`**, which leaks privileged file descriptors into child processes.
5. **Secrets in argv or environment variables**, visible via `/proc`, `ps`, crash dumps and child processes.
6. **Broad sudo rules** (`NOPASSWD: ALL`, editors, interpreters, wildcards) handed out for convenience.
7. **Adding developers to the `docker` group** without realizing that it's root.
8. **`chmod 777` to fix a permission error**, especially on directories in PATH or on scripts run by cron.
9. **Disabling SELinux/AppArmor** instead of fixing the policy.
10. **Treating containers as a security boundary for untrusted code** while sharing the host kernel.
11. **Not patching kernels** because rebooting is inconvenient.
12. **Assuming `/tmp` is private.** It's shared by all users unless `PrivateTmp=yes` or per-user tmp is used.

---

## Labs

| Lab | What you do | Difficulty | Time |
|---|---|---|---|
| [03.1 PATH hijacking via system()](labs/path-hijack/LAB.md) | Hijack `system("ls")` through PATH in your own user context; patch with `execve`, an absolute path and a clean environment | Easy | 1 h |
| [03.2 TOCTOU symlink race](labs/toctou-symlink/LAB.md) | Make a check-then-open helper write outside the file it checked (swap and hard-link variants); patch with `openat`/`O_NOFOLLOW`/`fstat` | Medium | 1-2 h |
| [03.3 Privesc enumeration](labs/privesc-enum/LAB.md) | Audit a fake misconfigured host tree for escalation paths, compare with a hardened one, extend the checks | Easy-Medium | 1-2 h |

Run all checks: `make test-labs M=03`.

---

## Interview questions

<details>
<summary><b>1. What's the difference between real, effective and saved uid? Why does the saved uid exist?</b></summary>

Real uid is who started the process; effective uid is what most permission checks use; saved set-uid holds the effective uid from exec so that a setuid program can temporarily drop privilege (set euid to ruid) and later regain it (set euid back to the saved value). To drop privileges permanently, set all three (`setresuid(r, r, r)`), and verify that the drop succeeded: ignoring a failed `setuid()` return value has caused real vulnerabilities.
</details>

<details>
<summary><b>2. Explain how Linux decides whether a process can open a file for writing.</b></summary>

Path resolution first: every directory component needs search (x) permission for the process, and symlinks are followed subject to `fs.protected_symlinks`. Then DAC on the final inode: if euid (fsuid) equals the owner, the owner bits decide; else if the process's egid or supplementary groups include the file's group, the group bits; else the other bits. POSIX ACLs refine this. `CAP_DAC_OVERRIDE` bypasses it (`CAP_FOWNER` for owner-only operations). Then LSM hooks (AppArmor/SELinux) can still deny. Mount flags matter too (read-only mounts). seccomp may have blocked the syscall before any of this.
</details>

<details>
<summary><b>3. Why is a setuid-root program a security boundary, and what inputs does an attacker control?</b></summary>

It runs with root's privileges but is started by an unprivileged user, so it must treat everything from the caller as hostile: argv (including argv[0]), environment variables, inherited file descriptors (including closed 0/1/2), current directory, umask, resource limits, signals, and the state of the file system (symlinks, races). The loader's secure-execution mode only sanitizes some environment variables for the loader itself.
</details>

<details>
<summary><b>4. What's wrong with calling system() from a privileged program, and how do you fix it?</b></summary>

`system()` runs `/bin/sh -c` with the inherited environment, so command lookup uses the caller's PATH (and shell variables like IFS/ENV may matter). Any user input in the string also gives shell injection. Fix: `fork` + `execve` (or `posix_spawn`) with an absolute path, an argv array (no shell parsing), and a minimal explicit environment. Drop privileges before running anything that doesn't need them.
</details>

<details>
<summary><b>5. Explain a TOCTOU vulnerability and the correct way to avoid it on file systems.</b></summary>

Time-of-check to time-of-use: a property is checked on a name, then the name is resolved again for the use, and the object behind the name changes in between (symlink swap, rename, hard link). Fix by operating on file descriptors: open once with `O_NOFOLLOW` (and `openat` relative to a trusted directory fd, or `openat2` with `RESOLVE_*` flags), then check properties with `fstat` on that fd and use the same fd. For setuid code, drop to the user's uid during the open so that the kernel does the access check. Use `mkstemp`/`O_TMPFILE` for temp files.
</details>

<details>
<summary><b>6. What are Linux capabilities? Name three that are effectively root.</b></summary>

Root's privileges split into ~41 units that can be granted to processes or files independently. Effectively root: `CAP_SYS_ADMIN` (mount, namespaces, many more), `CAP_SETUID` (become uid 0), `CAP_DAC_OVERRIDE` (write any file, e.g. /etc/shadow), `CAP_SYS_MODULE` (load kernel code), `CAP_SYS_PTRACE` (inject into root processes). Grant narrow ones like `CAP_NET_BIND_SERVICE` instead of running as root.
</details>

<details>
<summary><b>7. What does no_new_privs do and why do container runtimes set it?</b></summary>

`PR_SET_NO_NEW_PRIVS` makes it impossible for this process and its descendants to gain privileges through `execve`: setuid/setgid bits and file capabilities are ignored. It's also required for unprivileged seccomp. In containers (`allowPrivilegeEscalation: false`) it stops a compromised non-root process from escalating via any setuid binary in the image.
</details>

<details>
<summary><b>8. A developer asks to be added to the docker group to avoid typing sudo. What do you say?</b></summary>

The docker group grants access to the Docker daemon's socket, and the daemon runs as root and will start containers that mount the host's root filesystem or run privileged. Docker group membership is root on that host without auditing or a password. Alternatives: rootless Docker or Podman, a remote build service, or sudo for specific docker commands with logging.
</details>

<details>
<summary><b>9. What's the difference between namespaces and cgroups?</b></summary>

Namespaces control what a process can *see*: its own pid tree, mounts, network stack, hostname, IPC, user/uid mappings. cgroups control what it can *use*: CPU, memory, I/O, pids, devices. Neither restricts what syscalls do with what's visible. That's capabilities, seccomp and LSMs. And none of them protect against kernel bugs.
</details>

<details>
<summary><b>10. Why is a container not a strong boundary for running untrusted code? What do you use instead?</b></summary>

All containers share the host kernel, so any kernel vulnerability reachable through allowed syscalls (and the syscall surface is large) gives host compromise. Misconfigurations (privileged mode, host mounts, the Docker socket, extra capabilities) make it worse. For untrusted code, add a second kernel boundary: gVisor (a user-space kernel intercepting syscalls) or microVMs (Firecracker, Kata), or full VMs, plus tight seccomp profiles.
</details>

<details>
<summary><b>11. What is seccomp-bpf and what are its limits?</b></summary>

A per-process BPF filter evaluated on every syscall, based on the syscall number and register arguments, with actions like allow, errno, kill, trap, log or user notification. It's irrevocable and inherited. Limits: it can't inspect memory behind pointers (paths, buffers), so it can't express "may open only /etc/app.conf". Those decisions belong to LSMs or landlock. Allowlists are hard to maintain for complex programs, so most deployments use a default-deny of known-dangerous syscalls (Docker's default) rather than per-app allowlists.
</details>

<details>
<summary><b>12. Compare AppArmor and SELinux.</b></summary>

Both are LSM-based mandatory access control. AppArmor uses per-program profiles keyed on file paths: easy to write, but path-based rules can be confused by hard links and bind mounts. SELinux labels every subject and object and writes rules between types: more expressive and robust (labels follow inodes), supports MLS/MCS (used to separate containers from each other), but it's harder to learn, so it's often disabled. Either one, enforced, is a strong second line of defense, even against root.
</details>

<details>
<summary><b>13. You get a shell as www-data on a Linux server during an authorized test. What do you check first to escalate?</b></summary>

`id` and groups (docker, lxd, adm, disk); `sudo -l`; kernel version and distribution patch level; setuid/setgid binaries and file capabilities; cron jobs, systemd timers and the writability of what they run; writable files and directories in PATH or in services' paths; credentials in config files, environment, history, the web app's config (DB passwords reused for root); internal services listening on localhost (`ss -lntp`); mounted shares (NFS `no_root_squash`); container indicators (`/.dockerenv`, cgroup paths, mounted sockets). Report each as a finding with a fix.
</details>

<details>
<summary><b>14. Why should secrets not be passed in environment variables or command-line arguments?</b></summary>

Arguments are visible to every user via `/proc/<pid>/cmdline` and `ps`. Environment variables are readable via `/proc/<pid>/environ` by the same user and root, are inherited by every child process (including shells spawned by an RCE), and often end up in crash dumps, debug pages (`/env` endpoints, phpinfo) and logs. Prefer files with tight permissions, mounted secrets, or fetching from a secrets manager at runtime with short-lived credentials.
</details>

<details>
<summary><b>15. What are user namespaces, and why do some distributions restrict unprivileged use of them?</b></summary>

They map uids/gids so that a process can be uid 0 with full capabilities *inside* the namespace while being unprivileged outside. That enables rootless containers. But it also exposes kernel code that used to need real root (mounting certain filesystems, netfilter configuration, etc.) to any local user, and many recent kernel privilege escalations used exactly that path. Restricting them (sysctls, AppArmor userns restrictions) reduces kernel attack surface on hosts that don't need them.
</details>

<details>
<summary><b>16. How would you harden a systemd service running a web application?</b></summary>

Dedicated or dynamic user, `NoNewPrivileges=yes`, minimal `CapabilityBoundingSet` (only `CAP_NET_BIND_SERVICE` if needed), `ProtectSystem=strict` with explicit `ReadWritePaths`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `ProtectKernel*`, `RestrictNamespaces`, `RestrictSUIDSGID`, `MemoryDenyWriteExecute` where the runtime allows it, `SystemCallFilter=@system-service`, resource limits (`MemoryMax`, `TasksMax`), and check it with `systemd-analyze security`. Add an AppArmor/SELinux profile.
</details>

<details>
<summary><b>17. What is Dirty Pipe and why was it significant?</b></summary>

CVE-2022-0847: the pipe buffer `flags` field wasn't initialized when pages were spliced into a pipe, so a `PIPE_BUF_FLAG_CAN_MERGE` flag could remain set on a page-cache page. A later write to the pipe then wrote into the page cache of a file opened read-only. Any user could overwrite read-only files, including setuid binaries or `/etc/passwd`, to get root. It was simple, reliable, affected Linux 5.8+ and Android, and worked from containers, which is why kernel patching and reducing kernel exposure are first-class controls.
</details>

---

## Further reading

- Michael Kerrisk, *The Linux Programming Interface* (No Starch, 2010), chapters 9 (credentials), 15 (file attributes), 38-39 (secure privileged programs, capabilities).
- `man 7 credentials`, `man 7 capabilities`, `man 7 namespaces`, `man 7 user_namespaces`, `man 7 cgroups`, `man 2 seccomp`, `man 2 openat2`, `man 8 ld.so` (secure-execution mode), `man 5 sudoers`, `man 5 systemd.exec`.
- Matt Bishop, "How to Write a Setuid Program" (1987), and David Wheeler, *Secure Programming HOWTO*.
- Chen, Wagner & Dean, "Setuid Demystified" (USENIX Security 2002).
- GTFOBins: <https://gtfobins.github.io/>.
- Max Kellermann, ["The Dirty Pipe Vulnerability"](https://dirtypipe.cm4all.com/) (2022).
- Kernel Self-Protection Project: <https://kspp.github.io/>; `kernel-hardening-checker`.
- CIS Benchmarks for Linux distributions; Lynis; OpenSCAP.
- Docker's default seccomp profile and the Kubernetes Pod Security Standards (Module 14).

---

## Ethics & legal note

Privilege-escalation techniques are for systems you own or are explicitly authorized to test: your own VMs, the labs in this book, CTF machines, and penetration tests with written scope. The labs here are designed to show each mechanism safely, in your own user context and in fake file trees in temp directories. Using these techniques on shared machines (a university server, an employer's host you weren't asked to assess, a cloud instance that isn't yours) is unauthorized access, even if you "only looked". When you find an escalation path in a system you're responsible for, fix it and report it through the proper channel.
