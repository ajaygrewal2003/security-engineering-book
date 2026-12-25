# Module 03 cheat sheet: Linux & OS internals for security

> Plain-English notes for [Module 03](../modules/03-linux-os-internals/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every important fact, number, command and lab answer is here, explained simply.
>
> **Spoiler note:** the lab answers (part 4) are written out in full.

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [The kernel is the reference monitor (README §1)](#31-the-kernel-is-the-reference-monitor-readme-1)
   - [Processes, users and groups (§2)](#32-processes-users-and-groups-readme-2)
   - [File permissions (§3)](#33-file-permissions-readme-3)
   - [setuid, setgid and capabilities (§4)](#34-setuid-setgid-and-capabilities-readme-4)
   - [Syscalls and /proc (§5)](#35-syscalls-and-proc-readme-5)
   - [Environment, PATH and command execution (§6)](#36-environment-path-and-command-execution-readme-6)
   - [Local privilege escalation: the classic paths (§7)](#37-local-privilege-escalation-the-classic-paths-readme-7)
   - [Namespaces and cgroups (§8)](#38-namespaces-and-cgroups-readme-8)
   - [seccomp, AppArmor and SELinux (§9)](#39-seccomp-apparmor-and-selinux-readme-9)
   - [Kernel attack surface (§10)](#310-kernel-attack-surface-readme-10)
   - [What can a compromised process do? (§11)](#311-what-can-a-compromised-process-do-readme-11)
   - [Hardening checklist (§12)](#312-hardening-checklist-readme-12)
   - [Further reading and ethics](#313-further-reading-and-ethics)
4. [Labs, with full answers](#4-labs-with-full-answers)
   - [Lab 03.1: PATH hijacking through system()](#lab-031-path-hijacking-through-system)
   - [Lab 03.2: TOCTOU symlink race](#lab-032-toctou-symlink-race)
   - [Lab 03.3: Privilege-escalation enumeration](#lab-033-privilege-escalation-enumeration)
   - [Project 03 (portfolio)](#project-03-portfolio-host-and-container-hardening-auditor)
5. [Commands to remember](#5-commands-to-remember)
6. [Defense in depth](#6-defense-in-depth)
7. [Common mistakes](#7-common-mistakes)
8. [Interview questions, with short answers](#8-interview-questions-with-short-answers)
9. [If you remember nothing else](#9-if-you-remember-nothing-else)

---

## 1. What this module is about

Your code always runs as a **process**. That process runs as some **user**, holds some **powers** (capabilities), has some **open files**, sees some **view** of the system (namespaces) and may have a **filter** on what it can ask the kernel (seccomp). Each of those is a security boundary that someone configured, or forgot to.

When an attacker gets code execution in your web app, they always ask two questions:
1. "What can **this process** do?"
2. "How do I become a **more powerful** process?" (this is called **privilege escalation**)

This module explains how Linux answers both. It covers who a process is (user IDs, groups, setuid, capabilities), how file permissions are decided, how to watch a program talk to the kernel (`strace`, `/proc`), the classic ways a normal user becomes root (PATH hijacks, bad sudo rules, bad cron jobs, TOCTOU races), and the building blocks of containers (namespaces, cgroups, seccomp, AppArmor/SELinux). It ends with a hardening checklist.

> **The one big idea:** anything a more-privileged program **runs, reads or trusts** must be controllable only by someone at least as privileged. Almost every Linux privilege escalation is a place where a low-privilege user can influence something root uses: its PATH, its environment, a script it runs, a file name it checks, a socket it listens on.

**Before this module:** Module 01 (trust boundaries). Be comfortable at a Linux shell and able to read basic C. Tools: `gcc`, `strace`, `python3`. Optional: `ltrace`, `auditd`, `bpftrace`, `getcap`/`setcap`, `unshare`, `nsenter`. Use a disposable VM or container; several exercises need root inside it.

**After this module you should be able to:**
- Explain the process credential model: real/effective/saved uids, supplementary groups, setuid/setgid, capabilities.
- Explain how file permissions are evaluated (mode bits, sticky/setgid directories, ACLs, umask) and predict yes/no for an access.
- Trace a program's syscalls and read its state from `/proc`.
- Exploit a `system()` PATH hijack and a TOCTOU symlink race, and patch both correctly.
- Audit a host for privilege-escalation paths (sudo, cron, setuid, capabilities, writable PATH, dangerous groups).
- Explain namespaces, cgroups, seccomp-bpf, AppArmor and SELinux, and what each does and doesn't isolate.
- Describe the kernel attack surface and how it's reduced.
- Design a hardened host and container baseline.

---

## 2. Key terms

| Term | Plain meaning |
|---|---|
| **Kernel** | The core of the operating system. It owns the hardware and decides every request a program makes. |
| **User space** | Everything that isn't the kernel: your programs, shells, daemons. |
| **Process** | A running program: its memory plus the kernel's record of it (pid, user, open files, and so on). |
| **pid** | Process ID, a number that names one process. |
| **Syscall (system call)** | A request from a program to the kernel: "open this file", "send these bytes". The only way a program affects the outside world. |
| **Reference monitor** | The one place that checks every access. Must be always used, tamper-proof and small enough to verify. On Linux, that's the kernel. |
| **uid / gid** | User ID / group ID numbers. The kernel only knows numbers, not names. |
| **root** | uid 0. The kernel skips most permission checks for it. Any account with uid 0 is root, whatever its name. |
| **Credentials** | Who a process is: its uids, gids, groups, capabilities and security label. |
| **euid** | Effective uid: the uid most permission checks use. |
| **setuid / setgid bit** | A flag on a program file: "run with the file **owner's** uid (or group's gid), not the caller's". `passwd` uses it. |
| **Capability** | One slice of root's power (for example "may bind ports below 1024"). Can be given without making the process root. |
| **DAC** (discretionary access control) | The normal owner/group/other permission bits. "Discretionary" because the file's owner decides. |
| **MAC** (mandatory access control) | A system-wide policy that even root and file owners can't override. AppArmor and SELinux. |
| **LSM** (Linux Security Module) | The kernel hook system that AppArmor and SELinux plug into. |
| **File descriptor (fd)** | A small number (0, 1, 2, 3…) that a process uses to refer to a file it has opened. A stable handle to that file. |
| **Inode** | The kernel's record of a file itself (owner, mode, data). A file *name* is just a directory entry pointing to an inode. |
| **Symlink (symbolic link)** | A tiny file that says "go look at this other path instead". Followed by most calls. |
| **Hard link** | A second name for the **same inode**. Both names are equally "the file". |
| **TOCTOU** | Time-of-check to time-of-use: a program checks something, then uses it, and the thing changes in between. |
| **Environment** | The list of `NAME=value` variables a process inherits (PATH, HOME, LD_PRELOAD…). The caller controls it. |
| **PATH** | The list of directories the shell searches, left to right, to find a command like `ls`. |
| **Privilege escalation (privesc)** | Gaining more privileges than you were given, typically a normal user becoming root. |
| **Foothold** | The first, low-privilege access an attacker gets (a web shell, a stolen SSH key). |
| **GTFOBins** | A public catalogue of normal programs (vim, find, tar…) that can spawn a shell or write files when run with privilege. |
| **Namespace** | A kernel feature that gives a process its own private **view** of something (processes, mounts, network). |
| **cgroup** (control group) | A kernel feature that **limits** how much CPU, memory, processes etc. a group of processes may use. |
| **seccomp** | A filter that decides which syscalls a process may make at all. |
| **no_new_privs** | A process flag: "from now on, running a program can never give me more privilege." Setuid bits are ignored. |
| **Container** | Not a kernel object. Just a normal process with its own namespaces, a cgroup, fewer capabilities, a seccomp filter, an LSM profile and a different root filesystem. |
| **Daemon / service** | A program running in the background (often started by systemd). |
| **cron** | The scheduler that runs commands at set times (for example, every minute as root). |
| **sudo** | A tool that lets allowed users run specific commands as root, controlled by `/etc/sudoers`. |
| **SAST** | Static application security testing: tools that scan source code for risky patterns. |
| **eBPF / auditd** | Kernel-level telemetry tools that can log events like "this process ran that program". |
| **FIM** | File-integrity monitoring: alert when important files change. |

---

## 3. Topic by topic

### 3.1 The kernel is the reference monitor (README §1)

**The idea in one line:** a program can't touch anything (files, network, other processes) without asking the kernel, so the kernel is the security guard at every door.

**Analogy:** a bank vault where every customer must ask the one guard for each box. The guard checks your ID, your list of allowed boxes, any special passes, and the bank's own rules, every single time.

**What happens on one request**, for example a process asking `open("/etc/shadow", read)`:

| Step | Check | Plain meaning |
|---|---|---|
| 1 | **seccomp filter** | "Is this process allowed to make this kind of syscall at all?" |
| 2 | **DAC** | Owner/group/other mode bits, ACLs, file owner |
| 3 | **Capabilities** | Special `CAP_*` powers that can override DAC (for example `CAP_DAC_OVERRIDE`) |
| 4 | **LSM hooks** | AppArmor or SELinux policy: can still say no, even to root |
| 5 | **Namespace view** | Which `/etc` is this process even looking at? (A container has its own.) |

The answer comes back as either a file descriptor (success) or an error such as `-EACCES` (permission denied).

What the process carries into each request: its **credentials** (uid, gid, groups, capabilities), its **namespaces** and **cgroup**, its **LSM label**, and its fd table, memory, current directory and root directory.

**Why "reference monitor" matters:** a reference monitor must be (1) **always invoked**, (2) **tamper-proof**, and (3) **small enough to verify**. Linux meets the first two reasonably well and the third **not at all**: the kernel is tens of millions of lines. That's why reducing the kernel's attack surface (§10) matters so much.

**Every Linux security question becomes four questions:**
1. **Who** is asking? (uid, gid, groups, capabilities, LSM label)
2. **What** are they asking for? (which syscall, with which arguments: which file, which socket)
3. **Which checks apply, in what order?** (seccomp → DAC → capabilities → LSM)
4. **What can they see?** (namespaces decide which files, pids and networks even exist for them)

> **Interview tip: "What happens when a process opens a file?"** Walk through:
> 1. Path lookup: every directory on the way needs **search (`x`) permission**; symlinks are followed.
> 2. DAC: owner/group/other bits, then ACLs.
> 3. Capability overrides like `CAP_DAC_OVERRIDE`.
> 4. LSM hooks (AppArmor/SELinux).
>
> That one answer covers half the module.

---

### 3.2 Processes, users and groups (README §2)

#### Processes (§2.1)

A **process** = an address space (its memory) plus kernel state: pid, parent pid, credentials, file descriptor table, current directory, root directory, namespaces, cgroup, signal handlers, resource limits.

**How a new program starts** (two steps):
1. **`fork()`** (or `clone()`) makes a **copy** of the parent: same credentials, **same open files**.
2. **`execve()`** replaces the copy's code with a new program. Same pid, same credentials, and any fd **not** marked close-on-exec stays open.

Example: `bash` (pid 100) forks child pid 101, which runs `execve("/usr/bin/ls", …)`. Now pid 101 is `ls`, still with bash's credentials and inherited fds. The exception: if the new file is **setuid/setgid or has file capabilities**, the credentials change (§3.4).

**Three security consequences:**

| Fact | Why it's dangerous | Rule |
|---|---|---|
| **File descriptors are inherited** across fork and exec unless marked `O_CLOEXEC` (close-on-exec) | A root process opens `/etc/shadow`, then runs a helper. Without `O_CLOEXEC`, the helper inherits the open file and can read it. | **Always use `O_CLOEXEC`.** |
| **The environment is inherited**, and the caller controls it | Root of PATH, `LD_PRELOAD`, `IFS` and similar attacks (lab 03.1) | Privileged code sets its own environment. |
| **Arguments (argv) are visible to everyone** via `/proc/<pid>/cmdline` and `ps` | `mysql -pSecret` shows the password to every user on the box | **Never pass secrets on the command line.** |

#### Users and groups (§2.2)

The kernel only knows **numbers**. Files like `/etc/passwd` and `/etc/group` (or LDAP/SSSD through NSS, the name-lookup system) map names to numbers for user-space programs.

**`/etc/passwd`**, one line per account, 7 fields separated by `:`:
```
deploy:x:1001:1001:Deploy user:/home/deploy:/bin/bash
```
| Field | Value | Meaning |
|---|---|---|
| name | `deploy` | Login name |
| pw | `x` | "The password hash is in `/etc/shadow`" |
| uid | `1001` | User ID |
| gid | `1001` | Primary group ID |
| GECOS | `Deploy user` | Free-text description |
| home | `/home/deploy` | Home directory |
| shell | `/bin/bash` | Login shell |

**`/etc/shadow`** holds the password hash and aging info: `deploy:$y$j9T$...:19800:0:99999:7:::`. It should be mode **0640, owner root, group shadow**. (`$y$` means yescrypt, a strong modern hash; `$6$` is the older SHA-512 crypt.)

**`/etc/group`**: `docker:x:999:deploy,alice` means users deploy and alice are **supplementary members** of group docker (gid 999).

**Attack:** if an attacker can **write** `/etc/passwd`, they can add a line with uid 0 and a password hash they know, or delete the `x` from root's entry (making root passwordless on systems that allow it). Lab 03.3 checks for this.

**uid 0 is special:** the kernel skips most permission checks for it (technically, uid 0 holds all capabilities, §3.4). **Root is a uid, not a name.** Any account with uid 0 is root.

#### Process credentials (§2.3)

Each process has several uids. The difference matters for setuid programs.

| Credential | Meaning | Used for |
|---|---|---|
| **Real uid (ruid)** | Who started it | Signals, `access()`, accounting |
| **Effective uid (euid)** | Whose privileges it has **now** | Most permission checks |
| **Saved set-uid (suid)** | A stashed copy of the euid, so it can switch back | Temporarily dropping privilege and later regaining it |
| Filesystem uid (fsuid) | Linux-only; normally equals euid | File access checks |
| Supplementary groups | Extra gids | Group permission checks on files |

**Analogy:** the real uid is the name on your ID card; the effective uid is the uniform you're wearing right now; the saved uid is the uniform in your locker that you're allowed to put back on.

See them: `id`, or `grep -E 'Uid|Gid|Groups|Cap' /proc/self/status`. The `Uid:` line shows four numbers in order: **real, effective, saved, filesystem**.

---

### 3.3 File permissions (README §3)

#### Mode bits (§3.1)

Reading `ls -l` output, for example `-rwsr-xr-x 1 root root /usr/bin/passwd`:

| Characters | Meaning |
|---|---|
| `-` (first) | Type: `-` file, `d` directory, `l` symlink, `c`/`b` character/block device, `p` FIFO (named pipe), `s` socket |
| `rws` | **Owner**: read, write, and `s` = setuid bit **plus** execute |
| `r-x` | **Group**: read, execute |
| `r-x` | **Other** (everyone else): read, execute |

**Octal numbers** (each digit is a sum):
- Per class: **r = 4, w = 2, x = 1**. So `rwx` = 7, `r-x` = 5, `rw-` = 6.
- The optional leading digit: **4 = setuid, 2 = setgid, 1 = sticky**.

| Octal | Shown as | Example |
|---|---|---|
| `4755` | `rwsr-xr-x` | setuid program like `passwd` |
| `2755` | `rwxr-sr-x` | setgid program |
| `1777` | `rwxrwxrwt` | `/tmp` (world-writable, sticky) |

**How the kernel picks which bits apply (exactly one class):**
1. If the process's euid **owns** the file → use the **owner** bits only.
2. Else, if the process is in the file's **group** → use the **group** bits only.
3. Else → use the **other** bits.

It never "falls through". So mode `0077` **denies the owner everything**, while group and others get full access. (The owner can always `chmod` it back, though.)

#### Directories (§3.2)

On a directory, the same bits mean different things:

| Bit | On a directory |
|---|---|
| `r` | List the names inside (`readdir`) |
| `w` | **Create, delete and rename entries** (needs `x` too) |
| `x` | "Search": enter it and reach entries by name |
| sticky (`t`) | In a writable directory, only the file's owner, the directory's owner, or root may delete or rename a file. That's how `/tmp` stops users deleting each other's files. |
| setgid (`s`) | New files inside inherit the directory's group |

> **The big pitfall:** deleting or replacing a file needs write permission on the **directory**, not on the file. If an attacker can write to the directory holding your config, they can delete `config` and put their own in its place, even if `config` itself is `0600 root`.
>
> That's why the privesc audit (lab 03.3) checks the **directory** of each cron script too, and why the TOCTOU lab (03.2) works: the attacker controls the directory entry.

#### umask, ACLs, attributes (§3.3)

- **umask** removes bits from newly created files. `umask 027` means new files get at most `0640` and new directories at most `0750` (no write for group, nothing for others). Daemons writing secrets should set a strict umask, or create files explicitly with `O_CREAT` and mode `0600`.
- **POSIX ACLs** (`getfacl` / `setfacl`): extra per-user and per-group entries, plus a `mask` that caps them. Easy to miss in reviews. `ls -l` shows a **`+`** after the mode when a file has an ACL.
- **Extended attributes:**
  - `chattr +i` = **immutable**: nobody can change or delete it, not even root, unless they hold `CAP_LINUX_IMMUTABLE`.
  - `chattr +a` = **append-only**: useful for logs.
  - `security.capability` stores file capabilities; `security.selinux` stores SELinux labels.

---

### 3.4 setuid, setgid and capabilities (README §4)

#### setuid binaries (§4.1)

**The idea:** when you run a setuid file, the new process gets the **file owner's** power, not yours.

When `execve()` runs a setuid file:
- **euid becomes the file owner's uid** (and the saved uid too)
- **ruid stays the caller's**

Example: alice (ruid 1000, euid 1000) runs `/usr/bin/passwd` (owner root, mode 4755). The new process is ruid 1000, **euid 0, suid 0**. That's how `passwd` can write `/etc/shadow` for you.

**Why setuid programs are dangerous:** a setuid-root program is a **trust boundary inside one process**. The caller controls its argv, environment, open fds, signals, resource limits, current directory and umask, while the program runs with root's power. **Every input from the caller is untrusted.**

**Historic bug classes in setuid programs:**

| Bug class | Example | Where covered |
|---|---|---|
| Command lookup through the inherited PATH | `system("ls")`, `execvp("tar", ...)` | Lab 03.1 |
| Behavior driven by environment variables | `LD_PRELOAD` (blocked by the loader in secure mode), but also `PYTHONPATH`, `TERMINFO`, locale files, `GCONV_PATH` (pkexec, **CVE-2021-4034 "PwnKit"**) | §3.6 |
| Check-then-use on paths | `access()` then `open()` | Lab 03.2 |
| Memory corruption | Overflow in argument parsing (sudo **"Baron Samedit", CVE-2021-3156**) | Module 04 |
| Inherited fds / signals / rlimits | Close fds 0–2 before running the program, so its next `open()` gets fd 1 and its "stdout" output is written into that file | §3.2 |
| Shell escapes from allowed programs | A setuid `find`, `vim`, `less` | Lab 03.3 |

**What the system already does for setuid programs:** the dynamic loader (`ld.so`, which loads shared libraries at startup) enters **secure-execution mode** (`AT_SECURE=1`). In this mode it ignores `LD_LIBRARY_PATH`, and only honours `LD_PRELOAD` for libraries in the standard directories that are themselves marked setuid. glibc also removes a list of dangerous variables.

**What it does NOT do:** protect the program's **own** use of the environment. When the program calls `system()`, the shell still reads `PATH` with `getenv`. That's exactly lab 03.1's bug.

> **Note:** per `man 8 ld.so`, `LD_LIBRARY_PATH` is ignored entirely in secure mode; the "standard directories, setuid library" exception applies only to `LD_PRELOAD`.

#### Why `system("ls")` in a privileged program is a vulnerability (§4.2)

**The idea:** `system("ls")` means "run whatever the **caller** says `ls` is".

How it breaks, step by step:
1. `system("ls -la")` runs `/bin/sh -c "ls -la"`.
2. The shell sees the bare word `ls` (no `/`), so it searches each directory in `$PATH` from left to right.
3. `$PATH` comes from the environment, which the caller set.
4. The attacker sets `PATH=/tmp/evil:$PATH` and puts their own program called `ls` in `/tmp/evil`.
5. The shell finds `/tmp/evil/ls` first and runs it.

When you run it as yourself (lab 03.1), you only run your own code as you: harmless. It becomes **privilege escalation** when the same call is in a program running with **more** privilege than its caller:
- a **setuid-root** binary
- a command allowed by a **sudo** rule with `env_keep+=PATH`, or without `secure_path`
- a **root cron job** whose PATH includes a user-writable directory
- a **privileged daemon** that starts helpers with an environment taken from a request

Then the attacker's `ls` runs **as root**.

A detail: modern `/bin/sh` (dash, bash) **drops privileges** when it sees euid ≠ ruid, which blocks the simplest setuid case. But programs often "fix" that by calling `setuid(0)` first (making ruid = euid = 0), and the sudo, cron and daemon cases have no uid mismatch at all.

**The fix:**
```c
char *const argv[] = {"ls", "-la", NULL};
char *const envp[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", NULL};
if (fork() == 0) { execve("/bin/ls", argv, envp); _exit(127); }
```
- `fork()` makes a child; `execve()` runs exactly `/bin/ls` (an **absolute path**, no search).
- `argv` is an **array**, so no shell parses anything.
- `envp` is a **complete, tiny environment** chosen by the program. Nothing from the caller gets through.

**Why it works:** no shell, no search. The program decides the executable and the whole environment.

**What it doesn't cover:** if `/bin/ls` itself or the `/bin` directory were writable by the attacker, they could replace the real binary. Keep system paths root-owned (lab 03.3 audits PATH directories).

**Detection:** SAST rules for `system`, `popen` and `exec*p` in privileged code; runtime rules that alert when a privileged process executes a file from a world-writable path.

#### Capabilities (§4.3)

**The idea:** since **Linux 2.2**, root's power is split into about **41 capabilities**. A process can hold some without being uid 0, and root processes can drop the ones they don't need.

**Analogy:** instead of one master key, a ring of separate keys: one for the mailroom, one for the server room, one for the safe. You hand out only the key someone needs.

| Capability | Grants | Why it's dangerous |
|---|---|---|
| `CAP_SYS_ADMIN` | mount, namespaces, BPF (partly), many ioctls… | "The new root": dozens of escalation paths |
| `CAP_SETUID` / `CAP_SETGID` | Change uid/gid to anything | `setuid(0)` = root |
| `CAP_DAC_OVERRIDE` | Bypass file read/write/execute checks | Write `/etc/shadow` |
| `CAP_DAC_READ_SEARCH` | Bypass read/search checks; `open_by_handle_at` | Read any file (the **"Shocker"** container escape) |
| `CAP_SYS_PTRACE` | Trace any process (in the same user namespace) | Inject code into root processes |
| `CAP_SYS_MODULE` | Load kernel modules | Run arbitrary code in the kernel |
| `CAP_NET_ADMIN` | Configure interfaces, firewall, routing | Intercept or redirect traffic |
| `CAP_NET_RAW` | Raw sockets | Spoofing, sniffing (lab 02.1's SYN scan needs it) |
| `CAP_NET_BIND_SERVICE` | Bind ports below 1024 | **Low risk**: the right way to run nginx on port 80 without root |
| `CAP_CHOWN`, `CAP_FOWNER` | Change file ownership; bypass owner-only checks | Take over files |
| `CAP_BPF`, `CAP_PERFMON` | Load BPF programs; use perf | More kernel attack surface |

**The five capability sets each process has:**

| Set | Plain meaning |
|---|---|
| **Permitted (P)** | The most it may ever have |
| **Effective (E)** | What the kernel actually checks right now |
| **Inheritable (I)** | What may pass across `execve` (only combined with the file's inheritable set) |
| **Bounding (B)** | A hard ceiling. It can only shrink. |
| **Ambient (A)** | Passed to children that are **not** setuid. Lets a non-root service hand a capability to a program it runs. |

**What happens on `execve`** (the new sets, written with a prime `'`):
```
P' = (P_inheritable & F_inheritable) | (F_permitted & Bounding) | Ambient
E' = F_effective ? P' : Ambient
```
In plain words: the new permitted set = (what both the process and the file allow to be inherited) plus (what the file grants, capped by the bounding set) plus the ambient set. If the file's "effective" flag is set, all of that is switched on immediately; otherwise only the ambient set is.

**File capabilities** are a more targeted alternative to setuid root:
```
setcap cap_net_bind_service+ep /usr/bin/myserver
```
`+ep` means "add it to the file's **e**ffective and **p**ermitted sets", so the program gets just that power when it starts.

**Watch out:** `cap_setuid+ep` on an **interpreter** (python, perl, node) is **equivalent to setuid root**, because the interpreter can just call `setuid(0)`. Lab 03.3's audit flags this. Find all file capabilities with `getcap -r / 2>/dev/null`.

> **In production:**
> - systemd services: `CapabilityBoundingSet=` and `AmbientCapabilities=CAP_NET_BIND_SERVICE` instead of running as root.
> - Kubernetes: `securityContext.capabilities.drop: ["ALL"]`, then add back only what's needed.

---

### 3.5 Syscalls and /proc (README §5)

#### Syscalls (§5.1)

**How a program calls the kernel** on x86-64: it puts the syscall **number in `rax`**, the arguments in **`rdi, rsi, rdx, r10, r8, r9`** (in that order), and runs the `syscall` instruction. The result comes back in `rax`. A **negative** result is `-errno` (an error code, for example `-13` = `-EACCES`).

**`strace`** shows every syscall a program makes:
```
$ strace -f -e trace=openat,execve,connect -o trace.txt curl -s https://example.com
execve("/usr/bin/curl", ["curl", "-s", "https://example.com"], 0x7ffd... /* 23 vars */) = 0
openat(AT_FDCWD, "/etc/ssl/certs/ca-certificates.crt", O_RDONLY) = 5
connect(6, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("93.184.215.14")}, 16) = 0
```
- `-f` = follow child processes; `-e trace=…` = only these syscalls; `-o` = write to a file.
- Line 1: curl started with 23 environment variables.
- Line 2: it opened the CA bundle and got fd 5.
- Line 3: it connected socket fd 6 to port 443.

**What strace is good for in security work:**
- See exactly what a binary does with files and the network (reverse engineering, malware triage).
- Find **TOCTOU windows**: two lookups of the same path.
- See **why** something fails with `EACCES` / `EPERM`.
- Build **seccomp allowlists** (list the syscalls a program really needs, §3.9).

`strace` is built on **`ptrace`** (one process controlling another), which is also an **attack primitive**. `kernel.yama.ptrace_scope=1` (the Ubuntu default) limits ptrace to a process's own descendants.

#### /proc: the kernel's window into processes (§5.2)

`/proc` is a fake filesystem the kernel generates on the fly. Each process has a folder `/proc/<pid>/`; `/proc/self/` is "me".

| Path | Shows | Security note |
|---|---|---|
| `/proc/<pid>/cmdline` | argv | **Readable by all users** by default. Never put secrets in argv. |
| `/proc/<pid>/environ` | Environment at exec time | Same uid (or ptrace rights) only. But secrets in env leak to **anything running as that user** and to crash dumps. |
| `/proc/<pid>/status` | uids, gids, caps (`CapEff`), seccomp mode, NoNewPrivs | Quick credential audit |
| `/proc/<pid>/maps`, `mem` | Memory layout; memory contents | Leaks addresses (defeats ASLR); reading `mem` needs ptrace rights |
| `/proc/<pid>/fd/` | Open fds, shown as symlinks | Re-open deleted files; see what a process holds |
| `/proc/<pid>/root`, `cwd`, `exe` | The process's root dir, current dir, binary | **Container escape primitive** if a host process is visible |
| `/proc/self/mountinfo` | Mounts in this mount namespace | Detect containers and hostPath mounts |
| `/proc/sys/...` | sysctls (kernel settings) | Hardening knobs (§3.12) |
| `/proc/kallsyms` | Kernel symbol addresses | Shown as zeros to non-root when `kptr_restrict=1`, protecting KASLR |

(**ASLR** = address space layout randomization: memory addresses change each run so exploits can't hard-code them. **KASLR** is the kernel's version.)

On multi-user hosts, mount `/proc` with **`hidepid=invisible`** (or `hidepid=2`) so users can't see each other's processes.

**Reading capabilities from `/proc`:**
```
$ grep Cap /proc/self/status
CapInh: 0000000000000000
CapPrm: 000001ffffffffff     ← root: everything
CapEff: 000001ffffffffff
CapBnd: 000001ffffffffff
```
Each value is a hex bitmask, one bit per capability. `000001ffffffffff` has the low **41 bits** set = all 41 capabilities.

```
$ capsh --decode=00000000a80425fb    # Docker's default set
0x00000000a80425fb=cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
```
**Docker's default** is these **14** capabilities. Note it still includes `cap_setuid`, `cap_dac_override` and `cap_net_raw`.

---

### 3.6 Environment, PATH and command execution (README §6)

**How a command name becomes a file** (for `execvp("ls")`, `system("ls")`, or typing `ls` in a shell):
1. Does the name contain a `/`? **Yes** → use it as-is (relative to the current directory!).
2. **No** → for each directory in `$PATH` (split on `:`), try `execve(dir + "/ls")`. **The first hit wins.**
3. An **empty** entry or **`.`** in PATH means **the current directory**.

**Four rules that follow:**
1. **Never put `.` or an empty entry in PATH.** Both `PATH=:/usr/bin` and `PATH=/usr/bin:` include the current directory. Then running anything inside a directory someone else controls runs **their** binaries.
2. **No user-writable directory may come before system directories** in any privileged PATH. That includes root's shell profile, cron's `PATH=` line, systemd units' `Environment=PATH=`, Dockerfile `ENV PATH`, and CI runners.
3. **Privileged code uses absolute paths and an explicit environment** (lab 03.1).
4. **sudo's `secure_path`** resets PATH for commands run through sudo. Don't `env_keep` PATH, `LD_*`, `PYTHONPATH` and similar.

**Other environment variables that change program behavior:**

| Variable | What it affects |
|---|---|
| `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT` | The dynamic loader: inject a shared library into the program (ignored in secure-exec mode) |
| `IFS` | How the shell splits words (historic setuid attacks) |
| `ENV`, `BASH_ENV` | A startup file that non-interactive shells run |
| `PYTHONPATH`, `PYTHONSTARTUP`, `PERL5LIB`, `PERL5OPT`, `RUBYOPT`, `NODE_OPTIONS` | Where interpreters load modules from, or what they run at startup → code execution |
| `GIT_SSH_COMMAND`, `GIT_CONFIG_*`, `EDITOR`, `PAGER`, `LESSOPEN` | Tools that start other programs |
| `TMPDIR`, `HOME`, `XDG_*` | Where programs read and write config and temp files |
| `GCONV_PATH`, `LOCPATH`, `NLSPATH` | Locale and character-set modules (**PwnKit used `GCONV_PATH`**) |

That long list is why the fix in lab 03.1 passes a tiny **allowlist** environment rather than trying to remove a **blocklist** of bad variables: you'd always miss one.

---

### 3.7 Local privilege escalation: the classic paths (README §7)

After a foothold (a web shell, an RCE in a service, a stolen low-privilege SSH key), an attacker **enumerates** (systematically checks) the host for these. You should check first (lab 03.3).

| Path | What's wrong | Why it leads to root | Fix |
|---|---|---|---|
| Writable `/etc/passwd` | Mode 0666 / wrong owner | Add a uid-0 account | 0644, owned by root |
| Readable `/etc/shadow` | Mode 0644 | Crack the hashes offline | 0640 root:shadow; strong hashes (yescrypt) |
| `sudo` NOPASSWD for shell-capable programs | `vim`, `less`, `find`, `awk`, `python`, `tar`, `git`… | They can spawn a root shell (GTFOBins) | Exact command + fixed arguments; `sudoedit` for editing |
| sudo wildcards | `/usr/bin/rsync *` | Attacker picks the arguments (`-e sh`) | No wildcards; wrapper scripts that validate input |
| sudo `env_keep` of dangerous variables | `LD_PRELOAD`, `PYTHONPATH` | Inject a library/module into the root process | `env_reset`, `secure_path` (the defaults) |
| Root cron job running a writable script, or a script in a writable directory | Script 0777, or directory writable by others | Edit the script, wait for cron | Root-owned 0755 scripts **and** directories |
| Root cron/scripts using bare command names with a writable PATH directory | `PATH=/opt/tools:...` with `/opt/tools` 0777 | Plant a binary with the same name | Absolute paths; fix PATH |
| Wildcards in root scripts | `tar czf backup.tgz *` in a user-writable directory | The shell expands `*` to file names. A file named `--checkpoint-action=exec=sh x.sh` becomes a **tar option** | Use `--` (end of options) and `./*` |
| Non-standard setuid binaries | A setuid copy of `find`, a custom SUID helper | Shell escape, or bugs in custom code | Remove setuid; use capabilities, or a privileged service with an API |
| Dangerous file capabilities | `cap_setuid+ep` on python | `os.setuid(0)` | Remove; give narrow caps to specific binaries only |
| Dangerous groups | `docker`, `lxd`, `disk`, `adm`, `shadow` | Docker socket = root; raw disk access; read logs; read hashes | Don't add users; use rootless Docker |
| Writable systemd units/timers | Unit file 0666 | Change `ExecStart` (the command it runs) | Root-owned 0644 |
| NFS `no_root_squash` | Root on a remote machine stays root on the share | Create a setuid binary on the share from another host, then run it here | `root_squash` (the default) |
| Credentials on disk | `.bash_history`, `.env`, `~/.aws/credentials`, config files | Reuse them for root or other hosts | Secrets managers, short-lived credentials |
| Kernel vulnerabilities | Unpatched kernel | Exploit the kernel itself (Dirty COW, Dirty Pipe, nf_tables UAFs) | Patch; reduce attack surface (§3.10) |

#### TOCTOU races on files (§7.1)

**The idea in one line:** checking a **name** and then using the **name** again is two separate lookups, and the file behind the name can be swapped in between.

**Analogy:** a bouncer checks your ticket at the door, then you hand the *same seat number* to someone else before they reach the seat. The check was real; it just wasn't about the thing that got used.

**How it works:** a program checks a property of a path (it exists, it's a regular file, the user owns it, the user may write it), then uses the path again. Between the two syscalls, anyone who controls a directory on that path can change what the name points to.

**Vulnerable code (lab 03.2):**
```c
if (access(path, W_OK) != 0) return 1;              // check #1 (by name)
lstat(path, &st);                                   // check #2 (by name)
if (!S_ISREG(st.st_mode) || st.st_uid != getuid()) return 1;
/* ... window ... */
int fd = open(path, O_WRONLY | O_APPEND);           // use (by name, follows symlinks)
```
- `access(path, W_OK)`: "may the **real** uid write this?"
- `lstat`: get file info **without** following a symlink. `S_ISREG` = "is it a regular file?"; `st_uid` = owner.
- `open(path, …)`: looks the name up **again**, and **does** follow symlinks.

**The exploit, step by step:**
1. Create a real file you own. All checks pass.
2. Inside the window, delete it and put a **symlink** to the target file in its place.
3. The program's `open()` follows the symlink and writes to the target.

**Bonus attack, no race needed:** make the name a **hard link** to the target. It is the same inode, so `lstat` sees a regular file with the inode's owner, and every check passes. The only tell is the **link count** `st_nlink == 2`.

Real result from the lab:
```
  [swap    ] helper: CHECKED .../spool/me.log | WROTE -> protected file MODIFIED
  [hardlink] helper: CHECKED .../spool/me.log | WROTE -> protected file MODIFIED
```

**The fix:**
```c
int dirfd = open(spooldir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
int fd = openat(dirfd, name, O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC);  // no symlinks
fstat(fd, &st);                                                              // the object we hold
if (!S_ISREG(st.st_mode) || st.st_uid != getuid() || st.st_nlink != 1) refuse();
write(fd, ...);                                                              // same object
```
1. Open the **directory** once (`O_DIRECTORY` = must be a directory; `O_NOFOLLOW` = don't follow a symlink).
2. `openat(dirfd, name, …)` opens `name` **inside that directory fd**. With `O_NOFOLLOW` it fails with `ELOOP` if `name` is a symlink.
3. `fstat(fd)` checks the file you are **actually holding**, not a name.
4. `st_nlink != 1` refuses hard links.
5. `write(fd)` writes to the **same** object you checked.

**Why it works:** the check and the use are bound to one **open file description** (the kernel object behind the fd). Renaming or relinking the name afterwards changes nothing.

**What it doesn't cover:** races on **deeper** paths (for those use `openat2()` with `RESOLVE_BENEATH` / `RESOLVE_NO_SYMLINKS`), and the general need to **drop to the caller's uid** in setuid code so the kernel does the real permission check.

**Detection and kernel protections:**

| Sysctl | What it stops |
|---|---|
| `fs.protected_symlinks=1` | In sticky world-writable dirs (like `/tmp`), a symlink is only followed if its owner matches the follower or the directory owner |
| `fs.protected_hardlinks=1` | Users can't hard-link files they don't own (or can't read/write) |
| `fs.protected_regular=2` | Stops `O_CREAT` opens of existing files owned by someone else in world- or group-writable sticky dirs |
| `fs.protected_fifos=2` | Same idea for FIFOs (named pipes) |

These stop the most common forms **in sticky world-writable directories like `/tmp`**. Code review should flag `access()`+`open()` and `stat()`+`open()` pairs, and **predictable temp file names**: use `mkstemp()` or `O_TMPFILE` instead.

#### sudo in depth (§7.2)

A good sudoers file:
```
# /etc/sudoers.d/deploy  (edit with visudo -f; syntax errors can lock you out)
Defaults   env_reset, secure_path="/usr/sbin:/usr/bin:/sbin:/bin", use_pty, logfile=/var/log/sudo.log
deploy     ALL=(root) NOPASSWD: /usr/bin/systemctl restart app.service
%oncall    ALL=(root) /usr/bin/journalctl -u app.service --no-pager
alice      ALL=(root) sudoedit /etc/app/config.yaml
```
Line by line:
- **`Defaults`**: `env_reset` (start from a clean environment), `secure_path` (a fixed, safe PATH), `use_pty` (run in a new pseudo-terminal, which stops some tty-hijacking tricks), `logfile` (log every use).
- **`deploy … NOPASSWD: /usr/bin/systemctl restart app.service`**: deploy may run exactly that one command with exactly those arguments, no password.
- **`%oncall`**: `%` means a **group**. Members can read the app's logs (password required).
- **`alice … sudoedit /etc/app/config.yaml`**: alice can edit one file. `sudoedit` copies the file, lets alice edit the copy **as herself**, then copies it back as root. The editor never runs as root, so it can't be used to spawn a root shell.
- Format of a rule: `who  host=(run-as-user)  [NOPASSWD:] commands`.

**Rules of thumb:**
- Name commands by **absolute path with exact arguments**.
- **Never** allow editors, pagers, interpreters, `tar`/`zip`/`find`/`git` and friends.
- Use `sudoedit` for editing.
- Log sudo input/output for auditing.
- Prefer **short-lived just-in-time elevation** over standing NOPASSWD rules.
- Always edit with `visudo` (it checks syntax; a broken sudoers file can lock everyone out).

#### cron and systemd timers (§7.3)

Root cron jobs live in:
- `/etc/crontab`
- `/etc/cron.d/*`
- `/etc/cron.hourly/`, `/etc/cron.daily/`, etc.
- root's own crontab (`crontab -u root`)

Each job runs with a minimal environment (`PATH=/usr/bin:/bin` unless the file sets `PATH=`).

**The rule:** every file, script, interpreter, library **and directory** that a root job touches must be writable **only by root**. The same goes for systemd timers and services. Check with `systemctl list-timers` and `systemd-analyze security <unit>`.

---

### 3.8 Namespaces and cgroups (README §8)

**A container is not a kernel object.** It's an ordinary process with:
- its own **namespaces** (what it can **see**)
- a **cgroup** (how much it can **use**)
- reduced **capabilities**, a **seccomp** filter and an **LSM profile** (what it can **do**)
- a different **root filesystem** (it `pivot_root`s into an image)

**Analogy:** an apartment in a shared building. Namespaces are the walls and blinds (you can't see the neighbours). cgroups are the water and power meters with caps. Capabilities, seccomp and LSMs are the building rules. But **everyone shares the same foundation (the kernel)**: crack it and you're in every apartment.

#### Namespaces (§8.1)

| Namespace | Isolates | Flag | Security note |
|---|---|---|---|
| **mnt** | Mount table | `CLONE_NEWNS` | Own root filesystem; host paths visible only if mounted in |
| **pid** | Process IDs | `CLONE_NEWPID` | Container sees itself as pid 1; can't signal host processes |
| **net** | Interfaces, routes, iptables, ports | `CLONE_NEWNET` | `--net=host` removes it: the container sees host interfaces and **localhost services** |
| **uts** | Hostname | `CLONE_NEWUTS` | Cosmetic |
| **ipc** | SysV IPC, POSIX message queues | `CLONE_NEWIPC` | Shared-memory isolation |
| **user** | uid/gid mappings, capabilities | `CLONE_NEWUSER` | Root **inside** maps to an unprivileged uid **outside**. But unprivileged user namespaces greatly expand kernel attack surface |
| **cgroup** | View of the cgroup tree | `CLONE_NEWCGROUP` | Hides host cgroup paths |
| **time** | Clock offsets | `CLONE_NEWTIME` | Rarely security-relevant |

**Try them** (as root in a VM):
```bash
unshare --pid --fork --mount-proc bash     # new pid namespace: `ps` shows only this shell as pid 1
unshare --net bash; ip link                 # only `lo`, and it's down
unshare --user --map-root-user bash; id     # uid=0(root) ... but only inside this namespace
lsns                                         # list namespaces on the host
nsenter -t <pid> -a                          # enter all namespaces of a process (debugging, and escapes)
```

**User namespaces deserve a special warning.** Inside one, a process can hold **all capabilities relative to that namespace**. That's what makes **rootless containers** possible. But it also lets an unprivileged user reach kernel code that used to need real root (mounting some filesystems, creating netfilter tables). **Many recent kernel privilege escalations (several nf_tables bugs) started from an unprivileged user namespace.** Some distributions restrict them:
- Debian: `kernel.unprivileged_userns_clone=0`
- Ubuntu 24.04+: AppArmor-based restrictions

#### cgroups v2 (§8.2)

cgroups **account for and limit** resources for a set of processes: CPU, memory, I/O, number of processes, and device access (through BPF in v2). They're files under `/sys/fs/cgroup/`. Example for one service, `/sys/fs/cgroup/system.slice/app.service/`:

| File | Value | Meaning |
|---|---|---|
| `memory.max` | `512M` | Above this, the kernel's OOM killer kills the service, instead of the whole host running out of memory |
| `pids.max` | `256` | At most 256 processes: **stops fork bombs** |
| `cpu.max` | `50000 100000` | 50,000 µs of CPU per 100,000 µs period = **50% of one CPU** |
| `cgroup.procs` | `4242 4243` | The pids in this group |

**Security relevance:**
- **Availability:** stop one tenant or container from starving the others.
- **Escape history:** cgroup **v1**'s `release_agent` file ran a program **on the host** when a cgroup emptied. That gave privileged containers a well-known escape (**CVE-2022-0492** covered cases with insufficient checks). **cgroup v2 has no release_agent.**

---

### 3.9 seccomp, AppArmor and SELinux (README §9)

#### seccomp-bpf (§9.1)

**The idea:** a list of allowed syscalls, checked by the kernel on **every** syscall the process (and its children) make.

**How it works:**
- The process installs a small **BPF filter program** (BPF = a tiny, safe bytecode the kernel runs).
- It runs on every syscall and looks at the syscall **number** and **non-pointer arguments**.
- Actions: **allow**, **deny** with an error like `EPERM`, **kill**, **trap**, **log**, or **notify** a supervisor.
- **Once installed, it can't be removed**, and children inherit it.
- Installing one requires **`CAP_SYS_ADMIN` or `no_new_privs`**.

An allowlist with libseccomp:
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
- Default action: **kill** the process for any syscall not listed.
- Allow `read`, `write`, `exit_group`.
- Allow `openat` only if argument 2 (the flags), masked with `O_ACCMODE`, equals `O_RDONLY`: **read-only opens only**. (It checks the flags number, not the path.)
- Set `no_new_privs`, then load the filter.

**In practice:**
- **Docker's default profile blocks about 44 syscalls**, e.g. `kexec_load`, `init_module`, `mount`, `ptrace` (on older kernels), `keyctl`, `bpf`, `userfaultfd`, `unshare` with user namespaces.
- **Kubernetes:** `seccompProfile: RuntimeDefault`. Set it **explicitly**.

> **Note:** the SeccompDefault feature went GA in Kubernetes 1.27, but it is still **opt-in**: pods get RuntimeDefault automatically only if the kubelet runs with `--seccomp-default` (or `seccompDefault: true` in its config). Otherwise pods run **Unconfined**. Hence "set it explicitly".

**Limits:** seccomp **can't follow pointers**, so it can't see the **path** passed to `openat`. It reduces **kernel attack surface**; it doesn't enforce **file policy** (that's the LSM's job).

**`no_new_privs`:** `prctl(PR_SET_NO_NEW_PRIVS, 1)` makes `execve` unable to **grant** privilege. Setuid bits and file capabilities are **ignored** for this process and all its children.

| Where | Setting |
|---|---|
| systemd | `NoNewPrivileges=yes` |
| Kubernetes | `allowPrivilegeEscalation: false` |
| Docker | `--security-opt no-new-privileges` |

It neutralizes whole classes of setuid-based escalation inside a service or container.

#### AppArmor and SELinux (§9.2)

**DAC** lets file owners decide. **MAC** (mandatory access control) lets a **system policy** decide, **even over root**.

| | AppArmor | SELinux |
|---|---|---|
| Model | **Path-based** profiles per program | **Label-based** type enforcement: every process and object has a context `user:role:type:level` |
| Default on | Ubuntu, Debian, SUSE | RHEL, Fedora, Android |
| Policy example | `/usr/sbin/nginx { /var/www/** r, /var/log/nginx/* w, network inet tcp, deny /etc/shadow r, }` | `allow httpd_t httpd_sys_content_t:file { read open getattr };` |
| Strengths | Easy to write and read | Fine-grained; robust to path tricks (labels follow inodes); MLS/MCS for multi-tenant |
| Weaknesses | Paths can be confused by hard links and bind mounts | Steep learning curve; often switched to permissive "to make it work" |
| Debug | `aa-status`, `aa-complain`, DENIED lines in `/var/log/syslog` | `getenforce`, `ausearch -m avc`, `audit2why`, `sealert` |

Reading the examples:
- AppArmor: nginx may **read** anything under `/var/www`, **write** nginx logs, use TCP networking, and is **denied** reading `/etc/shadow`.
- SELinux: processes of type `httpd_t` (the web server) may `read`, `open` and `getattr` files labelled `httpd_sys_content_t` (web content). Anything not allowed is denied.

**For containers, MAC is a strong second wall:**
- Docker's default AppArmor profile denies writes to `/proc/sys`, mounting, and more.
- SELinux **MCS** gives every container a unique category pair (e.g. `s0:c123,c456`), so a process that escapes one container still can't read another container's files.

> **Pitfall:** running `setenforce 0`, or disabling AppArmor, because "the app didn't work". Instead, put **one** domain/profile in complain (permissive) mode, read the denials, and write the missing rule.

---

### 3.10 Kernel attack surface (README §10)

**The idea:** the kernel is **shared, privileged and written in a memory-unsafe language**, and every process can talk to it. **One kernel bug reachable from inside a container usually means full host compromise**, because all containers share the kernel.

**Where the attack surface is:**
- **Syscalls** (about **450** on x86-64), especially complex subsystems: netfilter (`nf_tables`), io_uring, BPF, user namespaces + filesystem mounting, keyrings, perf, `userfaultfd`.
- **Device drivers and ioctls** (`/dev/*`): GPU drivers, `/dev/kvm`, vendor drivers.
- **Filesystems and parsers:** mounting attacker-supplied images (USB, loop devices); network protocols implemented in the kernel (SMB, NFS, TIPC, Bluetooth, Wi-Fi).
- **Hardware interfaces:** DMA (Thunderbolt), side channels (Spectre/Meltdown class).

**Notable examples:**

| Bug | CVE | What happened |
|---|---|---|
| **Dirty COW** | CVE-2016-5195 | A race in copy-on-write let users write to read-only files |
| **Dirty Pipe** | CVE-2022-0847 | Uninitialized pipe buffer flags let users overwrite read-only files, even setuid binaries |
| **nf_tables use-after-frees** | many, 2022–2024 | Reachable through unprivileged user namespaces |
| **io_uring bugs** | many | Google disabled io_uring in ChromeOS and on its production servers because of them |

**How the attack surface is reduced:**

| Control | What it does |
|---|---|
| **Patch quickly** (livepatch where needed) | Closes known bugs. **The most important control.** |
| seccomp (`RuntimeDefault`, custom profiles) | Removes syscalls the workload doesn't need |
| Disable unprivileged user namespaces / BPF | `kernel.unprivileged_bpf_disabled=1`; userns restrictions |
| `kernel.io_uring_disabled=2` (Linux 6.6+) | Turns io_uring off where unused |
| Module loading lockdown | `kernel.modules_disabled=1` after boot; blacklist unused modules (`install dccp /bin/false`) |
| Kernel lockdown mode, Secure Boot | Stops even root from modifying the running kernel |
| KASLR, `kptr_restrict`, `dmesg_restrict` | Hide kernel addresses, making exploits harder |
| Kernel self-protection (KSPP options) | Stack protector, `CONFIG_HARDENED_USERCOPY`, `INIT_ON_ALLOC`, CFI (Module 04) |
| **Sandboxed runtimes** (gVisor, Kata/Firecracker microVMs) | Put a **second kernel** (a user-space one, or a tiny VM) between untrusted code and the host kernel |

> **In production:** if you run **untrusted code** (CI jobs from forks, customer code, AI agent sandboxes), a plain container is **not** a sufficient boundary, because of the shared kernel. Use gVisor, Firecracker/Kata microVMs, or separate VMs.

---

### 3.11 What can a compromised process do? (README §11)

A worked assessment: a Node.js web service has been compromised through RCE. The attacker (or you, assessing) runs:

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

What each line tells you, and the control that would have prevented it:

| Finding | Meaning | Control |
|---|---|---|
| `Uid: 0 0 0 0` | Real, effective, saved and filesystem uid are all 0: root (inside the container) | Run as non-root: `USER 10001` |
| `CapEff: 00000000a80425fb` | Docker's 14 default capabilities | Drop all capabilities |
| `NoNewPrivs: 0` | Setuid binaries in the image can still raise privilege | Set `no_new_privs` |
| `Seccomp: 2` | 2 = a filter is active (0 = off, 1 = strict mode). Good. | Keep seccomp |
| `docker.sock` mounted | Can ask the host's Docker daemon to start a privileged container: **trivial escape** | **Never mount the Docker socket** |
| Service-account token present | Can call the Kubernetes API as this pod | Don't auto-mount tokens that aren't needed |
| Secrets in `env` | Instantly stolen | Keep secrets out of environment variables |

---

### 3.12 Hardening checklist (README §12)

#### Accounts and authentication
- [ ] No uid-0 accounts other than root. No empty passwords: `awk -F: '($2==""){print}' /etc/shadow` (prints any account whose hash field is empty).
- [ ] SSH: `PermitRootLogin no`, `PasswordAuthentication no`, key- or certificate-based auth, `AllowGroups`, MFA for bastions.
- [ ] sudo: no `NOPASSWD: ALL`, no shell-capable commands, `env_reset`, `secure_path`, `use_pty`, logging.
- [ ] Remove users from `docker`, `lxd`, `disk`, `adm` unless required.

#### Filesystem
- [ ] `/etc/passwd` **0644**, `/etc/shadow` **0640**, `/etc/sudoers*` **0440**, all root-owned.
- [ ] No world-writable files outside `/tmp`-like dirs: `find / -xdev -type f -perm -0002` (`-xdev` = stay on this filesystem; `-perm -0002` = "other" write bit set).
- [ ] Inventory setuid/setgid binaries and remove unneeded ones: `find / -xdev -perm -4000 -o -perm -2000`.
- [ ] Inventory file capabilities: `getcap -r / 2>/dev/null`.
- [ ] Mount options: `/tmp`, `/var/tmp`, `/dev/shm` with **`nodev,nosuid,noexec`** (no device files, setuid ignored, nothing executable); data partitions `nosuid,nodev`.
- [ ] Cron and systemd units, and everything they execute: root-owned, not writable by others.

#### Kernel (sysctl)

| Setting | What it does |
|---|---|
| `kernel.kptr_restrict = 2` | Hide kernel pointers from everyone |
| `kernel.dmesg_restrict = 1` | Only privileged users can read the kernel log |
| `kernel.yama.ptrace_scope = 1` | ptrace only your own descendants (**2 or 3** on servers that never debug: admin-only / disabled) |
| `kernel.unprivileged_bpf_disabled = 1` | Normal users can't load BPF programs |
| `kernel.kexec_load_disabled = 1` | No loading a new kernel at runtime |
| `kernel.io_uring_disabled = 2` | io_uring off, if unused (Linux 6.6+) |
| `kernel.randomize_va_space = 2` | Full ASLR |
| `fs.protected_symlinks = 1` | Symlink protection in sticky dirs (§3.7) |
| `fs.protected_hardlinks = 1` | No hard links to files you don't own |
| `fs.protected_regular = 2` | Protects regular files in sticky dirs |
| `fs.protected_fifos = 2` | Protects FIFOs in sticky dirs |
| `fs.suid_dumpable = 0` | No core dumps from setuid programs (they could leak secrets) |
| `net.ipv4.conf.all.accept_redirects = 0` | Ignore ICMP redirects (Module 02) |
| `net.ipv4.conf.all.send_redirects = 0` | Don't send them either |
| `net.ipv4.tcp_syncookies = 1` | SYN-flood protection (Module 02) |

#### Services (systemd)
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
What the less obvious lines do:
- `DynamicUser=yes`: systemd invents a throwaway uid for the service.
- `CapabilityBoundingSet` + `AmbientCapabilities`: the only power it may ever have is binding low ports, and it gets it without being root.
- `ProtectSystem=strict`: the whole filesystem is read-only except `ReadWritePaths`.
- `ProtectHome`, `PrivateTmp`, `PrivateDevices`: no home dirs, its own private `/tmp`, no hardware devices.
- `ProtectKernel*`, `ProtectControlGroups`: can't change sysctls, load modules or edit cgroups.
- `RestrictNamespaces`, `RestrictSUIDSGID`: can't create namespaces or setuid files.
- `LockPersonality`: can't change execution domain (an old exploit trick).
- `MemoryDenyWriteExecute`: no memory that is both writable and executable (blocks injected code; breaks JIT runtimes).
- `SystemCallFilter=@system-service`: a built-in seccomp allowlist for typical services. `SystemCallArchitectures=native` blocks 32-bit syscall tricks.

Check the unit's exposure score with `systemd-analyze security app.service`.

#### Containers (more in Module 14)
- [ ] Non-root `USER`, read-only root filesystem, drop ALL capabilities, `no-new-privileges`, seccomp RuntimeDefault, AppArmor/SELinux enabled.
- [ ] **Never** `--privileged`; never mount `/var/run/docker.sock` or the host's `/`; avoid `hostPID` / `hostNetwork`.
- [ ] Minimal images (distroless); no shells or package managers in production images.

#### Operations
- [ ] Automatic security updates or a fast patch SLA, **kernel included** (with reboots or livepatch).
- [ ] auditd/eBPF telemetry shipped **off-host** (execve, setuid changes, module loads, writes to `/etc`).
- [ ] File-integrity monitoring on critical files.
- [ ] Regular privesc audits (lab 03.3, Lynis, OpenSCAP CIS profiles).

---

### 3.13 Further reading and ethics

**Further reading** (from the README):
- Michael Kerrisk, *The Linux Programming Interface* (2010): ch. 9 (credentials), 15 (file attributes), 38–39 (secure privileged programs, capabilities).
- Man pages: `man 7 credentials`, `man 7 capabilities`, `man 7 namespaces`, `man 7 user_namespaces`, `man 7 cgroups`, `man 2 seccomp`, `man 2 openat2`, `man 8 ld.so` (secure-execution mode), `man 5 sudoers`, `man 5 systemd.exec`.
- Matt Bishop, "How to Write a Setuid Program" (1987); David Wheeler, *Secure Programming HOWTO*.
- Chen, Wagner & Dean, "Setuid Demystified" (USENIX Security 2002).
- GTFOBins: <https://gtfobins.github.io/>.
- Max Kellermann, ["The Dirty Pipe Vulnerability"](https://dirtypipe.cm4all.com/) (2022).
- Kernel Self-Protection Project <https://kspp.github.io/>; `kernel-hardening-checker`.
- CIS Benchmarks for Linux; Lynis; OpenSCAP.
- Docker's default seccomp profile; Kubernetes Pod Security Standards (Module 14).

**Ethics and law:** privilege-escalation techniques are only for systems you own or are explicitly authorized to test: your own VMs, these labs, CTF machines, pentests with written scope. The labs show each mechanism safely, in your own user context and in fake file trees in temp directories. Trying these on shared machines (a university server, an employer's host you weren't asked to assess, someone else's cloud instance) is **unauthorized access, even if you "only looked"**. When you find an escalation path in a system you're responsible for, fix it and report it properly.

---

## 4. Labs, with full answers

Each lab follows the same pattern: attack the `vulnerable/` version, fix it, and `bash test.sh` checks that the exploit **succeeds against `vulnerable/` and fails against `patched/`**. The README says to run all three with `make test-labs M=03` from the repo root on Linux.

**On a Mac:** these labs use Linux behaviour. Run them in the lab container: `make lab-shell` from the repo root, then `cd /book/modules/03-linux-os-internals/labs/<lab>` (see [00-setup/macos.md](../00-setup/macos.md)), or run `make test-labs-docker M=03` from the Mac.

**Test results while writing this sheet** (Linux lab container, non-root `student` user): **all three PASS**. On macOS directly, all three also PASS (lab 03.3's setup finds `true` wherever the OS keeps it; macOS has no `setcap`, so the Mac audit shows 8 findings, not 9).

### Lab 03.1: PATH hijacking through system()

[LAB.md](../modules/03-linux-os-internals/labs/path-hijack/LAB.md) · [SOLUTION.md](../modules/03-linux-os-internals/labs/path-hijack/SOLUTION.md) · Easy · 1 h · C + bash · folder `modules/03-linux-os-internals/labs/path-hijack`

**Goal:** see why `system("ls")` means "run whatever the **caller** says `ls` is". Hijack it through PATH, then patch it with `execve()`, an absolute path and a clean environment. Everything runs as you, so nothing is actually escalated: the lesson is the mechanism.

**The files:**

| File | What it is |
|---|---|
| `vulnerable/listdir.c` | Prints a header, then `system("ls -la")` |
| `patched/listdir.c` | `fork` + `execve("/bin/ls", argv, {PATH=/usr/bin:/bin, LC_ALL=C})` + `waitpid` |
| `exploit/hijack.sh` | Puts a fake `ls` first in PATH and checks for a marker file |
| `test.sh` | Builds both, runs the exploit against each |

**The bug:** `vulnerable/listdir.c` **line 21**:
```c
return system("ls -la") == 0 ? 0 : 1;      /* BUG: relative command, inherited PATH */
```
`system()` runs `/bin/sh -c "ls -la"` with the caller's whole environment. The shell resolves `ls` by searching `$PATH`, which the caller controls.

**Key background:**
- `system(cmd)` = `execve("/bin/sh", ["sh","-c",cmd], environ)`. It brings in PATH search, `IFS` word-splitting, shell metacharacters and the shell's startup handling.
- `execlp`/`execvp` (the **`p`** versions) **also search PATH**. `execve`/`execv` take an exact path and don't.
- `execve` is the only exec that takes an **explicit environment** (`envp`).

**The attack, step by step:**

1. Build both:
   ```bash
   cd modules/03-linux-os-internals/labs/path-hijack
   gcc -O0 -o /tmp/listdir-vuln vulnerable/listdir.c
   gcc -O0 -o /tmp/listdir-patched patched/listdir.c
   ```
2. Trace the vulnerable one: `strace -f -e trace=execve /tmp/listdir-vuln 2>&1 | grep -i execve`. Real output (from SOLUTION.md; `strace` isn't installed in the lab image used for this sheet):
   ```
   execve("/tmp/listdir-vuln", ["/tmp/listdir-vuln"], 0x7ffe50d745c8 /* 196 vars */) = 0
   [pid  3995] execve("/bin/sh", ["sh", "-c", "--", "ls -la"], 0x7ffda02383c8 /* 196 vars */) = 0
   [pid  3996] execve("/usr/bin/ls", ["ls", "-la"], 0x56499aad19b8 /* 196 vars */) = 0
   ```
   Read top to bottom: the binary starts; it runs `/bin/sh -c "ls -la"`; the shell searches PATH and finds `/usr/bin/ls`. All **196** environment variables were passed down. The choice of *which file is `ls`* was made at runtime from a list the caller controls. (Newer glibc adds the `"--"` you see; older glibc omits it.)
3. Hijack it:
   ```bash
   mkdir -p /tmp/evilph
   printf '#!/bin/sh\necho "fake ls ran: $(id -un)"\n' > /tmp/evilph/ls
   chmod +x /tmp/evilph/ls
   PATH=/tmp/evilph:$PATH /tmp/listdir-vuln
   ```
   Real output (SOLUTION.md, run as root in its environment):
   ```
   [listdir] directory listing:
   fake ls ran: root
   ```
   The real `ls` never ran. (It says `root` only because that environment ran as uid 0; normally it prints your username.)
4. Trace the patched one: one `execve` straight to `/bin/ls`, no shell, and **2 vars**:
   ```
   execve("/tmp/listdir-patched", ["/tmp/listdir-patched"], 0x7ffcf2cab858 /* 196 vars */) = 0
   [pid  4003] execve("/bin/ls", ["ls", "-la"], 0x7fff04653fc0 /* 2 vars */) = 0
   ```
   Running the hijack against it prints a real directory listing (`total 32`, `drwxr-xr-x …`). The attacker's PATH is ignored.

**How `exploit/hijack.sh` works:**
1. Makes a private temp dir with an `evil/` folder.
2. Writes `evil/ls`: it records `fake ls ran as <user> (uid <n>)` into a **marker file**, then runs `exec /bin/ls "$@"` so the output looks completely normal (a real attacker hides like this).
3. Runs the target with `PATH="$WORK/evil:$PATH"`.
4. If the marker exists → `EXPLOIT SUCCEEDED` (exit 0); otherwise `EXPLOIT FAILED` (exit 1).

**The fix** (`patched/listdir.c`, lines 19–34):
```c
char *const argv[] = {"ls", "-la", NULL};
char *const envp[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", NULL};
pid_t pid = fork();
if (pid == 0) {
    execve("/bin/ls", argv, envp);          // absolute path, explicit env
    perror("execve"); _exit(127);
}
waitpid(pid, &status, 0);
```
Three changes, each closing a different door:
1. **No `system()`, no shell:** no PATH search, no `IFS` splitting, no metacharacter injection if an argument were ever attacker-controlled.
2. **Absolute path `/bin/ls`:** the file that runs is fixed at compile time.
3. **Explicit minimal `envp`:** only `PATH` and `LC_ALL`. `LD_PRELOAD`, `BASH_ENV`, `PYTHONPATH` etc. never reach the child. An **allowlist**, not a fragile blocklist.

`fork` + `execve` + `waitpid` keeps the same "run it, wait, return its status" behaviour as `system()`.

**Is `system("/bin/ls -la")` enough?** No. It removes the PATH search for `ls`, but still goes through `/bin/sh -c`: shell parsing and the shell's environment handling remain. **Is `execvp("ls", …)` safe?** No: `execvp` searches PATH too.

**What the fix doesn't cover:** a writable `/bin/ls` or a writable directory on the way to it. The invariant: **anything a privileged program executes must be writable only by root.** Lab 03.3 audits this.

**When does it become real privilege escalation?** When the program runs with more privilege than whoever controls PATH: setuid-root binary, a sudo rule, a root cron job, or a daemon spawning helpers. Then the fake `ls` runs as root.

**Detection:**
- Code review / SAST (e.g. Semgrep): flag `system()`, `popen()`, `execlp`/`execvp`, `subprocess(..., shell=True)` in anything privileged.
- Runtime (auditd, eBPF tools like Falco or Tetragon): a privileged process executes a binary from `/tmp`, `/dev/shm`, `/var/tmp`, or outside system directories.

**What test.sh checks:** builds both with `-Wall`; **sanity**: the patched binary still prints its `listdir` header; runs `hijack.sh` on each. The vulnerable one must return 0 and the patched one 1. Real output (run while writing this sheet, in the lab container):
```
== sanity: both list the directory ==
== vulnerable ==
[+] fake ls ran as student (uid 1001)
EXPLOIT SUCCEEDED: PATH lookup resolved to the attacker's ls
== patched ==
EXPLOIT FAILED: the binary did not run our ls
PASS
```

**Common mistakes:** the fake `ls` isn't executable or isn't first in PATH; forgetting `strace -f` (you won't see the child); `execve: No such file or directory` if your distro has no `/bin/ls` (most symlink `/bin` → `/usr/bin`, so it works); judging by the listing instead of the marker (the fake deliberately looks normal).

**Stretch goals:** use `posix_spawn()`; switch the vulnerable code to `execvp("ls", …)` (still hijackable); read `man 8 ld.so` on `AT_SECURE`; write an auditd rule logging `execve` from under `/tmp`.

### Lab 03.2: TOCTOU symlink race

[LAB.md](../modules/03-linux-os-internals/labs/toctou-symlink/LAB.md) · [SOLUTION.md](../modules/03-linux-os-internals/labs/toctou-symlink/SOLUTION.md) · Medium · 1–2 h · C + Python · folder `modules/03-linux-os-internals/labs/toctou-symlink`

**Goal:** a "privileged" helper checks a file **by name**, then opens it **by name again**. Swap the file for a symlink inside that window and make it write to a file it never checked. Then patch it to check the **object it holds** (`openat` + `O_NOFOLLOW` + `fstat`) and show that all three attacks fail.

The helper is "privileged" by **role**, not by uid: imagine it runs as root to write into a root-owned spool directory for users. The test runs as you; what it checks is mechanical (did the helper write into `protected/app.conf`?), so it works the same either way.

**The program:** `spoolwrite SPOOLDIR NAME` appends one line from stdin to `SPOOLDIR/NAME`. `NAME` may not contain `/`.

**The bug** (`vulnerable/spoolwrite.c`): the path string is resolved by the kernel **three** times:
```c
if (access(path, W_OK) != 0) ...            // line 43: lookup #1 (check)
if (lstat(path, &st) != 0) ...              // line 44: lookup #2 (check)
/* lines 45-46: refuse if not a regular file, or not owned by getuid() */
printf("CHECKED %s\n", path);               // line 47
if (!fgets(line, sizeof line, stdin)) ...   // line 52: BLOCKS = the attacker's window
int fd = open(path, O_WRONLY | O_APPEND);   // line 55: lookup #3 (use), follows symlinks  <- BUG
```
Because it waits for stdin between check and use, the window is as long as the attacker wants, so the race is **deterministic**. (In real bugs the window is microseconds, and attackers win by retrying in a loop, slowing the victim with deep directory trees, or using inotify.)

**Background:**
- A **path is not a handle.** Each syscall that takes a path walks the directory entries again, at that instant.
- A **file descriptor is a handle.** Once `open` returns, the fd points at one inode forever.
- `O_NOFOLLOW` makes `open` fail with **`ELOOP`** if the last component is a symlink.
- `access()` checks with the **real** uid (designed for setuid programs), and is itself a classic TOCTOU trap.

**The attack:**

1. Build and use normally:
   ```bash
   cd modules/03-linux-os-internals/labs/toctou-symlink
   gcc -O0 -o /tmp/spool-vuln vulnerable/spoolwrite.c
   gcc -O0 -o /tmp/spool-patched patched/spoolwrite.c
   mkdir -p /tmp/s && : > /tmp/s/me.log && echo hi | /tmp/spool-vuln /tmp/s me.log && cat /tmp/s/me.log
   ```
   Output: `CHECKED /tmp/s/me.log`, `WROTE`, `hi`.
2. By hand, with two terminals: terminal 1 runs `/tmp/spool-vuln /tmp/s me.log` (prints `CHECKED`, waits). Terminal 2: create `/tmp/other.txt`, then `rm /tmp/s/me.log && ln -s /tmp/other.txt /tmp/s/me.log`. Back in terminal 1, type a line. It lands in `/tmp/other.txt`.
3. Automated: `python3 exploit/race.py /tmp/spool-vuln`.

**How `exploit/race.py` works:** for each variant it makes a fresh temp dir with `spool/` and `protected/app.conf` (content `# protected config, must not be modified by spoolwrite`), starts the helper on `spool/me.log`, and checks whether the payload `attacker_line=1` ends up in `app.conf`.

| Variant | Setup | What happens to the vulnerable helper |
|---|---|---|
| **swap** | Real empty `me.log`. When the helper prints `CHECKED`, the hook runs `os.unlink(log)` then `os.symlink(target, log)`, then the payload is sent. | Checks passed on the real file; `open()` follows the new symlink. **MODIFIED** |
| **symlink** | `me.log` is already a symlink when the helper starts | `lstat` doesn't follow symlinks, sees a link, refuses: `not a regular file`. **untouched**. (This is why the swap is needed.) |
| **hardlink** | `os.link(target, log)`: `me.log` is the same inode as `app.conf` | `lstat` sees a regular file owned by you; all checks pass with **no race at all**. **MODIFIED** |

Real output against the vulnerable helper (run while writing this sheet):
```
  [swap    ] helper: CHECKED /tmp/tmpu3y9hxdg/spool/me.log | WROTE -> protected file MODIFIED
  [symlink ] helper: - | refused: not a regular file -> protected file untouched
  [hardlink] helper: CHECKED /tmp/tmp_nnbco5k/spool/me.log | WROTE -> protected file MODIFIED
EXPLOIT SUCCEEDED: helper wrote outside the file it checked
```

The swap as a timeline:

| Time | Helper | Attacker | `me.log` is… |
|---|---|---|---|
| 1 | `access(me.log)` OK, `lstat(me.log)` OK | | a real file (time of check) |
| 2 | blocked on stdin | `rm me.log; ln -s app.conf me.log` | now a symlink |
| 3 | `open(me.log)` follows the link, writes | | (time of use) → `app.conf` modified |

**The fix** (`patched/spoolwrite.c`):
```c
int dirfd = open(argv[1], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);      // line 36
int fd = openat(dirfd, argv[2], O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC);  // line 39
fstat(fd, &st);                                                                 // line 43
if (!S_ISREG(st.st_mode) || st.st_uid != getuid() || st.st_nlink != 1) refuse(); // lines 44-46
/* print CHECKED, read the line from stdin */
write(fd, line, strlen(line));                                                  // line 53: SAME object
```
The rule: **check the object you will use, not the name you looked up earlier.** Each change maps to one attack:
1. **Open the spool directory once, then `openat(dirfd, name)`** with a single-component name (it also rejects `.` and `..`): a parent directory swapped later can't redirect it.
2. **`O_NOFOLLOW` on the `openat`:** if `name` is a symlink at open time → `ELOOP`. Stops the pre-placed and the swapped-in symlink.
3. **`fstat(fd)` instead of `lstat(path)`:** checks the inode actually held.
4. **`st_nlink != 1`:** rejects hard links.

The window still exists (it still reads stdin after `CHECKED`), but there's nothing left to change through it.

Real output against the patched helper, three different refusals (run while writing this sheet):
```
  [swap    ] helper: CHECKED /tmp/tmp259g4bka/spool/me.log | WROTE -> protected file untouched
  [symlink ] helper: - | openat (symlinks refused): Too many levels of symbolic links -> protected file untouched
  [hardlink] helper: - | refused: file has 2 links -> protected file untouched
EXPLOIT FAILED: protected file untouched in all variants
```
- **swap:** it still says `CHECKED` and `WROTE`, but the write went through the fd it opened **before** the swap, i.e. into the original `me.log`. The swap changed the directory entry, not the open file.
- **symlink:** `ELOOP`, shown as "Too many levels of symbolic links".
- **hardlink:** `fstat` shows 2 links → refused.

**What the fix doesn't cover:**
- A writer who **already** has the file open before the helper starts.
- Filesystems where uid checks are meaningless (some network/FUSE mounts).
- Deeper nested paths: use `openat2()` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`.
- A real setuid helper should also **drop to the caller's uid** (`setresuid` / `setfsuid`) around the open, so the kernel's own permission check applies. Stronger than any `access()`-style emulation.

**Detection:**
- Kernel: `fs.protected_symlinks=1`, `fs.protected_hardlinks=1`, `fs.protected_regular=2`.
- Runtime: auditd/eBPF on privileged processes opening files through symlinks in `/tmp`-like directories; inotify honeypot files in spool dirs.
- Code review: `access()` then `open()`, `stat()` then `open()`, and `mktemp()` / `tmpnam()` (use `mkstemp` / `O_TMPFILE`).

**What test.sh checks:** builds both; **sanity**: the patched helper still appends `hello` to a normal file; then `race.py` must return 0 on the vulnerable helper and 1 on the patched one. Result here: **PASS** (in the container and on macOS).

**Common mistakes:** sending the payload before swapping (swap after `CHECKED`); `EPERM` on `os.link` on hardened kernels (`fs.protected_hardlinks=1` with a target you don't own; the lab's target is yours, so it works); the patched helper refusing a genuine file with "2 links" (by design: a spool file should have exactly one name).

**Stretch goals:** remove the stdin window and win the microsecond race with a tight `renameat2(RENAME_EXCHANGE)` loop; rewrite the patch with `openat2()`; add `setfsuid()` privilege dropping.

### Lab 03.3: Privilege-escalation enumeration

[LAB.md](../modules/03-linux-os-internals/labs/privesc-enum/LAB.md) · [SOLUTION.md](../modules/03-linux-os-internals/labs/privesc-enum/SOLUTION.md) · Easy–Medium · 1–2 h · Python 3 (stdlib) + bash · folder `modules/03-linux-os-internals/labs/privesc-enum`

**Goal:** after a foothold, attackers enumerate the host for misconfigurations that lead to root. Defenders should run the same checks first. Use (and extend) an audit script that reads a filesystem tree and reports the classic escalation paths.

**Safe by design:** the lab builds two **fake host trees** in a temp dir (one misconfigured, one hardened) and audits them with `--root`. Nothing on your real system changes. Without `--root` it does a read-only audit of your own machine.

**The files:**

| File | What it is |
|---|---|
| `vulnerable/setup_box.sh` | Builds a fake tree with **8 planted issues** |
| `patched/setup_box.sh` | The same tree, hardened |
| `exploit/privesc_audit.py` | The read-only enumerator |
| `test.sh` | Builds both trees, audits both |

**There's no single code bug.** The "bug" is eight misconfigurations, each a place where a low-privileged user (`deploy`) can influence something root reads or executes:

| # | Planted issue (`vulnerable/setup_box.sh`) | Path to root |
|---|---|---|
| 1 | `/etc/passwd` mode **0666** (line 23) | Append `evil:x:0:0::/root:/bin/bash` → a second uid-0 account. `su evil`. |
| 2 | `/etc/shadow` mode **0644** (line 25) | Read the hashes, crack offline with `hashcat` / `john` |
| 3 | `deploy ALL=(root) NOPASSWD: /usr/bin/vim, /usr/bin/find` (line 29) | `sudo vim -c ':!/bin/sh'` or `sudo find . -exec /bin/sh \; -quit` → root shell |
| 4 | Cron `* * * * * root /opt/backup/run.sh` with the script **0777** (lines 32–34) | Overwrite `run.sh` with a payload; within a minute root runs it |
| 5 | Setuid-root copy of `find` (mode **4755**, lines 36–37; a copy of `true` stands in) | `find . -exec /bin/sh -p \; -quit` (`-p` keeps euid 0) → root shell |
| 6 | `/opt/tools` mode **0777**, first in `/etc/environment` PATH (lines 39–40) | Drop a fake `tar`/`ls` there; root's scripts run it (lab 03.1) |
| 7 | `docker:x:999:deploy` in `/etc/group` (line 26) | `docker run -v /:/host -it alpine chroot /host sh` → root on the host filesystem |
| 8 | `setcap cap_setuid+ep` on `/usr/bin/python3` (lines 42–45, only if `setcap` works) | `python3 -c 'import os; os.setuid(0); os.system("sh")'` → root |

**Why some of these are "root":**
- **docker group:** the Docker daemon runs as root and listens on a socket that group members can use. It will happily start a container that mounts the host's `/` with full privileges. Same for `lxd`; `disk` gives raw block-device access.
- **sudo for vim/find:** both can start other programs (`:!sh` in vim, `-exec` in find), which inherit root. A sudo rule for any GTFOBins binary is effectively `sudo ALL`.
- **Cron every minute:** the short wait doesn't lower the impact. Severity is about what the attacker finally gets.

**The attack (the audit):**
```bash
cd modules/03-linux-os-internals/labs/privesc-enum
bash vulnerable/setup_box.sh /tmp/box-vuln
bash patched/setup_box.sh /tmp/box-fixed
python3 exploit/privesc_audit.py --root /tmp/box-vuln --user deploy
```
Real output (from SOLUTION.md, in an environment where `setcap` works, giving **9** findings; a root run in the lab container while writing this sheet gave the same 9, including the `cap_setuid=ep` line):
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
As a **normal user**, you get **8** findings: `setcap` needs root (or `CAP_SETFCAP`), so the capability can't be planted and that line is missing. That's expected. Why 9 findings for 8 issues: the sudo rule counts twice (vim and find).

**How `privesc_audit.py` works** (one function per check):

| Check | What it does |
|---|---|
| `check_files` | `/etc/passwd`, `/etc/sudoers`, `/etc/crontab` writable by others; `/etc/shadow` readable or writable by others |
| `check_cron` | Parses `/etc/crontab` and `/etc/cron.d/*`; keeps lines with 7+ fields where field 6 is `root`; flags if the **script or its directory** is world-writable |
| `check_suid_and_caps` | Walks `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`, `/usr/local/*`, `/opt`. Setuid-root + in the shell-capable list → HIGH; setuid-root not in the standard list (`passwd`, `su`, `sudo`, `mount`, `ping`, `pkexec`…) → MEDIUM. Runs `getcap` on each file: `cap_setuid`, `cap_sys_admin` or `cap_dac_override` → HIGH; other dangerous caps → MEDIUM |
| `check_path` | Reads PATH from `/etc/environment` (plus your own PATH when auditing the real system). World-writable **and not sticky** → HIGH; group-writable with a non-root group → MEDIUM |
| `check_sudoers` | `/etc/sudoers` and `/etc/sudoers.d/*`, lines for `--user` or `%group`. `ALL` → HIGH with NOPASSWD, else MEDIUM; a shell-capable binary → HIGH; a `*` wildcard → MEDIUM |
| `check_groups` | `--user` in `docker`, `lxd`, `disk` → HIGH; in `adm`, `shadow`, `sudo`, `wheel` → MEDIUM |

Two details worth knowing:
- **The sticky exclusion:** `/tmp` is world-writable but sticky, so it isn't the same risk as a plain 0777 directory in PATH.
- **The "fakeroot" trick:** without real root, `setup_box.sh` can't create uid-0 files. So with `--root`, files owned by **whoever owns the fake tree** count as "root-owned" (`root_uids = {0, os.stat(root).st_uid}`). Without `--root`, only uid 0 counts, so auditing your real machine doesn't flag files you merely own.

**Exit code:** any HIGH finding → prints `EXPLOIT SUCCEEDED`, exit 0. None → `EXPLOIT FAILED`, exit 1. For an audit, read it the other way round: **exit 1 is the good, clean result.**

**The fix** (`patched/setup_box.sh`): no code to patch; each line of the hardened script is one control.

| Planted issue | Fix | What it closes |
|---|---|---|
| `/etc/passwd` 0666 | 0644, root-owned | Only root can add a uid-0 account |
| `/etc/shadow` 0644 | 0640 (root:shadow in real life) | `deploy` can't read hashes |
| `NOPASSWD: vim, find` | `NOPASSWD: /usr/bin/systemctl restart app.service` | One exact, argument-pinned command that can't spawn a shell |
| Cron runs 0777 script | Script **and** its directory root-owned 0755 | `deploy` can't change what root runs |
| Setuid-root `find` | Mode 0755, no setuid | `find` runs as the caller |
| `/opt/tools` (0777) first in PATH | Removed from PATH (directory not created) | No writable dir to hijack |
| `deploy` in `docker` | `docker:x:999:` (no members) | No root-equivalent socket access |
| `cap_setuid` on python3 | No file capabilities | No `setuid(0)` shortcut |

**The subtle one is sudo:** `systemctl restart app.service` has a **fixed argument**. A rule for plain `systemctl` (any arguments) or `vim` would still be exploitable (`systemctl` can open a pager, which can spawn a shell; `vim` has `:!sh`). For editing files, use `sudoedit`.

Hardened result (real):
```
privesc audit of /tmp/bf for user 'deploy': 0 findings
EXPLOIT FAILED: no high-severity escalation path found
rc=1
```

**Why the fix works:** it restores the invariant: **anything root executes or trusts must be writable only by root, and any delegated privilege must be too narrow to become a general shell.**

**What it doesn't cover:** kernel exploits (patch the kernel, §3.10), credentials lying around (history files, `.env`, cloud keys), weak passwords, and root services with their own bugs. It finds **configuration** escalation paths, not every road to root.

**Detection:**
- Run the audit (or Lynis/OpenSCAP) in CI against golden images; fail the build on HIGH.
- File-integrity monitoring (AIDE, osquery `file_events`) on `/etc/passwd`, `/etc/shadow`, `/etc/sudoers*`, `/etc/cron*`, and setuid-bit changes.
- osquery scheduled queries: `SELECT * FROM suid_bin;`, new members of `docker`/`sudo`, `process_file_events` for writes to scripts cron runs.

**What test.sh checks:** builds both trees; audits both; the vulnerable audit must exit 0 and the hardened one 1; and it greps the vulnerable output for **every** planted issue: `/etc/passwd mode`, `/etc/shadow mode`, `sudo: vim`, `sudo: find`, `cron: root runs`, `setuid-root /usr/bin/find`, `writable PATH dir /opt/tools`, `group docker`, plus `file capabilities` **only if** `getcap` shows `setcap` actually worked. Result here: **PASS** as non-root (8 findings) and as root (9 findings) in the lab container.

**Common mistakes:** passing a `--user` that doesn't match the sudoers line (use `--user deploy`); a cron line with fewer than 7 fields or a non-`root` user field (it needs five schedule fields, then `root`, then the path, e.g. `* * * * * root /path`); reading `EXPLOIT FAILED` on the hardened box as a failure (it's the clean result).

**Stretch goals:** add checks for NFS `no_root_squash`, writable systemd units/timers, readable SSH private keys in `/home`, passwords in `.bash_history`, world-writable `/etc/ld.so.preload`; JSON output with a fix command per finding; port the checks to osquery SQL; detect a kernel older than the distro's latest security release. Compare with LinPEAS and `lynis audit system` on a VM you own.

### Project 03 (portfolio): Host and container hardening auditor

[project.md](../modules/03-linux-os-internals/project.md). Build a tool that **audits** hosts and images against a hardening baseline, **explains** each finding (escalation path + fix), and **watches** at runtime for the behaviours those misconfigurations enable.

**Must have:**
1. **Static audit** (extend lab 03.3) of a live host (read-only) or a mounted image root (`--root`): accounts; `passwd`/`shadow`/`sudoers` permissions; sudo rules (shell-capable binaries, wildcards, `env_keep`); cron, systemd units and timers and everything they execute; setuid/setgid binaries vs an allowlist; file capabilities; PATH directories in every privileged context; the sysctl baseline (§3.12); a systemd hardening score (compare to `systemd-analyze security`).
2. **Container image audit:** unpack an OCI image (`docker save` or `skopeo`) **safely** (watch for path traversal and symlinks in tar entries), then audit the root fs and the image config: `User`, `ExposedPorts`, env vars that look like secrets, shells/package managers present.
3. **Kubernetes manifest audit:** `securityContext` (runAsNonRoot, allowPrivilegeEscalation, capabilities, seccompProfile, readOnlyRootFilesystem), hostPath/hostPID/hostNetwork, privileged.
4. **Reports:** severity, evidence, why it matters, the fix; as text, JSON and SARIF.

**Should have:** eBPF runtime telemetry (bpftrace or libbpf/BCC) for: a privileged process executing from a world-writable dir; setuid/setgid or file-capability changes; writes to `/etc/passwd`, `/etc/shadow`, `/etc/sudoers*`, cron dirs; a root `open()` following a symlink in a sticky world-writable dir. Plus **detection tests**: reproduce each behaviour in a VM and assert exactly one alert fires.

**Nice to have:** auto-generate a seccomp profile from a recorded strace/eBPF trace, and a systemd hardening block; a fleet mode as an osquery pack.

**Architecture:** collectors (host / image root / k8s YAML) → facts (JSON) → unit-tested rules → findings → text/JSON/SARIF; in parallel, eBPF probes → events → runtime rules → alerts.

**Milestones:**

| # | Milestone | Done when |
|---|---|---|
| 1 | Port the lab auditor into a package with rule modules and tests | Lab fake trees give the same findings |
| 2 | Safe OCI unpacking + image config audit | A test image with a malicious tar entry (`../../etc/x`) is unpacked safely and flagged |
| 3 | systemd + sysctl + K8s checks | Scores match `systemd-analyze security` within reason |
| 4 | SARIF + CI integration | Findings appear in GitHub code scanning for a Dockerfile repo |
| 5 | eBPF runtime rules + detection tests | Each runtime rule has a VM test |
| 6 | Seccomp profile generator | The generated profile runs a sample app's test suite |

**A great version:** one-sentence mechanism + copy-paste fix per finding; near-zero false positives on stock Ubuntu/Debian and distroless; a threat-modeled unpacker (tar bombs, symlink/hard-link entries, device files, absurd sizes); tested runtime detections.

**Interview pitch:** *"I turned the classic privesc checklist into tested rules that run in CI against images and manifests, and paired each misconfiguration with a runtime detection for the behavior it enables."* Be ready to go deep on why `openat` + `fstat` fixes TOCTOU, why the docker group is root, why `no_new_privs` neutralizes setuid binaries, and the trade-offs (static vs runtime, per-distro setuid allowlists, eBPF overhead, the shared kernel).

---

## 5. Commands to remember

"Lab container" = `make lab-shell` (Linux, non-root `student`). "VM" = a disposable Linux VM where you have root. Most of these don't exist or behave differently on macOS.

| Command | What it does | Where to run it |
|---|---|---|
| `id` | Your uid, gid and groups | anywhere |
| `grep -E 'Uid\|Gid\|Groups\|Cap' /proc/self/status` | Real/effective/saved/fs uids, groups, capability masks | lab container or VM |
| `capsh --decode=00000000a80425fb` | Turn a capability hex mask into names | lab container or VM |
| `getcap -r / 2>/dev/null` | List every file with file capabilities | VM |
| `setcap cap_net_bind_service+ep /usr/bin/myserver` | Give one binary one capability | VM (root) |
| `strace -f -e trace=execve ./prog` | Watch which programs it runs (`-f` follows children) | VM (install `strace`) |
| `strace -f -e trace=openat,execve,connect -o trace.txt cmd` | Watch files, programs and connections, saved to a file | VM |
| `ls -l`, `stat file` | Mode bits, owner, link count | anywhere |
| `getfacl file` / `setfacl` | Read / set POSIX ACLs | lab container or VM |
| `chattr +i file` / `lsattr` | Make immutable / list attributes | VM (root) |
| `find / -xdev -perm -4000 -o -perm -2000` | Find setuid / setgid files | VM |
| `find / -xdev -type f -perm -0002` | Find world-writable files | VM |
| `awk -F: '($2==""){print}' /etc/shadow` | Find accounts with empty passwords | VM (root) |
| `sudo -l` | What sudo lets you run | VM |
| `visudo -f /etc/sudoers.d/deploy` | Safely edit a sudoers file | VM (root) |
| `systemctl list-timers` | List systemd timers | VM |
| `systemd-analyze security app.service` | A unit's exposure score | VM |
| `unshare --pid --fork --mount-proc bash` | New pid namespace (you are pid 1) | VM (root) |
| `unshare --user --map-root-user bash; id` | Be "root" inside a user namespace only | VM |
| `lsns` / `nsenter -t <pid> -a` | List namespaces / enter a process's namespaces | VM (root) |
| `aa-status` / `getenforce` | AppArmor status / SELinux mode | VM |
| `ausearch -m avc`, `audit2why` | Read SELinux denials | SELinux VM |
| `ss -lntp` | Services listening on TCP and their processes | VM |
| `gcc -O0 -o /tmp/listdir-vuln vulnerable/listdir.c` | Build a lab binary | lab container |
| `bash test.sh` | Run one lab's test, from its folder | lab container (03.1, 03.2 also on Mac) |
| `python3 exploit/privesc_audit.py --root /tmp/box-vuln --user deploy` | Audit the fake tree | lab container |
| `python3 exploit/privesc_audit.py --user $USER` | Read-only audit of the machine you're on | VM |
| `make test-labs M=03` | Run all Module 03 lab tests | Linux, repo root |
| `make test-labs-docker M=03` | Same, inside the container | Mac, repo root |

---

## 6. Defense in depth

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| **Non-root service users** | Credentials | Direct root-level damage after an app compromise | Escalation via misconfiguration or kernel bugs |
| **Dropping capabilities** | Credentials | Use of specific root powers (raw sockets, mount, setuid…) | Bugs in code that keeps the remaining capabilities |
| **`no_new_privs`** | Credentials | Gaining privilege via setuid / file-capability binaries | Kernel exploits; already-privileged processes |
| **Correct file permissions/ownership** | DAC | Tampering with credential files, cron scripts, units, PATH dirs | Processes with `CAP_DAC_OVERRIDE` or root |
| **sudo with exact commands** | Policy | Shell escapes, arbitrary root commands | Bugs in the allowed command; sudo's own vulnerabilities |
| **`execve` + absolute paths + clean env** | Code | PATH / environment hijacking (lab 03.1) | Writable system binaries or directories |
| **`openat` / `O_NOFOLLOW` / `fstat`** | Code | Symlink and hard-link TOCTOU (lab 03.2) | Races on other resources (PIDs, signals, IPC) |
| **`fs.protected_*` sysctls** | Kernel | Common `/tmp` symlink / hardlink / FIFO attacks | Races in non-sticky directories the attacker controls |
| **Namespaces** | Kernel | Seeing host processes, mounts, network | Kernel bugs; misconfiguration (host mounts, `--net=host`) |
| **cgroups** | Kernel | Resource exhaustion, fork bombs | Confidentiality and integrity attacks |
| **seccomp** | Kernel | Reaching unneeded syscalls (attack surface) | Bugs in allowed syscalls; file-level policy |
| **AppArmor / SELinux** | Kernel (MAC) | Access outside the profile, even as root | Kernel exploits; overly broad profiles; permissive mode |
| **Patching + kernel hardening** | Kernel | Known kernel bugs; makes exploits less reliable | 0-days |
| **gVisor / microVMs** | Architecture | Exposing the host kernel to untrusted code | Bugs in the sandbox or hypervisor (a much smaller surface) |
| **auditd / eBPF + FIM** | Detection | Undetected persistence and tampering | Attackers who disable telemetry first (so ship logs off-host) |

---

## 7. Common mistakes

1. **Running services as root "because it needs port 80".** Use `CAP_NET_BIND_SERVICE` or a reverse proxy. Root makes every app bug a root bug.
2. **Calling `system()` / `popen()` / `shell=True`** in code that runs with privilege, or with any user input. You inherit PATH hijacking and shell injection.
3. **Checking a path, then using it** (`access`/`stat` then `open`), and creating temp files with predictable names. That's TOCTOU (lab 03.2).
4. **Forgetting `O_CLOEXEC`.** Privileged open files leak into every child process.
5. **Secrets in argv or environment variables.** Visible via `/proc`, `ps`, crash dumps and child processes.
6. **Broad sudo rules** (`NOPASSWD: ALL`, editors, interpreters, wildcards) handed out for convenience. Any of them is a root shell.
7. **Adding developers to the `docker` group** without realising it equals root on that host, with no password and no audit trail.
8. **`chmod 777` to fix a permission error**, especially on PATH directories or scripts cron runs. That's an open door to whatever root runs.
9. **Disabling SELinux/AppArmor** instead of fixing the policy. You lose the one control that limits root.
10. **Treating containers as a boundary for untrusted code** while sharing the host kernel. One kernel bug = host compromise.
11. **Not patching kernels** because rebooting is inconvenient. Kernel bugs like Dirty Pipe are simple and reliable root.
12. **Assuming `/tmp` is private.** It's shared by all users unless `PrivateTmp=yes` or per-user tmp is used.

---

## 8. Interview questions, with short answers

**1. Real vs effective vs saved uid? Why does the saved uid exist?**
Real = who started the process. Effective = what most permission checks use. Saved = a copy of the effective uid from exec, so a setuid program can drop privilege temporarily (euid = ruid) and later take it back (euid = saved). To drop **permanently**, set all three (`setresuid(r, r, r)`) and **check that it worked**: ignoring a failed `setuid()` return value has caused real vulnerabilities.

**2. How does Linux decide whether a process can open a file for writing?**
seccomp may block the syscall first. Then path resolution: every directory needs search (`x`); symlinks are followed subject to `fs.protected_symlinks`. Then DAC on the final inode: euid (fsuid) is the owner → owner bits; else egid or a supplementary group matches → group bits; else other bits. ACLs refine this. `CAP_DAC_OVERRIDE` bypasses it (`CAP_FOWNER` for owner-only operations). LSM hooks can still deny. Read-only mounts also refuse writes.

**3. Why is a setuid-root program a security boundary, and what does the attacker control?**
It runs as root but is started by an unprivileged user, so everything from the caller is hostile: argv (including argv[0]), environment, inherited fds (including closed 0/1/2), current directory, umask, resource limits, signals, and filesystem state (symlinks, races). The loader's secure mode only cleans some variables, for the loader itself.

**4. What's wrong with `system()` in a privileged program, and how do you fix it?**
It runs `/bin/sh -c` with the inherited environment, so the caller's PATH decides which binary runs (and IFS/ENV may matter). Any user input in the string is also shell injection. Fix: `fork` + `execve` (or `posix_spawn`) with an absolute path, an argv array and a minimal explicit environment. Drop privilege before running anything that doesn't need it.

**5. Explain TOCTOU and the correct fix on filesystems.**
A property is checked on a **name**, then the name is resolved again for the use, and the object behind it changes in between (symlink swap, rename, hard link). Fix: work on file descriptors. Open once with `O_NOFOLLOW` (`openat` relative to a trusted directory fd, or `openat2` with `RESOLVE_*`), check with `fstat` on that fd, use the same fd. In setuid code, drop to the user's uid for the open so the kernel does the check. Use `mkstemp` / `O_TMPFILE` for temp files.

**6. What are capabilities? Name three that are effectively root.**
Root's power split into about 41 pieces that can be given to processes or files separately. Effectively root: `CAP_SYS_ADMIN` (mount, namespaces, much more), `CAP_SETUID` (become uid 0), `CAP_DAC_OVERRIDE` (write any file, e.g. `/etc/shadow`), `CAP_SYS_MODULE` (load kernel code), `CAP_SYS_PTRACE` (inject into root processes). Give narrow ones like `CAP_NET_BIND_SERVICE` instead of root.

**7. What does `no_new_privs` do and why do container runtimes set it?**
`PR_SET_NO_NEW_PRIVS` stops this process and its descendants from gaining privilege through `execve`: setuid/setgid bits and file capabilities are ignored. It's also required for unprivileged seccomp. In containers (`allowPrivilegeEscalation: false`) it stops a compromised non-root process escalating through any setuid binary in the image.

**8. A developer wants to join the docker group to avoid typing sudo. What do you say?**
The docker group gives access to the Docker daemon's socket. The daemon runs as root and will start containers that mount the host's root filesystem or run privileged. So docker group = root on that host, with no password and no auditing. Alternatives: rootless Docker or Podman, a remote build service, or sudo for specific docker commands with logging.

**9. Namespaces vs cgroups?**
Namespaces control what a process can **see** (pid tree, mounts, network, hostname, IPC, uid mappings). cgroups control what it can **use** (CPU, memory, I/O, pids, devices). Neither limits what syscalls do with what's visible; that's capabilities, seccomp and LSMs. None of them protect against kernel bugs.

**10. Why isn't a container a strong boundary for untrusted code? What instead?**
All containers share the host kernel, so any kernel bug reachable through allowed syscalls (a large surface) means host compromise. Misconfigurations (privileged mode, host mounts, the Docker socket, extra capabilities) make it worse. For untrusted code add a second kernel boundary: gVisor (a user-space kernel that intercepts syscalls), microVMs (Firecracker, Kata) or full VMs, plus tight seccomp.

**11. What is seccomp-bpf and what are its limits?**
A per-process BPF filter run on every syscall, based on the syscall number and register arguments, with actions like allow, errno, kill, trap, log or user notification. It's irrevocable and inherited. It **can't look behind pointers** (paths, buffers), so it can't say "may only open `/etc/app.conf`"; that's for LSMs or Landlock. Per-app allowlists are hard to maintain, so most deployments use a default profile that blocks known-dangerous syscalls (Docker's).

**12. AppArmor vs SELinux?**
Both are LSM-based MAC. AppArmor: per-program profiles keyed on **paths**; easy, but confusable by hard links and bind mounts. SELinux: **labels** on every subject and object, rules between types; more expressive and robust (labels follow inodes), supports MLS/MCS (used to separate containers), but hard to learn and so often disabled. Either one, enforcing, is a strong second line of defense, even against root.

**13. You have a shell as www-data during an authorized test. What do you check first?**
`id` and groups (docker, lxd, adm, disk); `sudo -l`; kernel version and patch level; setuid/setgid binaries and file capabilities; cron jobs, systemd timers and whether what they run is writable; writable files/dirs in PATH or service paths; credentials in config files, environment, history, the web app's config (DB passwords reused for root); services on localhost (`ss -lntp`); mounted shares (NFS `no_root_squash`); container signs (`/.dockerenv`, cgroup paths, mounted sockets). Report each as a finding with a fix.

**14. Why not pass secrets in environment variables or command-line arguments?**
Arguments are visible to **every user** via `/proc/<pid>/cmdline` and `ps`. Environment variables are readable via `/proc/<pid>/environ` by the same user and root, are inherited by every child (including shells an attacker spawns), and end up in crash dumps, debug pages (`/env` endpoints, phpinfo) and logs. Use tightly-permissioned files, mounted secrets, or a secrets manager with short-lived credentials.

**15. What are user namespaces, and why do some distros restrict them?**
They map uids so a process can be uid 0 with full capabilities **inside** the namespace while unprivileged outside, which enables rootless containers. But they expose kernel code that used to need real root (mounting some filesystems, netfilter config) to any local user, and many recent kernel privilege escalations used exactly that. Restricting them (sysctls, AppArmor userns rules) shrinks kernel attack surface on hosts that don't need them.

**16. How would you harden a systemd service running a web app?**
Dedicated or dynamic user; `NoNewPrivileges=yes`; minimal `CapabilityBoundingSet` (only `CAP_NET_BIND_SERVICE` if needed); `ProtectSystem=strict` with explicit `ReadWritePaths`; `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `ProtectKernel*`, `RestrictNamespaces`, `RestrictSUIDSGID`; `MemoryDenyWriteExecute` if the runtime allows; `SystemCallFilter=@system-service`; resource limits (`MemoryMax`, `TasksMax`); check with `systemd-analyze security`; add an AppArmor/SELinux profile.

**17. What is Dirty Pipe and why did it matter?**
CVE-2022-0847: the pipe buffer `flags` field wasn't initialized when pages were spliced into a pipe, so `PIPE_BUF_FLAG_CAN_MERGE` could stay set on a page-cache page. A later write to the pipe then wrote into the cached copy of a file opened **read-only**. Any user could overwrite read-only files, including setuid binaries or `/etc/passwd`, to get root. Simple, reliable, affected Linux 5.8+ and Android, and worked from containers. That's why kernel patching and reducing kernel exposure are first-class controls.

---

## 9. If you remember nothing else

1. **The kernel checks every request**, in order: seccomp → DAC (mode bits, ACLs) → capabilities → LSM, inside the process's namespace view.
2. **Root is uid 0, and root's power is ~41 capabilities.** Some single capabilities (`CAP_SYS_ADMIN`, `CAP_SETUID`, `CAP_DAC_OVERRIDE`, `CAP_SYS_MODULE`, `CAP_SYS_PTRACE`) are effectively root. Give only narrow ones like `CAP_NET_BIND_SERVICE`.
3. **A setuid program trusts nothing from its caller**: argv, environment, fds, cwd, umask, limits, signals, filesystem state.
4. **`system("ls")` runs whatever the caller's PATH says `ls` is.** Use `execve` with an absolute path, an argv array and a tiny explicit environment.
5. **Check the object, not the name.** Open once (`openat` + `O_NOFOLLOW`), check with `fstat`, use the same fd. Watch for hard links (`st_nlink`).
6. **Deleting or replacing a file needs write on the directory**, so directories matter as much as files.
7. **Anything root runs, reads or trusts must be writable only by root.** That covers cron scripts and their dirs, PATH dirs, units, `/etc/passwd`, sudo rules.
8. **The `docker` group is root.** So are sudo rules for vim, find, less, python, tar and other GTFOBins.
9. **A container is just a process** with namespaces, a cgroup, fewer caps, seccomp and an LSM profile. **It shares the kernel**, so it is not a boundary for untrusted code: use gVisor or microVMs.
10. **Patch the kernel, keep secrets out of argv and env, never disable SELinux/AppArmor, and only test systems you're authorized to test.**
