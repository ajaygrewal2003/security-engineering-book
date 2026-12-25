# Lab 03.1: PATH hijacking through system()

**Difficulty:** Easy · **Time:** 1 hour · **Language:** C + bash

## Goal

See why `system("ls")` in a program means "run whatever the *caller* says `ls` is". Hijack it through `PATH`, then patch the program to use `execve()` with an absolute path and a clean environment, and show the hijack no longer works.

The lab runs entirely in your own user context. The fake `ls` runs with your own privileges, so nothing is escalated. The point is the mechanism. The chapter (section 4.2) explains why the same bug in a program running with *more* privilege than its caller (setuid binary, sudo rule, root cron job, a daemon that spawns helpers) becomes a privilege-escalation vulnerability.

```
labs/path-hijack/
├── vulnerable/listdir.c   system("ls -la")
├── patched/listdir.c      fork + execve("/bin/ls", argv, {PATH=/usr/bin:/bin, LC_ALL=C})
├── exploit/hijack.sh      fake "ls" first in PATH, checks for a marker file
└── test.sh
```

## Setup

```bash
cd modules/03-linux-os-internals/labs/path-hijack
gcc -O0 -o /tmp/listdir-vuln vulnerable/listdir.c
gcc -O0 -o /tmp/listdir-patched patched/listdir.c
```

## Steps

1. **Trace it.** `strace -f -e trace=execve /tmp/listdir-vuln`. You'll see `execve("/bin/sh", ["sh", "-c", "--", "ls -la"], ...)` (older glibc omits the `"--"`) followed by the shell trying `execve` on each PATH entry until one succeeds.
2. **Hijack it.**
   ```bash
   mkdir /tmp/evil && printf '#!/bin/sh\necho "fake ls ran: $(id)"\n' > /tmp/evil/ls && chmod +x /tmp/evil/ls
   PATH=/tmp/evil:$PATH /tmp/listdir-vuln
   ```
3. **Trace the patched one.** `strace -f -e trace=execve /tmp/listdir-patched`: a single `execve("/bin/ls", ...)` with a two-variable environment. Run step 2 against it.
4. Run `bash test.sh`.

## Hints

<details><summary>Hint 1: which other environment variables can steer a child process?</summary>

`LD_PRELOAD` and `LD_LIBRARY_PATH` (the dynamic loader ignores them for setuid binaries, but not for children that the binary runs after dropping or keeping privileges in other ways), `IFS`, `ENV`/`BASH_ENV` (startup files for shells), `PYTHONPATH`, `PERL5LIB`, `NODE_OPTIONS`, `GIT_*`, `TMPDIR`, `HOME`. That's why the fix passes an explicit, minimal environment instead of filtering a blocklist.
</details>

<details><summary>Hint 2: is an absolute path in system() enough?</summary>

`system("/bin/ls -la")` removes the PATH lookup for `ls`, but the string still goes through `/bin/sh -c`, which brings shell parsing (metacharacters if any part is user-controlled) and the shell's own environment handling. Prefer `execve`/`posix_spawn` with an argv array.
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show</summary>

```c
char *const argv[] = {"ls", "-la", NULL};
char *const envp[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", NULL};
pid_t pid = fork();
if (pid == 0) { execve("/bin/ls", argv, envp); _exit(127); }
waitpid(pid, &status, 0);
```
</details>

## Why the patch works

The program now decides exactly which file is executed (absolute path, no shell, no search) and exactly which environment it gets. The caller can no longer influence either. **Not covered:** if `/bin/ls` itself or a directory on its path were writable by the attacker, they could replace it. Keep system binaries root-owned and not writable by others. The privesc audit in lab 03.3 checks this.

## Detection idea

- **Code review / SAST:** flag `system()`, `popen()`, `execlp/execvp` (PATH search), and `subprocess(..., shell=True)` in anything that runs with elevated privileges. Semgrep has rules for these.
- **Runtime:** auditd or eBPF (Falco, Tetragon) rule: a privileged process executes a binary from a world-writable directory (`/tmp`, `/dev/shm`, `/var/tmp`) or from a path outside the system directories.

## Stretch goals

1. Use `posix_spawn()` instead of fork/execve and compare.
2. Make the vulnerable program use `execvp("ls", ...)`. Is it still hijackable? (Yes, because `execvp` searches PATH too.)
3. Read `man 8 ld.so` "secure-execution mode" (`AT_SECURE`) and list what the loader ignores for setuid programs, and what it doesn't.
4. Write an auditd rule that logs `execve` calls whose executable is under `/tmp`.
