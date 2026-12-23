# Lab 03.2: TOCTOU symlink race in a "privileged" helper

**Difficulty:** Medium · **Time:** 1-2 hours · **Language:** C + Python

## Goal

A helper checks a file by **name** (`access()`, `lstat()`, owner check), then opens it by name again. You'll swap the file for a symlink inside that window and make the helper write to a different file it never checked. Then you'll patch it to check the **object it actually holds** (`openat` + `O_NOFOLLOW` + `fstat`) and show that the swap, a pre-placed symlink, and a hard link all fail.

The helper is "privileged" by role, not by actual uid: the test runs as whatever user you are. The effect that `test.sh` checks is mechanical (the helper wrote into `protected/app.conf`, which it never validated), so it works the same whether or not you're root.

```
labs/toctou-symlink/
├── vulnerable/spoolwrite.c   access()+lstat() on the path, then open(path)
├── patched/spoolwrite.c      open(dir, O_DIRECTORY|O_NOFOLLOW) → openat(..., O_NOFOLLOW) → fstat(fd)
├── exploit/race.py           swap / pre-symlink / hard-link variants in a temp dir
└── test.sh
```

## Setup

```bash
cd modules/03-linux-os-internals/labs/toctou-symlink
gcc -O0 -o /tmp/spool-vuln vulnerable/spoolwrite.c
gcc -O0 -o /tmp/spool-patched patched/spoolwrite.c
```

## Steps

1. **Read the vulnerable helper** and write down every place the *path string* is resolved by the kernel. (Three: `access`, `lstat`, `open`. Each one is a separate lookup, and the file system can change between them.)
2. **Use it normally:**
   ```bash
   mkdir -p /tmp/s && : > /tmp/s/me.log && echo hi | /tmp/spool-vuln /tmp/s me.log && cat /tmp/s/me.log
   ```
3. **Win the race by hand.** In terminal 1: `/tmp/spool-vuln /tmp/s me.log` (it prints `CHECKED` and waits for input). In terminal 2: `rm /tmp/s/me.log && ln -s /tmp/other.txt /tmp/s/me.log` (create `/tmp/other.txt` first). Back in terminal 1, type a line. Check `/tmp/other.txt`.
4. **Automate it:** `python3 exploit/race.py /tmp/spool-vuln`. Note that the plain pre-placed symlink is caught by the `lstat` check, while the swap and the hard link are not.
5. **Patch** and run `python3 exploit/race.py /tmp/spool-patched`. Read the three different refusal reasons.
6. Run `bash test.sh`.

## Hints

<details><summary>Hint 1: why does the hard link work even without a race?</summary>

A hard link is just a second name for the same inode. `lstat` on it reports a regular file, owned by whoever owns the inode, so every check passes. Only the link count (`st_nlink`) gives it away. Linux's `fs.protected_hardlinks=1` sysctl stops unprivileged users from creating hard links to files they don't own, which is why this needs a weaker setup in real life. The patched helper checks `st_nlink == 1` anyway.
</details>

<details><summary>Hint 2: what if the attacker swaps a parent directory instead of the file?</summary>

That's why the patch opens the spool directory once and then uses `openat(dirfd, name, ...)` with a single path component. Directory swaps after that point don't matter. For deeper paths, use `openat2()` with `RESOLVE_NO_SYMLINKS` / `RESOLVE_BENEATH`.
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show</summary>

```c
int dirfd = open(spooldir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
int fd = openat(dirfd, name, O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC);  // ELOOP on symlink
fstat(fd, &st);                       // check the object we HOLD
if (!S_ISREG(st.st_mode) || st.st_uid != getuid() || st.st_nlink != 1) refuse();
/* ... read payload ... */
write(fd, line, len);                 // same object we checked
```
</details>

## Why the patch works

The check and the use refer to the same kernel object (the open file description), not to a name that is resolved twice. After `openat` returns, no change to the directory can change what `fd` points to. `O_NOFOLLOW` closes the "it was already a symlink" case, and `st_nlink` closes the hard-link case. **Not covered:** a writer that already has the file open; files on filesystems where uid checks are meaningless (some network/FUSE mounts). In a real setuid helper, also drop to the caller's uid (`setresuid`/`setfsuid`) around the open, so that the kernel's own permission check applies.

## Detection idea

- **Kernel hardening:** `fs.protected_symlinks=1` (symlinks in world-writable sticky directories are followed only if their owner matches the follower or the directory owner), `fs.protected_hardlinks=1`, `fs.protected_regular=2`.
- **Runtime:** auditd/eBPF on privileged processes opening files through symlinks in `/tmp`-like directories; inotify-based honeypot files in spool dirs.
- **Code review:** flag `access()` followed by `open()`, `stat()` followed by `open()`, and `mktemp()`/`tmpnam()` (use `mkstemp`/`O_TMPFILE`).

## Stretch goals

1. Remove the stdin "window" from the vulnerable helper and win the race with a tight loop of `rename()` swaps (look up the `renameat2(RENAME_EXCHANGE)` trick). Measure your success rate.
2. Rewrite the patched helper with `openat2()` and `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` and accept nested paths safely.
3. Add privilege dropping with `setfsuid()` and explain why `access()` exists at all (it checks with the *real* uid, for setuid programs) and why it's still a TOCTOU trap.
