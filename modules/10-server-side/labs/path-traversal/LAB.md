# Lab 10.2 — Path traversal / LFI → realpath containment

**Difficulty:** ★☆☆☆☆ · **Time:** 30–45 min · **Port:** 19104 · **Deps:** stdlib

## Goal
`GET /download?file=<name>` serves files from `data/public/`. It "sanitizes" by removing `../` once and then calls `os.path.join(BASE, name)`. Read `data/secret/flag.txt` and `/etc/passwd`. Patch it with canonicalization plus a containment check.

## Setup
```bash
cd modules/10-server-side/labs/path-traversal
python3 vulnerable/server.py 19104 &
curl -s "localhost:19104/download?file=report.txt"
curl -s "localhost:19104/download?file=../secret/flag.txt"       # why 404?
```

## Steps
1. Why does `../secret/flag.txt` fail on the vulnerable server? Write a payload that survives a single, non-recursive `replace("../", "")`.
2. Read the docs for `os.path.join`: what happens when a later component is absolute? Use it.
3. Patch with `realpath` + `commonpath`. Why `commonpath` instead of `full.startswith(BASE)`? (Think of `/srv/data/public` versus `/srv/data/public-backup/secret`.)
4. Run `bash test.sh`.

<details><summary>Hint</summary>
<code>"....//".replace("../", "")</code> is <code>"../"</code>. And <code>os.path.join("/srv/base", "/etc/passwd") == "/etc/passwd"</code>. Python's <code>pathlib</code> has the same behaviour: <code>Path("/srv") / "/etc/passwd"</code> is <code>/etc/passwd</code>.
</details>

## Solution
**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show the solution</summary>

Payloads: `....//secret/flag.txt`, `..././secret/flag.txt`, the absolute path of the flag, `/etc/passwd`.
```python
def resolve(name):
    if not name or "\x00" in name or os.path.isabs(name): return None
    full = os.path.realpath(os.path.join(BASE, name))
    if os.path.commonpath([BASE, full]) != BASE or not os.path.isfile(full): return None
    return full
```
</details>

## Why the patch works
`realpath` collapses `..`/`.` segments and resolves symlinks to the actual target the OS would open. `commonpath` then compares *path components*, so `public-backup` is not mistaken for `public`. Only files that really live under BASE pass. Rejecting absolute paths up front makes the intent explicit (realpath + commonpath would catch them too).

**Not covered:** TOCTOU. If an attacker can create symlinks inside BASE *between* the check and the `open`, they can race it. Defend with `openat2(RESOLVE_BENEATH)` on Linux, by opening with `O_NOFOLLOW` per component, or by never letting users create files in served directories. On Windows, also watch for `\`, drive letters (`C:`), UNC paths (`\\host\share`), alternate data streams (`file.txt::$DATA`) and reserved names (`CON`, `NUL`). The best design avoids user-supplied paths entirely: store files under random IDs and keep `id → path` in a database.

## Detection idea
- Requests whose decoded parameters contain `../`, `..\`, `%2e%2e`, `%252e`, or absolute paths.
- File-access auditing (auditd/eBPF): the web process opening files outside its data directories (`/etc/passwd`, `~/.ssh`, `/proc/self/environ`).

## Stretch goals
1. Add a symlink `data/public/link -> ../secret` and verify that the patched version blocks `link/flag.txt` while a version using `os.path.normpath` instead of `realpath` does not.
2. Implement the opaque-ID design: `GET /download?id=7f3c...` with an `id → filename` map.
3. Turn LFI into RCE in a PHP-style setup (log poisoning, `/proc/self/environ`, session file inclusion). Read about it, then explain why it doesn't apply to this Python server.
