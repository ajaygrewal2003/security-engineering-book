# Lab 07.2 — OS command injection in a "ping" endpoint

**Difficulty:** ★☆☆☆☆ · **Time:** 30–45 min · **Port:** 19072 · **Deps:** stdlib

## Goal
`GET /ping?host=` runs `ping -c 1 -W 1 <host>` with `shell=True`. Run `id` on the server, then fix it so that neither **command** injection nor **argument** injection is possible.

> Note: the lab container may not have `ping` installed. That does not matter for the exploit: `/bin/sh` still parses and runs the rest of your command line. The patched server returns `503` when the binary is missing, and the functional check accepts that.

## Setup
```bash
cd modules/07-injection/labs/command-injection-ping
python3 vulnerable/server.py 19072 &
curl -s "localhost:19072/ping?host=127.0.0.1"
curl -s "localhost:19072/ping?host=127.0.0.1;id"      # URL-encode ; as %3B if your shell complains
```

## Steps
1. Read the vulnerable handler. Which process actually parses `host`?
2. Get `uid=` back using at least three different shell metacharacters. Why do some payloads (`&&`, `$(id)`) behave differently depending on whether `ping` exists or succeeds?
3. Think about **argument injection**: even with no shell, what would `host=-f` or `host=-s 65000` do to ping? What about `--output=/etc/passwd` for curl, or `-oProxyCommand=...` for ssh?
4. Patch: argv list, no shell, strict validation, `--`. Run `bash test.sh`.

<details><summary>Hint 1</summary>
<code>shell=True</code> means Python runs <code>/bin/sh -c "&lt;your string&gt;"</code>. The shell's grammar applies: <code>;</code>, <code>&amp;&amp;</code>, <code>||</code>, <code>|</code>, <code>$( )</code>, backticks, newline, <code>&gt;</code> redirection, globbing, and <code>$IFS</code> instead of spaces.
</details>

<details><summary>Hint 2</summary>
<code>$(id)</code> is substituted <em>into ping's argument</em>. You only see the output if ping echoes its argument in an error message ("ping: uid=0(root)…: Name or service not known"). That is a classic way to get output from a "blind-ish" injection.
</details>

## Solution
**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show the solution</summary>

Payloads: `127.0.0.1; id`, `x || id`, `127.0.0.1 | id`, `127.0.0.1%0aid`.

Patch (`patched/server.py`):
```python
if not valid_target(host):                    # ip_address() or strict RFC 1123 hostname regex
    return self.send(400, "invalid host")
argv = [shutil.which("ping"), "-c", "1", "-W", "1", "--", host]
subprocess.run(argv, shell=False, capture_output=True, text=True, timeout=10)
```
</details>

## Why the patch works
- With an argv list and `shell=False`, Python calls `execve(path, argv, envp)` directly. The kernel hands `argv[6]` to ping as one opaque C string. No shell ever parses it, so metacharacters have no meaning.
- The validation regex only admits letters, digits, `-` and `.`, and forbids a leading `-`. With `--` that is two independent defenses against argument injection.
- **Not covered:** if the *program* you call interprets its argument as code or as a path (e.g. `git` with `--upload-pack`, `tar --checkpoint-action`, `find -exec`, ImageMagick delegates), the argv list doesn't save you. Allowlist values and use `--`. The best fix of all is to not shell out: use a library (`icmplib`, `socket`) or a dedicated service.

## Detection idea
- EDR/auditd: the web server process (`python3`, `java`, `node`) spawning `/bin/sh -c` with `;`, `|`, `$(` in the arguments, or spawning `id`, `whoami`, `curl`, `wget`, `nc`, `bash -i`.
- Process lineage alert: `web-server → sh → (anything not on an allowlist)`.
- App logs: `host` parameters failing validation, as an attack signal.

## Stretch goals
1. Make the injection **blind** (no output) and exfiltrate with timing (`; sleep 3`) or by writing into a file under the web root.
2. Bypass a naive blocklist that removes spaces and `;` (hint: `$IFS`, `%0a`, `{id,}`).
3. Reproduce argument injection against `curl` in a "fetch URL" feature: `-o /tmp/x` or `--config`.
