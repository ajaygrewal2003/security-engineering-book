# Lab 10.4 — Zip Slip: archive extraction outside the destination

**Difficulty:** ★☆☆☆☆ · **Time:** 30 min · **Deps:** stdlib (no server; the test calls `extract()` directly)

## Goal
`vulnerable/extract.py` extracts user-uploaded ZIPs with a hand-rolled loop: `os.path.join(dest, entry.filename)`, and, like many naive extractors, it restores symlink entries as real symlinks. Build archives whose entries are written **outside** `dest`: one via `../../`, one via an absolute path, and one via the symlink two-step (`link -> /outside`, then `link/evil.txt`). Then write an extractor that validates every entry before writing anything, refuses symlinks, bounds sizes, and leaves no partial files behind when it gives up.

Where this bites in real life: overwriting `~/.ssh/authorized_keys`, a cron file, a web-root script, or application code that runs at the next deploy. Snyk's 2018 "Zip Slip" disclosure found the pattern in thousands of projects across Java, JavaScript, .NET, Go and Ruby.

## Honest note on Python's stdlib
- `zipfile.ZipFile.extractall()` / `extract()` **sanitize** names: they strip drive letters, leading `/` and `..` components. Python's own extractor isn't vulnerable. The bug comes from re-implementing extraction, as in this lab, or from other ecosystems' libraries.
- `tarfile` is the dangerous one: before Python 3.12 `extractall()` honoured `../`, absolute names, symlinks and device files (CVE-2007-4559, unfixed for 15 years). 3.12 added extraction **filters**, and Python 3.14 makes `filter="data"` the default. On older versions, always pass `filter="data"` (backported to 3.8+ security releases).

## Setup
```bash
cd modules/10-server-side/labs/zip-slip
python3 - <<'PY'
import zipfile; z = zipfile.ZipFile("/tmp/evil.zip", "w"); z.writestr("../../hi.txt", "x"); z.close()
print([i.filename for i in zipfile.ZipFile("/tmp/evil.zip").infolist()])
PY
```

## Steps
1. Confirm that ZIP entry names are just bytes in the central directory. Nothing stops `../`, `/abs`, or `C:\`.
2. Run the exploit against `vulnerable`. Where did the files land? (The exploit deletes its `/tmp/zipslip-*` sandbox when it finishes; run `python3 exploit/exploit.py vulnerable --keep` to keep it and look.)
3. Write `patched/extract.py`: validate all entries first, enforce containment with realpath + commonpath, refuse symlinks, cap entry count and sizes (read in chunks; the declared sizes in the header can lie), don't overwrite, and if a limit trips mid-write, delete the files you already created (including the truncated one).
4. Run `bash test.sh`.

<details><summary>Hint</summary>
The symlink variant (the exploit's second archive): entry 1 is a symlink <code>link -&gt; /etc</code> (mode bits <code>0o120777 &lt;&lt; 16</code> in <code>external_attr</code>, target stored as the entry's data), entry 2 is <code>link/cron.d/evil</code>. Each passes a naive name check on its own. Refuse symlink entries, or resolve the path *after* creating parents and re-check.
</details>

## Solution
**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show the solution</summary>

```python
target = os.path.realpath(os.path.join(dest_real, name))
if os.path.commonpath([dest_real, target]) != dest_real: raise UnsafeArchive
if stat.S_ISLNK(info.external_attr >> 16): raise UnsafeArchive
# chunked copy with MAX_FILE / MAX_TOTAL limits, open(target, "xb")
```
</details>

## Why the patch works
Every write target is canonicalized and proven to be inside the destination before any byte is written. Because the whole archive is validated first, a hostile archive is rejected atomically rather than half-extracted. Symlink refusal closes the two-step escape. Chunked reading enforces real limits against zip bombs (e.g. 42.zip: 42 KB → 4.5 PB), and because a limit can only trip mid-write, the extractor deletes every file it created in that call, so a rejected bomb leaves no truncated file behind.

**Not covered:** what the extracted *content* does (an uploaded `.py` file in an importable path, or a `.htaccess`), and races if other processes write into `dest` concurrently. Extract into a fresh, private, empty temp directory, then move vetted files.

## Detection idea
- Upload pipeline: log and alert on archives containing `..`, absolute paths or symlink entries. Legitimate archives almost never have them.
- File integrity monitoring on sensitive paths (`~/.ssh`, cron, web roots) on hosts that process uploads.

## Stretch goals
1. Make the patched extractor *support* symlinks safely instead of refusing them: allow a link only if its target, resolved relative to the link's directory, stays inside `dest`, and re-check every later entry with `realpath` after its parents exist. Confirm the exploit's symlink archive still fails.
2. Write the same attack as a `.tar` and compare `tarfile.extractall()` with and without `filter="data"`.
3. Add a zip-bomb test (a highly compressible 200 MB entry) and verify the size limit triggers without exhausting memory.
