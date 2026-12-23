"""VULNERABLE archive extraction (the "Zip Slip" pattern, Snyk 2018).

Hand-rolled extraction loops like this exist in many libraries and apps,
because the developer wanted control over the output (filters, renaming,
progress) and re-implemented what zipfile.extractall already does safely.

The entry name is attacker-controlled. "../../evil.sh" or "/etc/cron.d/x"
joined onto the destination escapes it.

Like many naive extractors (and `unzip`/tar by default), it also restores
Unix symlinks: an entry whose mode bits (external_attr >> 16) say S_IFLNK is
created as a symlink whose target is the entry's content. That enables the
two-step escape: entry "link" -> /somewhere/outside, then "link/evil.txt".
"""
import os
import stat
import zipfile


def extract(zip_path: str, dest: str) -> list:
    written = []
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            target = os.path.join(dest, info.filename)          # BUG: no containment check
            if info.is_dir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            if stat.S_ISLNK(info.external_attr >> 16):             # BUG: symlink target unchecked
                os.symlink(zf.read(info).decode(), target)
                written.append(target)
                continue
            with zf.open(info) as src, open(target, "wb") as out:
                out.write(src.read())                            # BUG: unbounded size too
            written.append(target)
    return written
