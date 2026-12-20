"""VULNERABLE archive extraction (the "Zip Slip" pattern, Snyk 2018).

Hand-rolled extraction loops like this exist in many libraries and apps,
because the developer wanted control over the output (filters, renaming,
progress) and re-implemented what zipfile.extractall already does safely.

The entry name is attacker-controlled. "../../evil.sh" or "/etc/cron.d/x"
joined onto the destination escapes it.
"""
import os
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
            with zf.open(info) as src, open(target, "wb") as out:
                out.write(src.read())                            # BUG: unbounded size too
            written.append(target)
    return written
