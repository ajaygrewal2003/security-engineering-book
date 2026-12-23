"""PATCHED archive extraction.

For every entry:
  * reject absolute names, drive letters, backslashes and NUL;
  * compute realpath(dest/name) and require it to stay under realpath(dest);
  * refuse symlink entries (Unix mode bits in external_attr);
  * enforce limits on entry count, per-file size and total size, reading in
    chunks so the *declared* size can't lie (zip bombs);
  * don't overwrite existing files;
  * if writing fails part-way (e.g. a size limit trips), delete every file this
    call created, including the truncated one, so nothing partial is left.

(Or just use zipfile.extractall(), which sanitises names, and for tarfile use
extractall(filter="data"), the default since Python 3.14.)
"""
import os
import stat
import zipfile

MAX_ENTRIES = 1000
MAX_FILE = 10 * 1024 * 1024
MAX_TOTAL = 50 * 1024 * 1024


class UnsafeArchive(Exception):
    pass


def _safe_target(dest_real: str, name: str) -> str:
    if not name or "\x00" in name or "\\" in name or name.startswith("/") or (len(name) > 1 and name[1] == ":"):
        raise UnsafeArchive(f"illegal entry name {name!r}")
    target = os.path.realpath(os.path.join(dest_real, name))
    if os.path.commonpath([dest_real, target]) != dest_real:
        raise UnsafeArchive(f"entry {name!r} escapes destination")
    return target


def extract(zip_path: str, dest: str) -> list:
    dest_real = os.path.realpath(dest)
    os.makedirs(dest_real, exist_ok=True)
    written, total = [], 0
    with zipfile.ZipFile(zip_path) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ENTRIES:
            raise UnsafeArchive("too many entries")
        # Validate everything before writing anything (no partial extraction of a hostile archive).
        plan = []
        for info in infos:
            if stat.S_ISLNK(info.external_attr >> 16):
                raise UnsafeArchive(f"symlink entry {info.filename!r} refused")
            plan.append((info, _safe_target(dest_real, info.filename)))
        try:
            for info, target in plan:
                if info.is_dir():
                    os.makedirs(target, exist_ok=True)
                    continue
                os.makedirs(os.path.dirname(target), exist_ok=True)
                size = 0
                with zf.open(info) as src, open(target, "xb") as out:   # "x": never overwrite
                    written.append(target)       # created now; remove it too if we bail out below
                    while chunk := src.read(65536):
                        size += len(chunk)
                        total += len(chunk)
                        if size > MAX_FILE or total > MAX_TOTAL:
                            raise UnsafeArchive("archive too large (possible zip bomb)")
                        out.write(chunk)
        except BaseException:
            for path in written:                  # no partial or truncated files left behind
                try:
                    os.remove(path)
                except OSError:
                    pass
            raise
    return written
