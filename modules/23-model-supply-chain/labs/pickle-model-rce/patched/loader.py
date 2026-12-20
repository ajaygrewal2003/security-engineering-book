"""
Lab 23.1 (PATCHED): stop executing model files.

1. Preferred: a safetensors-style format. The file is
       [8-byte little-endian header length N][N bytes JSON header][raw tensor bytes]
   The header maps tensor name -> {dtype, shape, data_offsets:[start,end]}. Loading
   is parsing plus bounds checks. There's no code path that can call a function.
2. Legacy pickles (you will have some): an ALLOWLIST scan of every GLOBAL/STACK_GLOBAL
   AND a restricted Unpickler whose find_class enforces the same allowlist at
   load time. The scan gives a clear error; find_class is the actual control.
   Allowlist, not denylist: there are thousands of callables in the stdlib alone
   that can be abused (timeit, pydoc, bdb, cProfile, code, ...).
"""
from __future__ import annotations

import io
import json
import math
import pickle
import pickletools
import struct

MAGIC_MAX_HEADER = 1 << 20                 # 1 MiB header cap (DoS guard)
DTYPES = {"F32": ("f", 4), "F64": ("d", 8), "I32": ("i", 4), "I64": ("q", 8)}
ALLOWED_GLOBALS = {("collections", "OrderedDict"), ("builtins", "dict"), ("builtins", "list"),
                   ("builtins", "float"), ("builtins", "int")}


# ----------------------------------------------------------------------------- safe format
def save_safe(path: str, tensors: dict[str, tuple[str, list[int], list]], metadata: dict | None = None):
    header, blobs, off = {}, [], 0
    for name, (dtype, shape, values) in tensors.items():
        fmt, size = DTYPES[dtype]
        raw = struct.pack("<%d%s" % (len(values), fmt), *values)
        header[name] = {"dtype": dtype, "shape": shape, "data_offsets": [off, off + len(raw)]}
        blobs.append(raw)
        off += len(raw)
    if metadata:
        header["__metadata__"] = {str(k): str(v) for k, v in metadata.items()}
    h = json.dumps(header, separators=(",", ":")).encode()
    h += b" " * (-len(h) % 8)                                  # align, as safetensors does
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(h)) + h + b"".join(blobs))


def load_safe(data: bytes) -> dict[str, list]:
    if len(data) < 8:
        raise ValueError("truncated file")
    (n,) = struct.unpack("<Q", data[:8])
    if n > MAGIC_MAX_HEADER or 8 + n > len(data):
        raise ValueError("header length out of bounds")
    try:
        header = json.loads(data[8:8 + n].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ValueError(f"bad header: {e}")
    if not isinstance(header, dict):
        raise ValueError("header must be an object")
    buf = memoryview(data)[8 + n:]
    out, spans = {}, []
    for name, info in header.items():
        if name == "__metadata__":
            continue
        dtype, shape, (start, end) = info["dtype"], info["shape"], info["data_offsets"]
        if dtype not in DTYPES:
            raise ValueError(f"dtype {dtype!r} not allowed")
        if not all(isinstance(d, int) and d >= 0 for d in shape):
            raise ValueError("bad shape")
        fmt, size = DTYPES[dtype]
        count = math.prod(shape)
        if not (isinstance(start, int) and isinstance(end, int) and 0 <= start <= end <= len(buf)):
            raise ValueError(f"{name}: offsets outside buffer")
        if end - start != count * size:
            raise ValueError(f"{name}: byte length does not match shape*dtype")
        spans.append((start, end))
        out[name] = list(struct.unpack_from("<%d%s" % (count, fmt), buf, start))
    spans.sort()
    for (s1, e1), (s2, e2) in zip(spans, spans[1:]):
        if s2 < e1:
            raise ValueError("overlapping tensors")
    return out


# ----------------------------------------------------------------------------- legacy pickle
def pickle_globals(data: bytes) -> list[tuple[str, str]]:
    found, strings, memo = [], [], {}
    for op, arg, _ in pickletools.genops(data):
        if op.name in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "BINUNICODE8", "SHORT_BINSTRING",
                       "BINSTRING", "STRING"):
            strings.append(arg)
        elif op.name == "MEMOIZE":
            memo[len(memo)] = strings[-1] if strings else None
        elif op.name in ("BINPUT", "LONG_BINPUT", "PUT"):
            memo[arg] = strings[-1] if strings else None
        elif op.name in ("BINGET", "LONG_BINGET", "GET"):
            strings.append(memo.get(arg))
        elif op.name in ("GLOBAL", "INST"):
            found.append(tuple(arg.split(" ", 1)))
        elif op.name == "STACK_GLOBAL":
            found.append((str(strings[-2]) if len(strings) > 1 else "?", str(strings[-1]) if strings else "?"))
    return found


class RestrictedUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        if (module, name) not in ALLOWED_GLOBALS:
            raise pickle.UnpicklingError(f"global {module}.{name} is not allowlisted")
        return super().find_class(module, name)


def load_legacy_pickle(data: bytes):
    try:
        bad = [f"{m}.{n}" for m, n in pickle_globals(data) if (m, n) not in ALLOWED_GLOBALS]
    except Exception as e:
        raise ValueError(f"unparseable pickle: {e}")
    if bad:
        raise ValueError(f"pickle imports non-allowlisted globals: {bad}")
    return RestrictedUnpickler(io.BytesIO(data)).load()


def load_model(path: str):
    data = open(path, "rb").read()
    if data[:1] in (b"\x80",) or path.endswith((".pkl", ".pt", ".bin")):
        return load_legacy_pickle(data)
    return load_safe(data)
