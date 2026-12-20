"""
Bootstrap that runs INSIDE the sandboxed child before untrusted code.
Usage: python3 -I sandbox_boot.py <workdir> <code_file>

Installs a PEP 578 audit hook that denies, for the rest of the process:
  * file access outside <workdir> (read-only access to the Python stdlib is allowed)
  * any socket connect/bind/sendto/getaddrinfo (no network, so no DNS exfil either)
  * process creation (subprocess, os.system, exec*, fork, posix_spawn)
  * ctypes / FFI (the classic way to unhook audit hooks by poking memory)

HONESTY NOTE: Python's own docs say audit hooks are NOT a sandbox. A determined
attacker with arbitrary Python can often find a gap (an unaudited C extension,
a ctypes-free memory corruption bug). This is a teaching layer. Production
isolation means a real boundary: a container with no network + seccomp, gVisor,
or a Firecracker microVM, with this kind of hook as defense in depth.
"""
import os
import socket
import sys

WORK = os.path.realpath(sys.argv[1])
CODE_FILE = sys.argv[2]
STDLIB = tuple({os.path.realpath(p) for p in (sys.prefix, sys.base_prefix, sys.exec_prefix)})
BLOCK_EVENTS = {
    "socket.connect", "socket.bind", "socket.sendto", "socket.sendmsg", "socket.getaddrinfo",
    "socket.gethostbyname", "socket.__new__",
    "subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "os.forkpty",
    "pty.spawn", "ctypes.dlopen", "ctypes.dlsym", "ctypes.cdata", "ctypes.addressof",
    "os.putenv", "os.unsetenv", "sys.addaudithook", "os.kill", "os.chmod", "os.chown", "os.link",
    "os.symlink",
}
PATH_EVENTS = {"open", "os.listdir", "os.scandir", "os.chdir", "os.remove", "os.rename", "os.rmdir",
               "os.mkdir", "shutil.copyfile", "shutil.rmtree", "os.truncate", "os.utime"}


def inside(path: str, root: str) -> bool:
    return path == root or path.startswith(root + os.sep)


def hook(event, args):
    if event in BLOCK_EVENTS or (event == "import" and args and str(args[0]).split(".")[0] in ("ctypes", "_ctypes")):
        raise PermissionError(f"sandbox: {event} denied")
    if event in PATH_EVENTS and args:
        target = args[0]
        if isinstance(target, int):          # fd-based calls: allowed only on already-open fds
            return
        if target is None:
            target = "."
        p = os.path.realpath(os.fsdecode(target))
        if inside(p, WORK):
            return
        mode = args[1] if event == "open" and len(args) > 1 and isinstance(args[1], str) else "r"
        if event in ("open", "os.listdir", "os.scandir") and any(inside(p, s) for s in STDLIB) \
                and not any(c in (mode or "r") for c in "wax+"):
            return
        raise PermissionError(f"sandbox: {event} {p} outside workdir")


code = open(CODE_FILE).read()
os.remove(CODE_FILE)
sys.addaudithook(hook)


class _NoNet(socket.socket):           # belt-and-braces "no network" flag
    def __init__(self, *a, **k):
        raise PermissionError("sandbox: network disabled")


socket.socket = _NoNet
exec(compile(code, "<agent-code>", "exec"), {"__name__": "__main__"})
