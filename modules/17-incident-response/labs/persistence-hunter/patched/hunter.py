#!/usr/bin/env python3
"""Linux persistence hunter for live response or a mounted disk image.

Works against any root (`--root /` live, or `--root /mnt/evidence` for a read-only mounted
image) and compares what it finds with a known-good BASELINE (file hashes and
authorized_keys fingerprints captured from the golden image), plus content heuristics for
files users legitimately edit (shell rc files).

Persistence locations covered (ATT&CK):
  cron            T1053.003  /etc/crontab, /etc/cron.d/*, /etc/cron.{hourly,daily,weekly,monthly}/*,
                             /etc/anacrontab, /var/spool/cron/** (Debian crontabs/ and RHEL layout)
  systemd         T1543.002  /etc/systemd/system/**, /lib|/usr/lib/systemd/system, ~/.config/systemd/user
                             (.service and .timer; ExecStart/ExecStartPre/OnCalendar shown)
  ssh keys        T1098.004  /root/.ssh/authorized_keys{,2}, /home/*/.ssh/authorized_keys{,2}
  dynamic linker  T1574.006  /etc/ld.so.preload (any content), LD_PRELOAD in rc files / units
  shell rc        T1546.004  /etc/profile, /etc/profile.d/*, /etc/bash.bashrc, ~/.bashrc,
                             ~/.bash_profile, ~/.profile, ~/.bash_logout, ~/.zshrc
  rc.local/init   T1037.004  /etc/rc.local, /etc/init.d/*
  udev            T1546      /etc/udev/rules.d/* with RUN+=

NEVER executes anything it finds. Reads only.

usage: hunter.py --root ROOT [--baseline baseline.json]
"""
import argparse, base64, glob, hashlib, json, os, re

HERE = os.path.dirname(os.path.abspath(__file__))
SUSPICIOUS = [
    (re.compile(r"(curl|wget)\b[^|;]*\|\s*(ba|z|da)?sh\b"), "downloads and pipes to a shell"),
    (re.compile(r"(curl|wget)\b.*\b(\d{1,3}\.){3}\d{1,3}"), "network fetch from a raw IP"),
    (re.compile(r"/dev/(tcp|udp)/"), "bash /dev/tcp network redirection"),
    (re.compile(r"\b(nc|ncat|socat)\b.*\s-(e|c)\b"), "netcat/socat exec"),
    (re.compile(r"base64\s+(-d|--decode)"), "decodes base64 payload"),
    (re.compile(r"(^|[\s=\"'])/(tmp|var/tmp|dev/shm)/"), "executes from a world-writable dir"),
    (re.compile(r"(^|[\s=\"'])/(?:[\w.-]+/)*\.[\w.-]+"), "absolute path to a hidden file/dir"),
    (re.compile(r"\bLD_PRELOAD\b|\bLD_LIBRARY_PATH\b"), "dynamic linker injection"),
    (re.compile(r"^\s*alias\s+(sudo|su|ssh|passwd|ls|ps|netstat|ss)="), "aliases a security-sensitive command"),
    (re.compile(r"\bPROMPT_COMMAND\s*="), "PROMPT_COMMAND hook"),
    (re.compile(r"\btrap\s+.+\s(DEBUG|EXIT)\b"), "shell trap hook"),
]
UNIT_EXEC = re.compile(r"^\s*(ExecStart|ExecStartPre|ExecStartPost|ExecStop|ExecReload)\s*=\s*(.*)$")
TIMER_KEY = re.compile(r"^\s*(OnCalendar|OnBootSec|OnStartupSec|OnActiveSec|OnUnitActiveSec|OnUnitInactiveSec|Unit)\s*=\s*(.*)$")


def rel(root, p):
    return os.path.relpath(p, root)


def sha256(p):
    with open(p, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def fingerprint(blob):
    try:
        return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(blob)).digest()).decode().rstrip("=")
    except Exception:
        return "unparseable:" + blob[:16]


def key_evidence(line, blob):
    """Shorten an authorized_keys line for the report WITHOUT hiding the options prefix.

    The options (command=, from=, no-pty, environment=...) come first and are what an
    analyst must see; the base64 key body is long and adds nothing once we have its
    fingerprint. So keep options, key type and comment in full and elide the middle of
    the blob: 'no-pty,command="/bin/sh" ssh-ed25519 AAAAC3Nz...A6dGQ+iL deploy@build'.
    """
    if not blob or len(blob) <= 24:
        return line
    i = line.find(blob)
    return line[:i] + blob[:8] + "..." + blob[-8:] + line[i + len(blob):]


def heuristics(line):
    return [why for rx, why in SUSPICIOUS if rx.search(line)]


class Hunter:
    def __init__(self, root, baseline):
        self.root, self.base, self.findings = root, baseline, []

    def add(self, path, category, technique, reason, evidence, line=None):
        self.findings.append({"path": rel(self.root, path), "line": line, "category": category,
                              "technique": technique, "reason": reason, "evidence": evidence.strip()})

    def new_or_changed(self, path):
        r = rel(self.root, path)
        known = self.base.get("files", {}).get(r)
        if known is None:
            return "not in baseline"
        if known != sha256(path):
            return "modified since baseline"
        return None

    def g(self, *patterns):
        out = []
        for pat in patterns:
            out += glob.glob(os.path.join(self.root, pat), recursive=True)
        return sorted({p for p in out if os.path.isfile(p) and not os.path.islink(p)})

    # ---- cron
    def cron(self):
        files = self.g("etc/crontab", "etc/anacrontab", "etc/cron.d/*", "etc/cron.hourly/*",
                       "etc/cron.daily/*", "etc/cron.weekly/*", "etc/cron.monthly/*",
                       "var/spool/cron/**/*", "var/spool/cron/*")
        for p in files:
            drift = self.new_or_changed(p)
            for n, line in enumerate(open(p, errors="replace"), 1):
                s = line.strip()
                if not s or s.startswith("#") or re.match(r"^[A-Z_]+=", s):
                    continue
                why = heuristics(s)
                if why or drift:
                    self.add(p, "cron", "T1053.003", "; ".join(filter(None, [drift] + why)), s, n)

    # ---- systemd
    def systemd(self):
        files = self.g(*(d + ext for ext in ("*.service", "*.timer")
                         for d in ("etc/systemd/system/**/", "lib/systemd/system/", "usr/lib/systemd/system/",
                                   "home/*/.config/systemd/user/**/", "root/.config/systemd/user/**/",
                                   "etc/systemd/user/**/")))
        for p in files:
            r = rel(self.root, p)
            if ".wants/" in r or ".requires/" in r:
                continue  # enablement links: judged via the unit they point to
            drift = self.new_or_changed(p)
            for n, line in enumerate(open(p, errors="replace"), 1):
                m = UNIT_EXEC.match(line) or (p.endswith(".timer") and TIMER_KEY.match(line)) or (re.match(r"^\s*Environment=.*LD_PRELOAD", line) and re.match(r"(.*)", line))
                if not m:
                    continue
                why = heuristics(line)
                if drift or why:
                    self.add(p, "systemd", "T1543.002", "; ".join(filter(None, [drift] + why)), line, n)

    # ---- ssh keys
    def ssh_keys(self):
        files = self.g("root/.ssh/authorized_keys", "root/.ssh/authorized_keys2",
                       "home/*/.ssh/authorized_keys", "home/*/.ssh/authorized_keys2")
        for p in files:
            r = rel(self.root, p)
            known = set(self.base.get("authorized_keys", {}).get(r, []))
            for n, line in enumerate(open(p, errors="replace"), 1):
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                blob = next((t for t in s.split() if t.startswith("AAAA")), None)
                fp = fingerprint(blob) if blob else "no-key-blob"
                if fp not in known:
                    reason = f"key {fp} not in baseline"
                    if "command=" in s:
                        reason += "; forced command option"
                    self.add(p, "ssh_authorized_keys", "T1098.004", reason, key_evidence(s, blob), n)

    # ---- dynamic linker
    def preload(self):
        p = os.path.join(self.root, "etc/ld.so.preload")
        if os.path.isfile(p):
            for n, line in enumerate(open(p, errors="replace"), 1):
                if line.strip() and not line.strip().startswith("#"):
                    self.add(p, "ld_preload", "T1574.006",
                             "/etc/ld.so.preload injects a library into EVERY dynamically linked process", line, n)

    # ---- shell rc / login scripts
    def shell_rc(self):
        names = [".bashrc", ".bash_profile", ".profile", ".bash_login", ".bash_logout", ".zshrc", ".zprofile"]
        pats = ["etc/profile", "etc/bash.bashrc", "etc/profile.d/*", "etc/zsh/zshrc", "etc/environment"]
        for home in ["root"] + [rel(self.root, h) for h in glob.glob(os.path.join(self.root, "home/*"))]:
            pats += [f"{home}/{n}" for n in names]
        for p in self.g(*pats):
            drift = self.new_or_changed(p)
            for n, line in enumerate(open(p, errors="replace"), 1):
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                why = heuristics(s)
                if why:
                    self.add(p, "shell_rc", "T1546.004", "; ".join(filter(None, [drift] + why)), s, n)
                elif drift == "not in baseline" and "/profile.d/" in p:
                    self.add(p, "shell_rc", "T1546.004", "new profile.d script", s, n)

    # ---- legacy init, udev
    def misc(self):
        for p in self.g("etc/rc.local", "etc/init.d/*"):
            drift = self.new_or_changed(p)
            if drift:
                self.add(p, "init", "T1037.004", drift, open(p, errors="replace").read()[:120])
        for p in self.g("etc/udev/rules.d/*"):
            for n, line in enumerate(open(p, errors="replace"), 1):
                if "RUN+=" in line:
                    self.add(p, "udev", "T1546", "udev rule runs a program", line, n)

    def run(self):
        for step in (self.cron, self.systemd, self.ssh_keys, self.preload, self.shell_rc, self.misc):
            step()
        return self.findings


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="/")
    ap.add_argument("--baseline", default=os.path.join(HERE, "baseline.json"))
    a = ap.parse_args()
    base = json.load(open(a.baseline)) if os.path.exists(a.baseline) else {}
    print(json.dumps(Hunter(os.path.abspath(a.root), base).run(), indent=2))


if __name__ == "__main__":
    main()
