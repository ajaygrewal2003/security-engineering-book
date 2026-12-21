#!/usr/bin/env python3
"""Robust macOS persistence auditor. Read-only; Python 3 stdlib only.

Runs against a fake tree (the lab), a mounted image or collected triage folder, or a live Mac:

    python3 auditor.py --root vulnerable/fakemac --btm vulnerable/evidence/sfltool_dumpbtm.txt
    python3 auditor.py --root /                                    # live Mac, as your user
    sudo sfltool dumpbtm > /tmp/btm.txt; sudo python3 auditor.py --root / --btm /tmp/btm.txt

Locations covered (MITRE ATT&CK):
  launchd    T1543.001/.004  /Library/LaunchAgents, /Library/LaunchDaemons, /Users/*/Library/LaunchAgents,
                             /Applications/*.app/Contents/Library/Launch{Agents,Daemons} (SMAppService),
                             and with --include-system the SIP-protected /System/Library and
                             /Library/Apple/System/Library copies
  login items T1547.015      a `sfltool dumpbtm` text dump (--btm): Background Task Management, macOS 13+
  cron       T1053.003       /usr/lib/cron/tabs/* (= /private/var/at/tabs/*), /etc/crontab
  periodic   T1053           /etc/periodic/{daily,weekly,monthly}/*, /usr/local/etc/periodic/*/*
  shell rc   T1546.004       /etc/{zshenv,zprofile,zshrc,zlogin,profile,bashrc},
                             ~/.zshenv ~/.zprofile ~/.zshrc ~/.zlogin ~/.zlogout ~/.bash_profile ~/.bashrc ~/.profile
  login hook T1037.002       LoginHook/LogoutHook in com.apple.loginwindow.plist (legacy)
  auth plugin T1547.002      third-party bundles in /Library/Security/SecurityAgentPlugins

What makes something a FINDING (each finding lists every reason that fired):
  * masquerading: a com.apple.* label/bundle ID whose program is outside Apple's SIP-protected
    paths (/System, /usr except /usr/local, /bin, /sbin, /Library/Apple)
  * the program lives in a hidden directory or file, or in a world-writable staging area
    (/tmp, /private/tmp, /var/tmp, /Users/Shared, /var/folders), or the file itself is world-writable
  * DYLD_INSERT_LIBRARIES in a job's environment
  * shell/cron/periodic lines (comments ignored) that pipe a download into an interpreter, fetch
    from a raw IP, decode base64, use /dev/tcp or nc -e, phish a password with osascript, alias
    sudo, inject DYLD_*, or execute from a hidden or world-writable path
  * any LoginHook/LogoutHook; any non-Apple authorization plugin (review: some IdP agents use them)
RunAtLoad/KeepAlive/StartInterval are reported as context, never as a finding on their own:
Homebrew services and every updater use them.

It NEVER executes anything it finds and NEVER writes. On a live Mac (--root / on macOS) it may run
two read-only Apple tools for context on app bundles: `xattr -p com.apple.quarantine` and
`codesign -v`.

usage: auditor.py --root ROOT [--btm FILE] [--include-system]   -> JSON findings on stdout
"""
import argparse, glob, json, os, plistlib, re, shutil, stat, subprocess, sys
from urllib.parse import unquote, urlparse

APPLE_PREFIXES = ("/System/", "/usr/", "/bin/", "/sbin/", "/Library/Apple/")
NOT_APPLE = ("/usr/local/",)  # /usr/local is NOT SIP-protected (Homebrew on Intel, attackers)
STAGING = ("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/Users/Shared/",
           "/var/folders/", "/private/var/folders/")
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh"}
INTERPRETERS = {"python", "python3", "perl", "ruby", "osascript", "node", "php"}
RC_FILES_SYSTEM = ["etc/zshenv", "etc/zprofile", "etc/zshrc", "etc/zlogin", "etc/profile", "etc/bashrc"]
RC_FILES_USER = [".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout", ".bash_profile", ".bashrc", ".profile"]

TEXT_RULES = [
    (re.compile(r"\b(curl|wget)\b[^|;]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b"), "downloads and pipes to a shell"),
    (re.compile(r"\b(curl|wget)\b[^|;]*\|\s*(python3?|perl|ruby|osascript|node)\b"), "downloads and pipes to an interpreter"),
    (re.compile(r"\b(ba|z)?sh\s+-c\s+[\"']?\$\(\s*(curl|wget)\b"), "executes a downloaded script"),
    (re.compile(r"\b(curl|wget|nc|ncat)\b.*\b(\d{1,3}\.){3}\d{1,3}\b"), "network connection to a raw IP"),
    (re.compile(r"\bbase64\s+(-d|-D|--decode)\b"), "decodes a base64 payload"),
    (re.compile(r"/dev/(tcp|udp)/"), "bash /dev/tcp network redirection"),
    (re.compile(r"\b(nc|ncat|socat)\b.*\s-(e|c)\b"), "netcat/socat exec"),
    (re.compile(r"osascript\b.*display dialog.*hidden answer", re.I), "osascript password prompt (phishing)"),
    (re.compile(r"\bDYLD_(INSERT_LIBRARIES|LIBRARY_PATH|FRAMEWORK_PATH)\b"), "dyld injection variable"),
    (re.compile(r"^\s*alias\s+(sudo|su|ssh|security|passwd)="), "aliases a security-sensitive command"),
    (re.compile(r"\bxattr\s+(-\w*\s+)*-?(d|c)\w*\s+.*com\.apple\.quarantine|\bxattr\s+-c\b"), "strips the quarantine attribute"),
]
# an absolute path in command position: start of line, after ; & | ( or exec/nohup/source/.
CMD_PATH = re.compile(r"(?:^|[;&|(]\s*|\b(?:exec|nohup|source)\s+|^\.\s+|\s\.\s+)[\"']?(/[^\s\"';|&)]+)")


def path_reasons(path):
    """Heuristics on an absolute macOS path (as the Mac sees it, not the lab path)."""
    out = []
    for prefix in STAGING:
        if path.startswith(prefix):
            out.append(f"program in a world-writable staging area ({prefix.rstrip('/')})")
            break
    parts = [x for x in path.split("/") if x]
    if any(x.startswith(".") and x not in (".", "..") for x in parts):
        out.append("program path contains a hidden file or directory")
    return out


def is_apple_path(path):
    return path.startswith(APPLE_PREFIXES) and not path.startswith(NOT_APPLE)


def text_reasons(line):
    out = [why for rx, why in TEXT_RULES if rx.search(line)]
    for m in CMD_PATH.finditer(line):
        for r in path_reasons(m.group(1)):
            r = r.replace("program", "command")
            if r not in out:
                out.append(r)
    return out


class Auditor:
    def __init__(self, root, include_system=False):
        self.root = os.path.abspath(root)
        self.live = sys.platform == "darwin" and self.root == "/"
        self.include_system = include_system
        self.findings, self.errors, self.seen = [], [], set()
        self.covered_plists = set()  # Mac paths of launchd plists we parsed (for BTM de-dup)
        xf = os.path.join(self.root, ".lab_xattrs.json")
        self.fake_xattrs = json.load(open(xf)) if os.path.isfile(xf) else None

    # ---------------------------------------------------------------- helpers
    def disk(self, mac_path):
        return os.path.join(self.root, mac_path.lstrip("/"))

    def mac(self, disk_path):
        return "/" + os.path.relpath(disk_path, self.root)

    def files(self, *patterns):
        """Existing files matching root-relative globs, de-duplicated through symlinks
        (/etc -> /private/etc and /usr/lib/cron -> /private/var/at on a real Mac)."""
        for pat in patterns:
            for p in sorted(glob.glob(os.path.join(self.root, pat))):
                if not os.path.isfile(p):
                    continue
                real = os.path.realpath(p)
                if real in self.seen:
                    continue
                self.seen.add(real)
                yield p

    def read_lines(self, path):
        try:
            with open(path, errors="replace") as fh:
                return fh.read().splitlines()
        except OSError as e:
            self.errors.append(f"skipped {self.mac(path)}: {e.strerror}")
            return []

    def add(self, disk_path, category, technique, reasons, evidence, line=None, **context):
        rel = os.path.relpath(disk_path, self.root) if disk_path.startswith(self.root) else disk_path.lstrip("/")
        f = {"path": rel, "line": line, "category": category, "technique": technique,
             "reason": "; ".join(reasons), "evidence": evidence.strip()}
        f.update({k: v for k, v in context.items() if v not in (None, "", [], {})})
        self.findings.append(f)

    def on_disk_reasons(self, mac_path):
        """World-writable program file or (non-sticky) parent dir, when the file is present."""
        p = self.disk(mac_path)
        out = []
        try:
            st = os.stat(p)
            if st.st_mode & stat.S_IWOTH:
                out.append("program file is world-writable")
            pst = os.stat(os.path.dirname(p))
            if pst.st_mode & stat.S_IWOTH and not pst.st_mode & stat.S_ISVTX:
                out.append("program's directory is world-writable")
        except OSError:
            pass
        return out

    def quarantine(self, mac_path):
        if self.fake_xattrs is not None:
            return self.fake_xattrs.get(mac_path.rstrip("/"), {}).get("com.apple.quarantine")
        if self.live and shutil.which("xattr"):
            r = subprocess.run(["xattr", "-p", "com.apple.quarantine", mac_path], capture_output=True, text=True)
            return r.stdout.strip() if r.returncode == 0 else None
        return "unknown"

    def signature(self, mac_path):
        if self.live and shutil.which("codesign"):
            r = subprocess.run(["codesign", "-v", "--strict", mac_path], capture_output=True, text=True)
            return "valid" if r.returncode == 0 else "invalid or unsigned: " + r.stderr.strip()[:120]
        p = self.disk(mac_path)
        if not os.path.isdir(p):
            return "unknown (bundle not present)"
        return "sealed" if os.path.isfile(os.path.join(p, "Contents/_CodeSignature/CodeResources")) else "unsigned (no _CodeSignature)"

    # ---------------------------------------------------------------- launchd
    def launchd(self):
        user_agents = ["Users/*/Library/LaunchAgents/*.plist"]
        globals_ = ["Library/LaunchAgents/*.plist", "Library/LaunchDaemons/*.plist"]
        bundled = ["Applications/*.app/Contents/Library/LaunchAgents/*.plist",
                   "Applications/*.app/Contents/Library/LaunchDaemons/*.plist"]
        system = ["System/Library/LaunchAgents/*.plist", "System/Library/LaunchDaemons/*.plist",
                  "Library/Apple/System/Library/LaunchAgents/*.plist",
                  "Library/Apple/System/Library/LaunchDaemons/*.plist"]
        pats = user_agents + globals_ + bundled + (system if self.include_system else [])
        for p in self.files(*pats):
            self.covered_plists.add(self.mac(p))
            self.launchd_job(p)

    def launchd_job(self, p):
        mp = self.mac(p)
        daemon = "/LaunchDaemons/" in mp
        technique = "T1543.004 Launch Daemon" if daemon else "T1543.001 Launch Agent"
        try:
            with open(p, "rb") as fh:
                job = plistlib.load(fh)
        except PermissionError:
            self.errors.append(f"skipped {mp}: permission denied")
            return
        except Exception as e:
            self.add(p, "launchd", technique, ["unparseable launchd plist"], f"{type(e).__name__}: {e}")
            return
        if not isinstance(job, dict):
            return
        label = str(job.get("Label", ""))
        args = [str(x) for x in (job.get("ProgramArguments") or [])]
        prog = str(job.get("Program") or (args[0] if args else ""))
        if job.get("BundleProgram"):  # SMAppService: relative to the enclosing .app
            app = mp.split(".app/")[0] + ".app"
            prog = f"{app}/{job['BundleProgram']}"
        reasons = []
        targets = [prog]
        base = os.path.basename(prog)
        if base in SHELLS and "-c" in args:
            script = args[args.index("-c") + 1] if args.index("-c") + 1 < len(args) else ""
            reasons += text_reasons(script)
        elif re.sub(r"[\d.]+$", "", base) in INTERPRETERS:
            targets += [a for a in args[1:] if a.startswith("/")][:1]  # the script it runs
        for t in targets:
            reasons += path_reasons(t) + self.on_disk_reasons(t)
        if label.startswith("com.apple.") and prog and not is_apple_path(prog):
            reasons.insert(0, "masquerading: com.apple.* label but the program is outside Apple's SIP-protected paths")
        env = job.get("EnvironmentVariables") or {}
        if isinstance(env, dict) and any(k.startswith("DYLD_") for k in env):
            reasons.append("dyld injection variable in EnvironmentVariables")
        if not reasons:
            return
        triggers = [k for k in ("RunAtLoad", "KeepAlive", "StartInterval", "StartCalendarInterval",
                                "WatchPaths", "QueueDirectories") if job.get(k)]
        evidence = " ".join([prog] + args[1:]) if args else prog
        self.add(p, "launchd", technique + (" + T1036.005 masquerading" if reasons[0].startswith("masq") else ""),
                 list(dict.fromkeys(reasons)), evidence, label=label,
                 domain="system (root)" if daemon else ("user" if mp.startswith("/Users/") else "all users"),
                 triggers=triggers)

    # ---------------------------------------------------------------- BTM (login items)
    def btm(self, dump):
        try:
            text = open(dump, errors="replace").read()
        except OSError as e:
            self.errors.append(f"cannot read BTM dump {dump}: {e.strerror}")
            return
        uid = None
        items, cur = [], None
        for raw in text.splitlines():
            m = re.match(r"\s*Records for UID (-?\d+)", raw)
            if m:
                uid = m.group(1)
                continue
            if re.match(r"^\s*#\d+:\s*$", raw):
                cur = {"uid": uid}
                items.append(cur)
                continue
            m = re.match(r"^\s*([A-Za-z][A-Za-z ]*?):\s(.*)$", raw)
            if cur is not None and m:
                cur[m.group(1).strip().lower()] = m.group(2).strip()
        for it in items:
            url = it.get("url", "")
            target = unquote(urlparse(url).path).rstrip("/") if url.startswith("file:") else url
            typ = it.get("type", "")
            exe = it.get("executable path", "")
            if "legacy" in typ and target in self.covered_plists:
                continue  # the plist itself was parsed above: no duplicate finding
            ident = re.sub(r"^\d+\.", "", it.get("identifier", ""))
            reasons = []
            for t in filter(None, [target, exe]):
                reasons += path_reasons(t)
            nodev = it.get("developer name", "(null)") == "(null)" and it.get("team identifier", "(null)") == "(null)"
            if ident.startswith("com.apple.") and nodev and not is_apple_path(target):
                reasons.insert(0, "masquerading: com.apple.* identifier with no Apple developer/team, outside Apple paths")
            if not reasons:
                continue
            ctx = {"btm_type": typ, "disposition": it.get("disposition"), "uid": it.get("uid"),
                   "developer": it.get("developer name")}
            if target.endswith(".app"):
                q = self.quarantine(target)
                ctx["quarantine"] = q or "none (not downloaded by a quarantine-aware app; Gatekeeper never assessed it)"
                ctx["signature"] = self.signature(target)
            self.add(self.disk(target), "login_item", "T1547.015 Login Items", list(dict.fromkeys(reasons)),
                     f"{typ} {target}" + (f" exe={exe}" if exe else ""), **ctx)

    # ---------------------------------------------------------------- cron, periodic, rc files
    def cron(self):
        for p in self.files("usr/lib/cron/tabs/*", "private/var/at/tabs/*", "var/at/tabs/*",
                            "etc/crontab", "private/etc/crontab"):
            system = p.endswith("crontab")
            for n, line in enumerate(self.read_lines(p), 1):
                s = line.strip()
                if not s or s.startswith("#") or re.match(r"^\w+\s*=", s):
                    continue
                if s.startswith("@"):
                    cmd = s.split(None, 2 if system else 1)[-1]
                else:
                    f = s.split(None, 6 if system else 5)
                    cmd = f[-1] if len(f) > (6 if system else 5) else ""
                r = text_reasons(cmd)  # CMD_PATH also checks the path the job starts with
                if r:
                    self.add(p, "cron", "T1053.003 cron", r, s, line=n)

    def text_file(self, p, category, technique):
        for n, line in enumerate(self.read_lines(p), 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            r = text_reasons(s)
            if r:
                self.add(p, category, technique, r, s, line=n)

    def periodic(self):
        for p in self.files("etc/periodic/*/*", "private/etc/periodic/*/*", "usr/local/etc/periodic/*/*"):
            self.text_file(p, "periodic", "T1053 periodic script")

    def shell_rc(self):
        pats = RC_FILES_SYSTEM + ["private/" + x for x in RC_FILES_SYSTEM]
        pats += [f"Users/*/{f}" for f in RC_FILES_USER] + [f"var/root/{f}" for f in RC_FILES_USER]
        for p in self.files(*pats):
            self.text_file(p, "shell_rc", "T1546.004 shell configuration")

    # ---------------------------------------------------------------- legacy hooks, auth plugins
    def login_hooks(self):
        for p in self.files("Library/Preferences/com.apple.loginwindow.plist",
                            "private/var/root/Library/Preferences/com.apple.loginwindow.plist",
                            "Users/*/Library/Preferences/com.apple.loginwindow.plist"):
            try:
                with open(p, "rb") as fh:
                    d = plistlib.load(fh)
            except Exception:
                continue
            for k in ("LoginHook", "LogoutHook"):
                if isinstance(d, dict) and d.get(k):
                    self.add(p, "login_hook", "T1037.002 login hook", [f"{k} set (legacy mechanism, runs as root)"]
                             + path_reasons(str(d[k])), f"{k}={d[k]}")

    def auth_plugins(self):
        for p in sorted(glob.glob(os.path.join(self.root, "Library/Security/SecurityAgentPlugins/*"))):
            self.add(p, "auth_plugin", "T1547.002 authorization plugin",
                     ["third-party authorization plugin: runs inside the login flow and can see passwords; "
                      "verify it belongs to your IdP/MDM agent"], os.path.basename(p))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default="/")
    ap.add_argument("--btm", help="text output of `sudo sfltool dumpbtm`")
    ap.add_argument("--include-system", action="store_true",
                    help="also audit /System/Library and /Library/Apple (sealed/SIP-protected; noisy, rarely useful)")
    a = ap.parse_args()
    au = Auditor(a.root, a.include_system)
    au.launchd()
    if a.btm:
        au.btm(a.btm)
    au.cron()
    au.periodic()
    au.shell_rc()
    au.login_hooks()
    au.auth_plugins()
    for e in au.errors:
        print("warning: " + e, file=sys.stderr)
    if a.root == "/" and not a.btm:
        print("note: login items not audited; run `sudo sfltool dumpbtm > btm.txt` and pass --btm btm.txt",
              file=sys.stderr)
    print(json.dumps(sorted(au.findings, key=lambda f: (f["category"], f["path"], f["line"] or 0)), indent=2))


if __name__ == "__main__":
    main()
