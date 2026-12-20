#!/usr/bin/env python3
"""
dockerlint.py - a focused Dockerfile security linter (think a tiny hadolint + secret checks).

Rules
  DL001 HIGH     final image runs as root (no USER, or USER root / 0)
  DL002 MEDIUM   FROM uses ':latest' or no tag (non-reproducible, silently changes)
  DL003 LOW      FROM not pinned by @sha256 digest
  DL010 HIGH     secret-named ENV/ARG with a value (ENV persists in image config; ARG values
                 used by RUN are recorded in image history)
  DL011 CRITICAL secret literal in the Dockerfile (AWS key id, private key header, token=...)
  DL012 HIGH     'COPY .'/'ADD .' sends secret files from the build context (no .dockerignore excluding them)
  DL013 HIGH     secret file removed in a LATER RUN - it still exists in the earlier layer
  DL020 MEDIUM   ADD with a remote URL (no checksum; use curl + sha256sum or ADD --checksum)
  DL021 MEDIUM   curl|sh / wget|sh (unverified remote code at build time)

Usage: dockerlint.py <Dockerfile> [--context DIR] [--json]
Exit 1 if any HIGH/CRITICAL finding.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shlex
import sys
from dataclasses import asdict, dataclass

SEV = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SECRET_NAME = re.compile(r"(?i)(pass(word)?|secret|token|api[_-]?key|private[_-]?key|credential|auth)")
SECRET_VALUE = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(password|passwd|secret|token|api_?key)\s*[=:]\s*['\"]?[^\s'\"$]{6,}"),
    re.compile(r"LAB-FAKE-[A-Z0-9-]+"),
]
SECRET_FILES = [".env", ".env.*", "*.pem", "*.key", "id_rsa", "id_ed25519", "deploy_key", ".npmrc",
                ".pypirc", "credentials", ".aws/credentials", ".git-credentials", "*.p12", "kubeconfig"]


@dataclass
class Instr:
    lineno: int
    cmd: str
    args: str
    flags: dict


@dataclass
class Finding:
    rule: str
    severity: str
    line: int
    message: str


def parse(text: str) -> list[Instr]:
    """Handle comments, parser directives, and backslash line continuations."""
    out, buf, start = [], "", 0
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not buf and (not line.strip() or line.lstrip().startswith("#")):
            continue
        if not buf:
            start = i
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        cmd, _, rest = buf.strip().partition(" ")
        flags = {}
        rest = rest.strip()
        while rest.startswith("--"):
            tok, _, rest = rest.partition(" ")
            k, _, v = tok[2:].partition("=")
            flags.setdefault(k, []).append(v)
            rest = rest.strip()
        out.append(Instr(start, cmd.upper(), rest, flags))
        buf = ""
    return out


def stages(instrs):
    cur = []
    allst = []
    for ins in instrs:
        if ins.cmd == "FROM":
            cur = [ins]
            allst.append(cur)
        elif cur:
            cur.append(ins)
    return allst


def load_ignore(context):
    p = os.path.join(context, ".dockerignore") if context else None
    if not p or not os.path.exists(p):
        return []
    pats = []
    for line in open(p):
        line = line.strip()
        if line and not line.startswith("#"):
            pats.append(line)
    return pats


def ignored(rel: str, patterns) -> bool:
    """.dockerignore semantics: patterns in order, '!' re-includes, last match wins,
    a pattern matching a directory matches everything below it."""
    result = False
    parts = rel.split("/")
    prefixes = ["/".join(parts[:i]) for i in range(1, len(parts) + 1)]
    for pat in patterns:
        neg = pat.startswith("!")
        p = pat[1:] if neg else pat
        p = p.strip("/")
        if any(fnmatch.fnmatchcase(pre, p) for pre in prefixes):
            result = not neg
    return result


def context_files(context, patterns):
    out = []
    if not context:
        return out
    for root, _, files in os.walk(context):
        for f in files:
            rel = os.path.relpath(os.path.join(root, f), context).replace(os.sep, "/")
            if rel == ".dockerignore" or not ignored(rel, patterns):
                out.append(rel)
    return sorted(out)


def is_secret_file(rel):
    base = rel.split("/")[-1]
    return any(fnmatch.fnmatchcase(base, p) or fnmatch.fnmatchcase(rel, p) for p in SECRET_FILES)


def lint(text: str, context: str | None = None) -> list[Finding]:
    instrs = parse(text)
    st = stages(instrs)
    F = []
    # --- base images
    stage_names = set()
    for s in st:
        toks = s[0].args.split()
        image = toks[0] if toks else ""
        if len(toks) >= 3 and toks[1].upper() == "AS":
            stage_names.add(toks[2].lower())
        if image.lower() in stage_names or image == "scratch":
            continue
        name = image.split("@")[0]
        tag = name.rsplit(":", 1)[1] if ":" in name.split("/")[-1] else None
        if tag in (None, "latest"):
            F.append(Finding("DL002", "MEDIUM", s[0].lineno, f"FROM {image}: ':latest' or untagged base image"))
        if "@sha256:" not in image:
            F.append(Finding("DL003", "LOW", s[0].lineno, f"FROM {image}: not pinned by digest"))
    # --- root in final stage
    if st:
        users = [i for i in st[-1] if i.cmd == "USER"]
        if not users:
            F.append(Finding("DL001", "HIGH", st[-1][0].lineno, "final stage has no USER: container runs as root"))
        else:
            u = users[-1].args.split(":")[0].strip()
            if u in ("root", "0"):
                F.append(Finding("DL001", "HIGH", users[-1].lineno, f"final USER is {u}"))
    # --- secrets in ENV/ARG and literals
    for ins in instrs:
        if ins.cmd in ("ENV", "ARG"):
            for kv in shlex.split(ins.args):
                k, eq, v = kv.partition("=")
                if SECRET_NAME.search(k) and (eq and v or ins.cmd == "ARG"):
                    F.append(Finding("DL010", "HIGH", ins.lineno,
                                     f"{ins.cmd} {k}: secrets in {ins.cmd} end up in the image "
                                     f"({'config' if ins.cmd == 'ENV' else 'history of RUN steps that use it'}); "
                                     "use RUN --mount=type=secret"))
        for rx in SECRET_VALUE:
            if rx.search(ins.args):
                F.append(Finding("DL011", "CRITICAL", ins.lineno, f"secret-looking literal in {ins.cmd}"))
                break
        if ins.cmd == "ADD" and re.search(r"https?://", ins.args) and "checksum" not in ins.flags:
            F.append(Finding("DL020", "MEDIUM", ins.lineno, "ADD <url> without --checksum"))
        if ins.cmd == "RUN" and re.search(r"(curl|wget)[^|]*\|\s*(ba)?sh", ins.args):
            F.append(Finding("DL021", "MEDIUM", ins.lineno, "pipe-to-shell of a remote script"))
    # --- build context secrets
    pats = load_ignore(context)
    shipped = [f for f in context_files(context, pats) if is_secret_file(f)]
    copied_secret_names = set()
    for ins in instrs:
        if ins.cmd in ("COPY", "ADD") and "from" not in ins.flags:
            srcs = shlex.split(ins.args)[:-1]
            hit = [f for f in shipped if any(s in (".", "./", "*") or f == s.strip("./") or
                                             f.startswith(s.strip("./") + "/") or fnmatch.fnmatchcase(f, s)
                                             for s in srcs)]
            if hit:
                copied_secret_names.update(h.split("/")[-1] for h in hit)
                F.append(Finding("DL012", "HIGH", ins.lineno,
                                 f"{ins.cmd} sends secret files from the build context into a layer: {hit} "
                                 "(add them to .dockerignore; default-deny with '*' then '!' what you need)"))
    for ins in instrs:
        if ins.cmd == "RUN" and copied_secret_names:
            for m in re.finditer(r"\brm\s+(-\w+\s+)*([^&;|]+)", ins.args):
                gone = [t.split("/")[-1] for t in m.group(2).split()]
                late = sorted(set(gone) & copied_secret_names)
                if late:
                    F.append(Finding("DL013", "HIGH", ins.lineno,
                                     f"'rm {' '.join(late)}' in a later layer does not remove it from the "
                                     "earlier COPY layer (docker save / dive will show it)"))
    return sorted(F, key=lambda f: (-SEV[f.severity], f.line))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dockerfile")
    ap.add_argument("--context")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    findings = lint(open(a.dockerfile).read(), a.context)
    if a.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        for f in findings:
            print(f"{a.dockerfile}:{f.line}: [{f.severity}] {f.rule} {f.message}")
        print(f"{len(findings)} finding(s)")
    sys.exit(1 if any(SEV[f.severity] >= SEV["HIGH"] for f in findings) else 0)


if __name__ == "__main__":
    main()
