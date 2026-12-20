#!/usr/bin/env python3
"""A toy package resolver that behaves like `pip --extra-index-url` or a merged "virtual" registry.
INTENTIONALLY VULNERABLE to dependency confusion and to malicious new versions.

    python3 resolver.py PROJECT_DIR REGISTRIES_DIR

For every dependency it asks EVERY configured registry for EVERY version, keeps the ones that
satisfy the range in package.json, and installs the highest. There is no lockfile and no
integrity check, and install scripts run.
"""
import json
import os
import sys


class InstallError(Exception):
    pass


def parse_version(v):
    return tuple(int(x) for x in v.split("."))


def satisfies(version, spec):
    """Tiny npm-style range check: '^1.4.0', '~1.4.0', '1.4.2', '>=1.0.0', '*'."""
    v = parse_version(version)
    if spec in ("*", "latest", ""):
        return True
    if spec.startswith("^"):
        base = parse_version(spec[1:])
        return v[0] == base[0] and v >= base if base[0] > 0 else v[:2] == base[:2] and v >= base
    if spec.startswith("~"):
        base = parse_version(spec[1:])
        return v[:2] == base[:2] and v >= base
    if spec.startswith(">="):
        return v >= parse_version(spec[2:])
    return v == parse_version(spec)


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def load_registries(registries_dir, names):
    return [load_json(os.path.join(registries_dir, f"{n}.json")) for n in names]


def install(project_dir, registries_dir, log=print):
    manifest = load_json(os.path.join(project_dir, "package.json"))
    config = load_json(os.path.join(project_dir, "resolver-config.json"))
    registries = load_registries(registries_dir, config["registries"])
    installed = []
    for name, spec in manifest.get("dependencies", {}).items():
        candidates = []
        for reg in registries:
            for version, artifact in reg["packages"].get(name, {}).items():
                if satisfies(version, spec):
                    candidates.append((parse_version(version), version, reg["name"], artifact))
        if not candidates:
            raise InstallError(f"{name}@{spec}: no matching version in any registry")
        _, version, source, artifact = max(candidates, key=lambda c: c[0])  # BUG: best version wins, any source
        log(f"  {name}@{spec} -> {version} from {source}")
        ran = []
        if config.get("run_install_scripts", True):
            for hook in ("preinstall", "install", "postinstall"):
                if hook in artifact.get("scripts", {}):
                    log(f"    > {hook}: {artifact['scripts'][hook]}")  # simulated: recorded, not executed
                    ran.append(artifact["scripts"][hook])
        installed.append({"name": name, "version": version, "source": source,
                          "content": artifact["content"], "scripts_run": ran})
    return installed


if __name__ == "__main__":
    for pkg in install(sys.argv[1], sys.argv[2]):
        print(json.dumps({k: pkg[k] for k in ("name", "version", "source")}))
