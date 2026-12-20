#!/usr/bin/env python3
"""The same toy resolver, patched. Three independent controls:

  1. Registry pinning per namespace: a name has exactly ONE registry that may serve it.
     `@acme/*` comes only from `internal`; everything else comes only from the default registry.
     (npm: `.npmrc` `@acme:registry=...`; pip: a single --index-url that is your proxy, which
     resolves internal names internally and never falls through; Artifactory/Nexus: exclude patterns.)
  2. Frozen lockfile: the exact version, source registry and SHA-512 integrity for every package
     come from package-lock.json, which was reviewed when it changed. New upstream versions are
     ignored until someone deliberately updates the lock (npm ci, pip --require-hashes, cargo --locked).
  3. Install scripts are off unless allowlisted (npm ci --ignore-scripts, pnpm onlyBuiltDependencies).

    python3 resolver.py PROJECT_DIR REGISTRIES_DIR          # install (npm ci semantics)
    python3 resolver.py --lock PROJECT_DIR REGISTRIES_DIR   # (re)generate the lockfile, TOFU
"""
import base64
import hashlib
import json
import os
import sys


class InstallError(Exception):
    pass


def parse_version(v):
    return tuple(int(x) for x in v.split("."))


def satisfies(version, spec):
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


def integrity(artifact):
    """SRI-style digest over the whole artifact (code AND scripts), like npm's `sha512-...`."""
    canonical = json.dumps(artifact, sort_keys=True, separators=(",", ":")).encode()
    return "sha512-" + base64.b64encode(hashlib.sha512(canonical).digest()).decode()


def registry_for(name, config):
    for prefix, reg in config.get("scopes", {}).items():
        if name.startswith(prefix):
            return reg
    return config["default_registry"]


def load_all(project_dir, registries_dir):
    manifest = load_json(os.path.join(project_dir, "package.json"))
    config = load_json(os.path.join(project_dir, "resolver-config.json"))
    regs = {}
    for fn in os.listdir(registries_dir):
        if fn.endswith(".json"):
            r = load_json(os.path.join(registries_dir, fn))
            regs[r["name"]] = r
    return manifest, config, regs


def install(project_dir, registries_dir, log=print):
    manifest, config, regs = load_all(project_dir, registries_dir)
    lock_path = os.path.join(project_dir, "package-lock.json")
    if not os.path.exists(lock_path):
        raise InstallError("no package-lock.json: refusing to resolve without a lockfile (npm ci semantics)")
    lock = load_json(lock_path)["packages"]
    installed = []
    for name, spec in manifest.get("dependencies", {}).items():
        reg_name = registry_for(name, config)
        entry = lock.get(name)
        if entry is None:
            raise InstallError(f"{name}: in package.json but not in package-lock.json (lock is out of date)")
        if entry["registry"] != reg_name:
            raise InstallError(f"{name}: lockfile says registry '{entry['registry']}', policy says '{reg_name}'")
        if not satisfies(entry["version"], spec):
            raise InstallError(f"{name}: locked {entry['version']} does not satisfy {spec}")

        # Detection signal: does any OTHER registry carry this name? For an internal name that is
        # what a dependency-confusion attempt looks like. It never influences resolution.
        for other, r in regs.items():
            if other != reg_name and name in r["packages"]:
                log(f"  SECURITY WARNING: '{name}' also exists on '{other}' "
                    f"(versions {sorted(r['packages'][name])}); ignored, '{name}' is pinned to '{reg_name}'")
        newer = [v for v in regs[reg_name]["packages"].get(name, {})
                 if satisfies(v, spec) and parse_version(v) > parse_version(entry["version"])]
        if newer:
            log(f"  note: {name} {sorted(newer)} available on {reg_name}; staying on locked {entry['version']}")

        artifact = regs[reg_name]["packages"].get(name, {}).get(entry["version"])
        if artifact is None:
            raise InstallError(f"{name}@{entry['version']}: not found on '{reg_name}'")
        got = integrity(artifact)
        if got != entry["integrity"]:
            raise InstallError(f"{name}@{entry['version']}: INTEGRITY MISMATCH from '{reg_name}'\n"
                               f"      expected {entry['integrity'][:40]}...\n      got      {got[:40]}...")
        log(f"  {name}@{spec} -> {entry['version']} from {reg_name} (integrity ok)")
        ran = []
        for hook in ("preinstall", "install", "postinstall"):
            if hook in artifact.get("scripts", {}):
                if config.get("run_install_scripts") or name in config.get("allow_scripts", []):
                    ran.append(artifact["scripts"][hook])
                else:
                    log(f"    skipped {hook} script (scripts disabled; allowlist with allow_scripts)")
        installed.append({"name": name, "version": entry["version"], "source": reg_name,
                          "content": artifact["content"], "scripts_run": ran})
    return installed


def write_lock(project_dir, registries_dir):
    """Resolve each dependency once (highest version on ITS registry only) and record the digest.
    Run this deliberately, review the diff, commit it. That review is the trust decision."""
    manifest, config, regs = load_all(project_dir, registries_dir)
    packages = {}
    for name, spec in manifest.get("dependencies", {}).items():
        reg_name = registry_for(name, config)
        versions = [v for v in regs[reg_name]["packages"].get(name, {}) if satisfies(v, spec)]
        if not versions:
            raise InstallError(f"{name}@{spec}: nothing on '{reg_name}'")
        v = max(versions, key=parse_version)
        packages[name] = {"version": v, "registry": reg_name,
                          "resolved": f"{regs[reg_name]['url']}{name}/-/{v}",
                          "integrity": integrity(regs[reg_name]["packages"][name][v])}
    with open(os.path.join(project_dir, "package-lock.json"), "w", encoding="utf-8") as fh:
        json.dump({"lockfileVersion": 3, "packages": packages}, fh, indent=2)
        fh.write("\n")


if __name__ == "__main__":
    args = sys.argv[1:]
    if args and args[0] == "--lock":
        write_lock(args[1], args[2])
        print("wrote package-lock.json")
    else:
        try:
            for pkg in install(args[0], args[1]):
                print(json.dumps({k: pkg[k] for k in ("name", "version", "source")}))
        except InstallError as e:
            print(f"install refused: {e}")
            sys.exit(1)
