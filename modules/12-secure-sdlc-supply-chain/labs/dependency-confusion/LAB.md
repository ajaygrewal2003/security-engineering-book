# Lab 12.3 — Dependency confusion, hijacked versions and tampered artifacts

**Difficulty:** ★★☆☆☆ · **Time:** 1–1.5 hours · **Deps:** Python 3 stdlib (no network: registries are JSON files)

## Goal
Simulate a package manager that can reach two registries: Acme's **internal** registry and the **public** one. Then:

1. Run three supply-chain attacks with only the powers a stranger on the internet has, and get attacker code installed by the vulnerable resolver:
   - **A. Dependency confusion** (Alex Birsan, 2021): publish Acme's *internal* package name on the public registry at a higher version that is still inside the victim's range.
   - **B. Malicious new version** (ua-parser-js, 2021): a hijacked maintainer account publishes `left-pad@1.3.1`.
   - **C. Tampered artifact**: same name, same version, different bytes, served by a compromised mirror or proxy.
2. Show that the patched resolver refuses all three. It uses **namespace-to-registry pinning**, a **frozen lockfile with integrity hashes**, and **install scripts off by default**.

```
                vulnerable: one merged view                       patched: one registry per name
 package.json ─► resolver ─┬─► internal: acme-billing-utils 1.4.2    @acme/* ──► internal only
  acme-billing-utils ^1.4.0 └─► public:   acme-billing-utils 1.99.0  other   ──► public only
                               "highest satisfying version wins"     + lockfile: exact version,
                                → 1.99.0 from public  ✘               registry, sha512 integrity
```

```
 lab layout
 ├── registries/internal.json, public.json   the two "registries" (the exploit edits a temp copy)
 ├── vulnerable/resolver.py                  merged search, best version wins, scripts run
 ├── vulnerable/project/                     package.json (unscoped internal name), resolver-config.json
 ├── patched/resolver.py                     scope pinning + lockfile + integrity + scripts off
 ├── patched/project/                        package.json (@acme/ scope), resolver-config.json, package-lock.json
 ├── exploit/exploit.py                      attacks A, B, C; prints EXPLOIT SUCCEEDED / FAILED
 └── test.sh
```

## Setup
```bash
cd modules/12-secure-sdlc-supply-chain/labs/dependency-confusion
python3 vulnerable/resolver.py vulnerable/project registries     # clean install
python3 exploit/exploit.py vulnerable
bash test.sh
```

## Steps
1. **Read `vulnerable/resolver.py`.** Which line decides where a package comes from? Map it to real tools: `pip install --extra-index-url` (pip merges every index and takes the best version), or an Artifactory/Nexus "virtual" repository that merges a private and a remote repo.
2. **Plan attack A.** You know the internal name `acme-billing-utils` (from a leaked `package.json` in a public JS bundle's source map). The victim asks for `^1.4.0`. Which version do you publish? Why does `99.0.0` *not* work here, and who would it work against?
3. **Run the exploit** and read the install log. Note *when* the attacker code runs: at install time, on the developer laptop or CI runner, before any test or code review.
4. **Patch**, in this order, and re-run after each step to see which attack each control stops:
   1. Move internal packages under a scope you own (`@acme/`) and pin the scope to the internal registry.
   2. Add a lockfile with an exact version, the source registry and a `sha512` integrity value per package, and install in frozen mode (fail if the lockfile and manifest disagree).
   3. Turn install scripts off, with an allowlist for the few packages that need them.
5. **Answer:** if you only had the lockfile (no scope pinning), would attack A be blocked? What if the attacker published *before* you generated the lockfile?

## Hints
<details><summary>Hint 1: picking the version for attack A</summary>

`^1.4.0` means `>=1.4.0 <2.0.0`. Publish `1.99.0`: inside the range and higher than anything internal. Birsan's original research used very high versions such as `9000.0.0` because many internal manifests had no range at all (`pip install acme-utils`, `"acme-utils": "*"`) or were resolved by build tools that always took the newest. Version ranges don't stop this attack. The attacker just publishes inside your range.
</details>

<details><summary>Hint 2: what the integrity hash covers</summary>

The digest is over the whole artifact, code *and* install scripts. In npm it is the `sha512` of the tarball, recorded in `package-lock.json` as `integrity` and checked by `npm ci`. In pip it is `--hash=sha256:...` in `requirements.txt`, enforced with `--require-hashes`. In Go it is `go.sum`, checked against the public checksum database `sum.golang.org`.
</details>

<details><summary>Hint 3: the lockfile is only as good as its first resolution</summary>

A lockfile records what you resolved *at lock time* (trust on first use). If the confusion package already existed when you ran `npm install`, the lockfile faithfully pins the attacker's package, hash and all. That's why scope pinning is needed as well as the lock, and why lockfile diffs need review (look for `resolved` URLs that point at an unexpected registry). `lockfile-lint` automates that check.
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**
<details><summary>What each control stops</summary>

| Attack | Scope → registry pinning | Frozen lockfile + integrity | Scripts off |
|---|---|---|---|
| A. dependency confusion | **stops it**: public is never asked for `@acme/*` | **stops it** if the lock predates the attack (registry and hash differ) | limits it to code that runs when the package is `require`d |
| B. malicious new version | no (`left-pad` legitimately lives on public) | **stops it**: stays on locked 1.3.0 until someone bumps it | limits it |
| C. tampered artifact | no | **stops it**: integrity mismatch | limits it |

Patched install log under attack:
```
== attack A dependency confusion
  SECURITY WARNING: '@acme/billing-utils' also exists on 'public' (versions ['1.99.0', '99.0.0']); ignored ...
  @acme/billing-utils@^1.4.0 -> 1.4.2 from internal (integrity ok)
== attack B malicious new version
  note: left-pad ['1.3.1'] available on public; staying on locked 1.3.0
== attack C tampered artifact
  install refused: express@4.21.2: INTEGRITY MISMATCH from 'public'
```
</details>

## Why the patch works
- **Pinning** turns "search everywhere, best wins" into "each name has one authoritative source". Resolution no longer depends on what strangers publish.
- **The lockfile + integrity** turns "whatever the registry serves today" into "exactly the bytes we reviewed". Updates become explicit, reviewable diffs (Dependabot/Renovate PRs) instead of silent drift.
- **Scripts off** removes the install-time execution point. Most malicious npm/PyPI packages run from `postinstall` or `setup.py`, because that runs even if the package is never imported.
- **Not covered:** a malicious version that *you* lock in during a routine update (event-stream: the bad `flatmap-stream` came in as a normal transitive update). Countermeasures: a cooldown before adopting new versions (`npm`'s `--before`, pnpm's `minimumReleaseAge`, Renovate's `minimumReleaseAge`), diff review for new dependencies, malware feeds (Socket, OpenSSF Package Analysis), and provenance attestations (`npm audit signatures`). Also not covered: code that runs at *import* or *build* time, or a compromised internal registry.

## Detection idea
- Inventory: export every internal package name and check daily whether it exists on public registries (npm, PyPI, RubyGems, NuGet, Maven Central). Any hit is an incident. Defensively claim your scope/org on each public registry.
- Proxy logs: alert on requests for internal names reaching the public upstream, and on any package whose resolved URL changes registry between lockfile versions.
- CI: fail if `package-lock.json` has `resolved` URLs outside the allowed registries (`lockfile-lint --allowed-hosts`), or if `npm ci`/`pip install --require-hashes` reports integrity errors. Never "fix" that error by deleting the lockfile.
- Runtime: build-time egress allowlists. Most malicious install scripts exfiltrate over HTTPS or DNS straight away.

## Stretch goals
1. Add a `--cooldown-days N` policy: refuse versions published less than N days ago (add `published` timestamps to the registry JSON).
2. Model pip's behaviour exactly: `--index-url` (single source) vs `--extra-index-url` (merged). Then model a proxy that resolves internal names *only* internally even when it proxies public.
3. Add a typosquat detector: flag new dependencies within Damerau-Levenshtein distance 1–2 of a top-1000 package name (`reqeusts`, `crossenv`), and names that collide after normalization (`python-dateutil` vs `python_dateutil`).
4. Sign the internal registry's artifacts (Module 05 HMAC or Ed25519) and verify signatures as well as hashes. What does a signature give you that a lockfile hash doesn't? (Answer: trust in *new* versions you have never seen.)
