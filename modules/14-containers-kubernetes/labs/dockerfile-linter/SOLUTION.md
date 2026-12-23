# Solution — Lab 14c Dockerfile linter & image layer forensics

> **Spoiler warning.** This shows exactly what leaks, where, and every linter rule. Try the hints in [LAB.md](LAB.md) first.
>
> **Time to follow along:** 30–45 minutes. **Where to run it:** any shell with Python 3 (Linux or macOS). Docker is **not** needed: `exploit/layer_forensics.py` simulates the build. All commands run from the lab directory:
> `cd modules/14-containers-kubernetes/labs/dockerfile-linter`
>
> All "secrets" in `context/` are fake (the AWS key is AWS's documentation example).

---

## 1. The bug in one paragraph

`vulnerable/Dockerfile` leaks four secrets into an image that anyone with pull access can take apart. Line 8, `COPY . /app`, copies the whole build context — including `.env` (an AWS key) and `deploy_key` (an SSH private key) — into layer 1, and line 12's `RUN rm -f /app/.env /app/deploy_key` only adds a *whiteout* in a later layer: the files are hidden at runtime but still sit in layer 1's tarball. Line 4, `ARG NPM_TOKEN=...`, is used by the `RUN` on line 9, so its value is recorded in the image **history**. Line 5, `ENV DB_PASSWORD=...`, is stored in the image **config** (`docker inspect`). On top of that the image runs as root (no `USER`), uses `node:latest`, downloads code with `ADD <url>` without a checksum (line 14), and pipes `curl` into `sh` (line 15).

## 2. Background you need

```
 image = manifest → [layer0.tar, layer1.tar, ...] + config.json (Env, User, history[])

 COPY . /app          → layer1.tar contains app/.env, app/deploy_key
 RUN rm /app/.env     → layer3.tar contains app/.wh..env   (a whiteout marker)
 overlayfs at runtime: .env hidden.   docker save | tar x: layer1.tar still has it.

 ARG X=v + RUN uses $X → history entry "|1 X=v /bin/sh -c ..."
 ENV X=v               → config.json .config.Env
 RUN --mount=type=secret → tmpfs for that one step; never in a layer, never in history
```

- **Layers are additive.** Each instruction that changes the filesystem adds a tar layer; deleting a file later can only *mask* it. A file created **and** deleted in the *same* `RUN` never reaches a layer.
- **Build context** is everything in the directory you pass to `docker build`. It's sent to the builder and `COPY .` takes all of it, unless `.dockerignore` excludes files.
- **Multi-stage builds.** Only the final stage's layers ship. `COPY --from=build` copies just the paths you name.
- **Non-root, numeric UID.** `USER 65532` lets Kubernetes `runAsNonRoot` verify the user without reading `/etc/passwd`. Distroless images have no shell or package manager, so an RCE has fewer tools.

Module README: [§3 Image security](../../README.md#3-image-security), [§2.6 overlayfs: the image filesystem](../../README.md#26-overlayfs-the-image-filesystem), [Scanning, SBOMs and signing](../../README.md#scanning-sboms-and-signing).

## 3. Step-by-step walkthrough

### Step 1 — Predict before you run

```bash
cat -n vulnerable/Dockerfile
ls -A vulnerable/context
```

```
     1	# VULNERABLE Dockerfile - every line here is something real teams ship.
     2	FROM node:latest
     3
     4	ARG NPM_TOKEN=LAB-FAKE-NPM-TOKEN-0000-not-real
     5	ENV DB_PASSWORD=LabFakeDbPassw0rd!
     6
     7	WORKDIR /app
     8	COPY . /app
     9	RUN echo "//registry.npmjs.org/:_authToken=${NPM_TOKEN}" > .npmrc && \
    10	    npm ci && \
    11	    rm -f .npmrc
    12	RUN rm -f /app/.env /app/deploy_key
    13
    14	ADD https://example.com/install.sh /tmp/install.sh
    15	RUN curl -fsSL https://example.com/get-agent.sh | sh
    16
    17	EXPOSE 3000
    18	CMD ["node", "server.js"]
.env
deploy_key
package-lock.json
package.json
src
```

A good prediction:

| Secret | Survives? | Where |
|---|---|---|
| `.env` (AWS key) | yes | layer 1 (the `COPY .`), masked by a whiteout in layer 3 |
| `deploy_key` | yes | layer 1, masked in layer 3 |
| `.npmrc` (npm token file) | **file no** — created and removed in the same `RUN` | — |
| `NPM_TOKEN` value | yes | history of the `RUN` on line 9 (it references `${NPM_TOKEN}`) |
| `DB_PASSWORD` | yes | config `Env`, and the `ENV` line in history |

### Step 2 — Run the forensics against the vulnerable image

```bash
python3 exploit/layer_forensics.py vulnerable/Dockerfile vulnerable/context; echo "rc=$?"
```

```
[*] final image: 6 layers, runs as user 'root'
[+] container runs as root -> any RCE in the app is root in the container
[+] config env: DB_PASSWORD=LabFakeDbPassw0rd!
[+] history: ...PASSWORD=LabFakeDbPassw0rd!...
[+] history: ...TOKEN=LAB-FAKE-NPM-TOKEN-0000-not-real...
[+] layer 1 file /app/.env (deleted in a later layer!): AKIAIOSFODNN7EXAMPLE
[+] layer 1 file /app/deploy_key (deleted in a later layer!): -----BEGIN OPENSSH PRIVATE KEY-----
[+] layer 1 file /app/deploy_key (deleted in a later layer!): LAB-FAKE-KEY-MATERIAL-NOT-A-REAL-KEY
EXPLOIT SUCCEEDED (6 secret(s) recovered from the image)
rc=0
```

**What it means, line by line.**

- `6 layers`: base, `COPY .`, the `npm ci` RUN, the `rm` RUN, `ADD <url>`, the `curl | sh` RUN.
- `config env: DB_PASSWORD=...` — what `docker inspect img --format '{{json .Config.Env}}'` shows. Every container started from the image also has it in its environment.
- `history: ...TOKEN=...` — the RUN on line 9 is recorded as `RUN |1 NPM_TOKEN=LAB-FAKE-... /bin/sh -c echo ...`. That's `docker history --no-trunc`.
- `layer 1 file /app/.env (deleted in a later layer!)` — the file exists in layer 1; layer 3 only holds a whiteout. `docker save img | tar x` and untar layer 1 to get it.
- There is **no** `.npmrc` line: it was created and removed in the same layer, so it never existed in any tarball. The token still leaked, via history. Deleting the file was not the problem; passing the secret as an `ARG` was.

```
 layer 0  /etc/os-release                     (base node:latest)
 layer 1  /app/.env  /app/deploy_key  /app/package.json ...   ◄── secrets live here forever
 layer 2  (npm ci; .npmrc created+removed in this layer → nothing)
 layer 3  /app/.wh..env  /app/.wh.deploy_key  ◄── whiteouts: hide, don't delete
 layer 4  (ADD url)
 layer 5  (curl | sh)
 config   Env: DB_PASSWORD=...   history: "RUN |1 NPM_TOKEN=... /bin/sh -c ..."
```

### Step 3 — Run the linter against the vulnerable Dockerfile

```bash
python3 linter/dockerlint.py vulnerable/Dockerfile --context vulnerable/context; echo "rc=$?"
```

```
vulnerable/Dockerfile:4: [CRITICAL] DL011 secret-looking literal in ARG
vulnerable/Dockerfile:5: [CRITICAL] DL011 secret-looking literal in ENV
vulnerable/Dockerfile:2: [HIGH] DL001 final stage has no USER: container runs as root
vulnerable/Dockerfile:4: [HIGH] DL010 ARG NPM_TOKEN: secrets in ARG end up in the image (history of RUN steps that use it); use RUN --mount=type=secret
vulnerable/Dockerfile:5: [HIGH] DL010 ENV DB_PASSWORD: secrets in ENV end up in the image (config); use RUN --mount=type=secret
vulnerable/Dockerfile:8: [HIGH] DL012 COPY sends secret files from the build context into a layer: ['.env', 'deploy_key'] (add them to .dockerignore; default-deny with '*' then '!' what you need)
vulnerable/Dockerfile:12: [HIGH] DL013 'rm .env deploy_key' in a later layer does not remove it from the earlier COPY layer (docker save / dive will show it)
vulnerable/Dockerfile:2: [MEDIUM] DL002 FROM node:latest: ':latest' or untagged base image
vulnerable/Dockerfile:14: [MEDIUM] DL020 ADD <url> without --checksum
vulnerable/Dockerfile:15: [MEDIUM] DL021 pipe-to-shell of a remote script
vulnerable/Dockerfile:2: [LOW] DL003 FROM node:latest: not pinned by digest
11 finding(s)
rc=1
```

Every leak from Step 2 has a matching rule, found **before** anything is built:

| Leak in Step 2 | Rule |
|---|---|
| `DB_PASSWORD` in config | DL010 (secret-named ENV), DL011 (literal) |
| `NPM_TOKEN` in history | DL010 (secret-named ARG), DL011 |
| `.env`, `deploy_key` in layer 1 | DL012 (context secret files reach a `COPY`) |
| "but we `rm` them" | DL013 (rm in a later RUN of a file a COPY brought in) |
| runs as root | DL001 |

Exit code 1 because there are HIGH/CRITICAL findings, so CI fails.

### Step 4 — The `.dockerignore` effect on its own

The linter's `context_files()` applies `.dockerignore` rules exactly the way the builder does (patterns in order, `!` re-includes, last match wins):

```bash
python3 -c "
import sys; sys.path.insert(0,'linter'); from dockerlint import context_files, load_ignore
for c in ('vulnerable/context','patched/context'): print(c, context_files(c, load_ignore(c)))"
```

```
vulnerable/context ['.env', 'deploy_key', 'package-lock.json', 'package.json', 'src/server.js']
patched/context ['.dockerignore', 'package-lock.json', 'package.json', 'src/server.js']
```

The patched context still *contains* `.env` and `deploy_key` on disk (like a real developer's checkout), but the default-deny `.dockerignore` keeps them from ever reaching the builder:

```
*
!package.json
!package-lock.json
!src/
```

Now build the **vulnerable** Dockerfile with the **patched** context, to see what `.dockerignore` alone fixes:

```bash
python3 exploit/layer_forensics.py vulnerable/Dockerfile patched/context; echo "rc=$?"
```

```
[*] final image: 6 layers, runs as user 'root'
[+] container runs as root -> any RCE in the app is root in the container
[+] config env: DB_PASSWORD=LabFakeDbPassw0rd!
[+] history: ...PASSWORD=LabFakeDbPassw0rd!...
[+] history: ...TOKEN=LAB-FAKE-NPM-TOKEN-0000-not-real...
EXPLOIT SUCCEEDED (3 secret(s) recovered from the image)
rc=0
```

The file leaks are gone; the ENV and ARG leaks are not. Each control closes a different hole.

### Step 5 — The patched image

```bash
python3 exploit/layer_forensics.py patched/Dockerfile patched/context; echo "rc=$?"
python3 linter/dockerlint.py patched/Dockerfile --context patched/context; echo "rc=$?"
```

```
[*] final image: 2 layers, runs as user '65532:65532'
[-] no secrets in layers, history or config
EXPLOIT FAILED
rc=1
0 finding(s)
rc=0
```

Only 2 layers ship (the distroless base and the `COPY --from=build`), running as UID 65532. The `build` stage's layers, including `npm ci`, are not part of the final image.

### Step 6 — Add your own rule: DL030

The lab asks for "`apt-get install` without `--no-install-recommends` and without removing `/var/lib/apt/lists`". You can add it without editing the linter by wrapping `lint()`. Put this in a temp dir:

```bash
T=$(mktemp -d)
cat > "$T/dl030.py" <<'EOF'
import re, sys
sys.path.insert(0, "linter")
import dockerlint
from dockerlint import Finding, parse

_orig_lint = dockerlint.lint
def lint(text, context=None):
    F = _orig_lint(text, context)
    for ins in parse(text):
        if ins.cmd == "RUN" and re.search(r"apt-get\s+(-\S+\s+)*install", ins.args):
            missing = []
            if "--no-install-recommends" not in ins.args:
                missing.append("--no-install-recommends")
            if not re.search(r"rm\s+-rf?\s+/var/lib/apt/lists", ins.args):
                missing.append("rm -rf /var/lib/apt/lists/*")
            if missing:
                F.append(Finding("DL030", "LOW", ins.lineno,
                                 f"apt-get install without {' and '.join(missing)} (bigger image, more attack surface)"))
    return sorted(F, key=lambda f: (-dockerlint.SEV[f.severity], f.line))
dockerlint.lint = lint
dockerlint.main()
EOF
cat > "$T/Dockerfile.apt" <<'EOF'
FROM debian:12-slim@sha256:0000000000000000000000000000000000000000000000000000000000000000
RUN apt-get update && apt-get install -y curl
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
USER 65532
EOF
python3 "$T/dl030.py" "$T/Dockerfile.apt"; echo "rc=$?"
python3 "$T/dl030.py" patched/Dockerfile --context patched/context; echo "rc=$?"
```

```
/tmp/.../Dockerfile.apt:2: [LOW] DL030 apt-get install without --no-install-recommends and rm -rf /var/lib/apt/lists/* (bigger image, more attack surface)
1 finding(s)
rc=0
0 finding(s)
rc=0
```

(The path prefix is your temp dir.) Line 2 is flagged, line 3 (the correct pattern) is not, and the patched Dockerfile stays clean. Exit 0 because LOW findings don't fail CI. `main()` calls `lint` through the module, which is why replacing `dockerlint.lint` works.

## 4. The exploit, explained line by line

`exploit/layer_forensics.py` builds a model of the image, then hunts through it.

```python
class Stage:
    self.layers = list(parent.layers) if parent else []   # list of {"path": content | None(whiteout)}
    def fs(self):
        view = {}
        for layer in self.layers:
            for p, c in layer.items():
                if c is None: view.pop(p, None)            # whiteout hides the path
                else:         view[p] = c
```
Each layer is a dict. `None` is a whiteout. `fs()` is the overlayfs view a running container sees; `layers` is what's in the registry.

```python
pats = load_ignore(context)
ctx = {f: open(...).read() for f in context_files(context, pats)}
```
The build context, after `.dockerignore`.

```python
elif ins.cmd == "RUN":
    used = {k: v for k, v in cur.args.items() if k in ins.args}
    prefix = f"|{len(used)} " + " ".join(f"{k}={v}" for k, v in used.items()) + " " if used else ""
    cur.history.append(f"RUN {prefix}/bin/sh -c {ins.args}")
```
Models how the builder records build args a RUN uses in its history entry.

```python
    m = re.match(r"rm\s+(-\w+\s+)*(.+)$", seg)
    ...
    if path in layer: del layer[path]       # created and removed in the SAME layer: really gone
    else:             layer[path] = None    # whiteout: hides the file, does not delete it
```
The key mechanism: `rm` of a file from an earlier layer only adds a whiteout; `rm` of a file created in the same RUN really removes it (the `.npmrc` case).

```python
def hunt(img):
    for i, layer in enumerate(img.layers):        # every layer, not just the final view
        ... SECRET_VALUE regexes over file contents; mark "(deleted in a later layer!)" if not in fs()
    for h in img.history: ...                     # docker history --no-trunc
    for k, v in img.env.items(): ...              # docker inspect .Config.Env
```
The three places a puller looks. `EXPLOIT SUCCEEDED` if anything matches.

## 5. The fix, explained

```diff
-FROM node:latest
+# syntax=docker/dockerfile:1.7
+FROM node:20.17-bookworm-slim@sha256:2f9a3c... AS build
+WORKDIR /src
-ARG NPM_TOKEN=LAB-FAKE-NPM-TOKEN-0000-not-real
-ENV DB_PASSWORD=LabFakeDbPassw0rd!
-WORKDIR /app
-COPY . /app
-RUN echo "//registry.npmjs.org/:_authToken=${NPM_TOKEN}" > .npmrc && \
-    npm ci && \
-    rm -f .npmrc
-RUN rm -f /app/.env /app/deploy_key
-ADD https://example.com/install.sh /tmp/install.sh
-RUN curl -fsSL https://example.com/get-agent.sh | sh
+COPY package.json package-lock.json ./
+RUN --mount=type=secret,id=npmrc,target=/root/.npmrc \
+    npm ci --omit=dev
+COPY src/ ./src/
+
+FROM gcr.io/distroless/nodejs20-debian12:nonroot@sha256:7c4a2e... 
+WORKDIR /app
+COPY --from=build --chown=65532:65532 /src /app
+USER 65532:65532
 EXPOSE 3000
-CMD ["node", "server.js"]
+CMD ["src/server.js"]
```
plus `patched/context/.dockerignore` (default-deny).

| Change | Closes | Why |
|---|---|---|
| `.dockerignore` default-deny | DL012 / layer leaks of `.env`, `deploy_key` | Files never reach the builder, so no `COPY` can put them in a layer. Default-deny means a *new* secret file (say `gcp.json`) is excluded too. |
| Explicit `COPY package.json package-lock.json` and `COPY src/` | DL012 | Name what you need instead of `COPY .`. |
| `RUN --mount=type=secret,id=npmrc` | ARG-in-history leak | The token is a tmpfs file for that one step; not in a layer, not in history. Build with `docker buildx build --secret id=npmrc,src=$HOME/.npmrc .`. |
| No `ENV DB_PASSWORD` | config leak | Runtime secrets come from the orchestrator (K8s Secret / secret manager) at run time, not from the image. |
| Multi-stage + distroless | attack surface | npm, build tools and the build cache stay in the `build` stage; the runtime has no shell or package manager. |
| `USER 65532:65532` (numeric) | DL001 | Not root; verifiable by `runAsNonRoot`. |
| Pinned tag **and** digest | DL002/DL003 | The base can't change under you. |
| No `ADD <url>`, no `curl \| sh` | DL020/DL021 | No unverified remote code at build time. If you must fetch, use `ADD --checksum=sha256:...` or `curl` + `sha256sum -c`. |

> The digests in `patched/Dockerfile` illustrate the format; they are not real image digests. Resolve real ones with `docker buildx imagetools inspect node:20.17-bookworm-slim` before building.

**What it does NOT cover:**

- Secrets written by the **application** at runtime, or hard-coded in source (`src/`): scan with gitleaks/trufflehog.
- Vulnerable packages in the base image: digest pinning also pins old CVEs, so pair it with Trivy/Grype scanning and automated digest bumps (Renovate/Dependabot).
- The builder's cache: a secret ever written to a file in a build stage can stay in BuildKit's cache on that builder (another reason for secret mounts).
- Credentials **already** leaked in pushed images: deleting the tag doesn't un-leak them. Rotate.
- The linter is regex-based: `RUN cat /run/secrets/x > /app/x` or a secret file with an unusual name would slip past.

## 6. Verify

```bash
bash test.sh; echo "rc=$?"
```

```
== forensics vs vulnerable image
[*] final image: 6 layers, runs as user 'root'
[+] container runs as root -> any RCE in the app is root in the container
[+] config env: DB_PASSWORD=LabFakeDbPassw0rd!
[+] history: ...PASSWORD=LabFakeDbPassw0rd!...
[+] history: ...TOKEN=LAB-FAKE-NPM-TOKEN-0000-not-real...
[+] layer 1 file /app/.env (deleted in a later layer!): AKIAIOSFODNN7EXAMPLE
[+] layer 1 file /app/deploy_key (deleted in a later layer!): -----BEGIN OPENSSH PRIVATE KEY-----
[+] layer 1 file /app/deploy_key (deleted in a later layer!): LAB-FAKE-KEY-MATERIAL-NOT-A-REAL-KEY
EXPLOIT SUCCEEDED (6 secret(s) recovered from the image)
== forensics vs patched image
[*] final image: 2 layers, runs as user '65532:65532'
[-] no secrets in layers, history or config
EXPLOIT FAILED
== linter vs vulnerable
vulnerable/Dockerfile:4: [CRITICAL] DL011 secret-looking literal in ARG
...
11 finding(s)
== linter vs patched
0 finding(s)
PASS
rc=0
```

`test.sh` also checks that the linter output contains DL001, DL002, DL010, DL012 and DL013. If `hadolint` is installed it is run too (informational).

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| "I added `RUN rm .env` but the forensics still finds it" | `rm` in a later layer only writes a whiteout | Don't let the file in: `.dockerignore`, or explicit `COPY` of what you need |
| Token still in history after switching to a file | You still pass it with `ARG` and `echo` it into the file | Use `RUN --mount=type=secret` and `--secret` at build time |
| Your `.dockerignore` excludes `.env` but `deploy_key` still ships | Deny-list misses new secret files | Default-deny: `*`, then `!` only what's needed |
| `.dockerignore` excludes everything, build fails "file not found" | Missing `!` re-include, or a pattern like `!src` vs `!src/` mismatch | Re-include each path you `COPY`; check with the `context_files` snippet in Step 4 |
| DL001 still fires after adding `USER app` in the first stage | Only the **final** stage's `USER` matters | Put `USER 65532:65532` in the last stage |
| Kubernetes rejects your pod: "image will run as root" with `USER app` | `runAsNonRoot` can't resolve a *name* without reading `/etc/passwd` | Use a numeric UID |
| Your DL030 rule doesn't run | You edited a copy but `main()` still calls the original | Replace `dockerlint.lint` before calling `dockerlint.main()` (Step 6) |

## 8. Check your understanding

<details><summary>1. Why does <code>RUN rm -f /app/.env</code> not remove the secret from the image, while <code>rm -f .npmrc</code> in the same RUN as its creation does?</summary>

Layers are append-only tarballs. The `rm` in a later RUN produces a new layer with a whiteout marker that hides `.env` in the union view, but the earlier COPY layer still contains it. A file created and deleted within one RUN is never present when that layer is snapshotted, so it's in no tarball.
</details>

<details><summary>2. The <code>.npmrc</code> file never reached a layer. How did the npm token still leak?</summary>

Through image history: it was passed as a build `ARG` and referenced by the RUN, so the builder recorded `|1 NPM_TOKEN=... /bin/sh -c ...` in history (`docker history --no-trunc`).
</details>

<details><summary>3. What's the difference between an ARG and a secret mount for a credential needed during build?</summary>

An ARG value is recorded in the history of any RUN that uses it (and is visible in build logs). A secret mount exposes the value as a tmpfs file only for the duration of one RUN; it isn't written to a layer or recorded in history.
</details>

<details><summary>4. Why is a default-deny <code>.dockerignore</code> better than listing <code>.env</code> and <code>deploy_key</code>?</summary>

A deny list only protects against secrets you already know about. Tomorrow someone adds `gcp-sa.json` or `.aws/` to the repo and it ships. Default-deny (`*` then `!` what you need) excludes unknown files automatically.
</details>

<details><summary>5. A credential was baked into an image that's been in your registry for a month. You fix the Dockerfile and delete the old tag. Are you done?</summary>

No. Anyone who pulled it (developers, CI runners, nodes, caches, mirrors) has the layers, and registries often keep untagged manifests. Rotate the credential immediately, then check logs for its use.
</details>
