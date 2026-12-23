# Lab 14c — Dockerfile linter & image layer forensics

**Difficulty:** ★★☆☆☆ · **Time:** 1.5–2 hours · **Needs:** Python 3 (stdlib). Optional: Docker/BuildKit, `dive`, `hadolint`, `trivy`

## Goal

1. Play the attacker who can `docker pull` your image. `exploit/layer_forensics.py` simulates building `vulnerable/Dockerfile` with its build context, then searches **every layer, the history and the config**. It recovers an AWS key and an SSH deploy key that were `rm`'d in a later layer, an npm token passed as a build `ARG`, and a DB password in `ENV`.
2. Build `linter/dockerlint.py` so it catches these before the image is built: root user, `:latest`, secrets in ENV/ARG, secret files in the build context, the "rm in a later layer" fallacy, `ADD <url>`, and `curl | sh`.
3. Confirm that `patched/Dockerfile` (multi-stage, distroless, digest-pinned, `USER 65532`, BuildKit secret mount, default-deny `.dockerignore`) leaks nothing and lints clean.

## How image layers leak (the mechanism)

```
 image = manifest → [layer0.tar, layer1.tar, ...] + config.json (Env, User, history[])
 COPY . /app          → layer1.tar contains app/.env, app/deploy_key
 RUN rm /app/.env     → layer3.tar contains app/.wh..env   (a "whiteout" marker)
 union mount (overlayfs) hides .env at runtime, BUT layer1.tar is still in the registry,
 and `docker save img | tar x; tar xf <layer1>.tar app/.env` gets it back.

 ARG NPM_TOKEN=...    → RUN steps that use it are recorded as  "|1 NPM_TOKEN=... /bin/sh -c ..."
 ENV DB_PASSWORD=...  → config.json .config.Env  (docker inspect)
 RUN --mount=type=secret,id=npmrc → tmpfs for that step only; never in a layer, never in history
```

## Setup

```bash
cd modules/14-containers-kubernetes/labs/dockerfile-linter
python3 exploit/layer_forensics.py vulnerable/Dockerfile vulnerable/context
python3 linter/dockerlint.py vulnerable/Dockerfile --context vulnerable/context
bash test.sh
```

The `context/` directories hold **fake** secrets (the AWS key is the documentation example `AKIAIOSFODNN7EXAMPLE`).

## Steps

1. Read `vulnerable/Dockerfile` and predict which secrets survive into the final image and **where** (layer file, history, config).
2. Run the forensics. Were you right about the `.npmrc`? It's created and deleted *in the same RUN*, so the file isn't in any layer, but the token is still in history through the ARG.
3. Implement or extend the linter rules. Add a rule of your own: **DL030** "`apt-get install` without `--no-install-recommends` and without removing `/var/lib/apt/lists`" (size and attack surface).
4. Write the hardened Dockerfile yourself and compare it with `patched/Dockerfile` and `patched/context/.dockerignore`.

## Hints

<details><summary>Hint: why multi-stage helps</summary>

Only the **final** stage's layers are in the shipped image. A build stage can hold compilers, dev dependencies and (briefly) credentials, and `COPY --from=build` copies only the files you name. A secret that was ever written to a file in a build stage is still in the **build cache** on the builder, though, so use secret mounts anyway.
</details>

<details><summary>Hint: why distroless / non-root</summary>

Without a shell, package manager or coreutils, an RCE has no `sh`, `curl` or `apt`, and the attacker has to bring everything themselves. `USER 65532` (numeric, so Kubernetes `runAsNonRoot` can verify it without reading `/etc/passwd`) means a container escape lands as an unprivileged UID, unless user namespaces remap it further.
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Key changes</summary>

```dockerfile
# syntax=docker/dockerfile:1.7
FROM node:20.17-bookworm-slim@sha256:... AS build
COPY package.json package-lock.json ./
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci --omit=dev
COPY src/ ./src/
FROM gcr.io/distroless/nodejs20-debian12:nonroot@sha256:...
COPY --from=build --chown=65532:65532 /src /app
USER 65532:65532
```
Build with: `docker buildx build --secret id=npmrc,src=$HOME/.npmrc -t orders-api .`
`.dockerignore` is default-deny (`*` then `!package.json`, `!src/`, ...), so `.env` and `deploy_key` never reach the builder.
</details>

## Why the patch works

Secrets never enter a layer (secret mount, `.dockerignore`), never enter the config (no ENV), and never enter history (no ARG). The final stage contains only runtime files and runs as a non-root numeric UID, and the base is pinned by digest, so it can't change under you.

Not covered: secrets the **application** writes at runtime, secrets baked into the compiled code (scan source with gitleaks/trufflehog), and vulnerable packages inside the base image (scan with Trivy/Grype and rebuild often, because digest pinning also pins old CVEs, so pair it with Renovate/Dependabot digest updates).

## Detection idea

- In CI: `trivy image --scanners vuln,secret,misconfig orders-api:sha` and `trufflehog docker --image orders-api:sha`. Both read every layer.
- In the registry: scan on push (ECR enhanced scanning / Harbor / GHCR + Trivy) and alert on secret findings. **Rotate** a leaked credential immediately, because deleting the tag doesn't un-leak it.
- At admission: only allow signed images built by your pipeline (cosign + Kyverno `verifyImages`), so hand-built images with baked secrets can't be deployed.

## Real tools

```bash
docker build -t vuln -f vulnerable/Dockerfile vulnerable/context     # requires network for base image
docker history --no-trunc vuln          # see the NPM_TOKEN
docker inspect vuln --format '{{json .Config.Env}}'
docker save vuln | tar -x -C /tmp/vuln && ls /tmp/vuln/blobs/sha256   # then tar -tf each layer
dive vuln                               # interactive layer explorer
hadolint vulnerable/Dockerfile
trivy image --scanners secret,misconfig vuln
```

## Stretch goals

1. Parse a real `docker save` tarball (OCI layout: `index.json` → manifest → layer blobs) with `tarfile` and run the same hunt.
2. Add **SBOM** output (CycloneDX) listing the base image and package files found in layers.
3. Add a rule that the final stage contains no shell (`/bin/sh`), only valid when the base is distroless or scratch.
