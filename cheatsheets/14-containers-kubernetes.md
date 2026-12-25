# Module 14 cheat sheet: Containers & Kubernetes security

> Plain-English notes for [Module 14](../modules/14-containers-kubernetes/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every important fact, number, setting and lab answer is here, explained simply.
>
> **Spoiler note:** the lab answers (part 4) are written out in full. Attack steps are described in words only. For the hands-on commands, use each lab's `SOLUTION.md` and `exploit/` folder (linked in part 4).

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [A container is a process with a costume (README §1)](#31-a-container-is-a-process-with-a-costume-readme-1)
   - [What a container really is (§2)](#32-what-a-container-really-is-readme-2)
   - [Image security (§3)](#33-image-security-readme-3)
   - [Container escapes (§4)](#34-container-escapes-readme-4)
   - [Kubernetes architecture as an attack surface (§5)](#35-kubernetes-architecture-as-an-attack-surface-readme-5)
   - [RBAC and privilege escalation (§6)](#36-rbac-and-privilege-escalation-readme-6)
   - [Pod Security Standards and admission control (§7)](#37-pod-security-standards-and-admission-control-readme-7)
   - [NetworkPolicy (§8)](#38-networkpolicy-readme-8)
   - [Secrets (§9)](#39-secrets-readme-9)
   - [Runtime security: Falco, eBPF, Tetragon (§10)](#310-runtime-security-falco-ebpf-tetragon-readme-10)
   - [Multi-tenancy (§11)](#311-multi-tenancy-readme-11)
   - [Cluster hardening checklist (§12)](#312-cluster-hardening-checklist-readme-12)
   - [Putting it together: the attack chain (§13)](#313-putting-it-together-the-attack-chain-readme-13)
4. [Labs, with full answers](#4-labs-with-full-answers)
5. [Commands to remember](#5-commands-to-remember)
6. [Defense in depth](#6-defense-in-depth)
7. [Common mistakes](#7-common-mistakes)
8. [Interview questions, with short answers](#8-interview-questions-with-short-answers)
9. [If you remember nothing else](#9-if-you-remember-nothing-else)

---

## 1. What this module is about

You ship containers every day, and `docker run` feels like starting a tiny virtual machine. **It isn't.** A container is an **ordinary Linux process** that the kernel dresses up:

- a different **view** of the system (namespaces),
- **limits** on how much it can use (cgroups),
- **fewer powers** (capabilities, seccomp, AppArmor/SELinux),
- and a **layered filesystem** built from the image (overlayfs).

Every one of those protections can be switched off with **one YAML field** (`privileged: true`, `hostPath: /`, `hostPID: true`). Then the "container" is simply root on the machine.

**Kubernetes** adds a powerful API on top. Anyone who can create a pod can usually choose **which identity it runs as** and **which host resources it mounts**. So in Kubernetes, "who may create a pod, and what may that pod contain?" is the central security question.

The module covers the kernel mechanisms, how attackers escape containers and climb Kubernetes permissions (RBAC) to full cluster control, and the guardrails that make a cluster defensible: Pod Security, admission control, NetworkPolicy, secrets handling and runtime detection.

> **The one big idea:** a container is not a wall, it's a set of separate kernel checks that all share **one kernel**. An escape only needs **one check switched off** (usually by configuration) or **one kernel bug**. So: never switch the checks off, control who can create pods and what those pods may contain, and use a real VM-style boundary for code you don't trust.

**Before this module:** Module 03 (Linux processes, users, capabilities, namespaces), Module 12 (supply chain), Module 13 (cloud IAM: node and pod cloud credentials). The labs need only **Python 3.10+**. Lab 14a also needs PyYAML (its `test.sh` creates a `.venv` and installs it if missing). Optional for real-cluster practice: Docker or Podman, `kind`, `kubectl`, `kubeaudit`, `kube-hunter`, `trivy`.

**After this module you should be able to:**
- Explain a container in kernel terms: the **8 namespace types**, cgroups v2, capabilities, seccomp-bpf, AppArmor/SELinux and overlayfs, and show each with `unshare`, `nsenter` and `/proc`.
- Explain the classic escapes (privileged, `docker.sock`, `hostPath: /`, `CAP_SYS_ADMIN` + cgroup v1 `release_agent`, `hostPID` + `nsenter`) and **which isolation layer each one bypasses**.
- Harden images: minimal or distroless base, non-root **numeric** `USER`, no secrets in layers, digest pinning, scanning (Trivy/Grype), SBOMs and signing (cosign/Sigstore).
- Map the Kubernetes parts (API server, etcd, kubelet, controllers, ServiceAccount tokens) to their attack surface.
- Find RBAC escalation paths (`create pods`, `escalate`/`bind`, `impersonate`, `secrets`, `nodes/proxy`, `serviceaccounts/token`) with a graph analyzer, and patch them.
- Enforce Pod Security Standards and custom admission policy (PSA, Kyverno, Gatekeeper, ValidatingAdmissionPolicy) that **fails closed**.
- Design NetworkPolicy, secrets management, multi-tenancy and runtime detection (Falco, Tetragon/eBPF).
- Apply a cluster hardening checklist and check it with kubeaudit, kube-bench and kube-hunter on a `kind` cluster.

---

## 2. Key terms

| Term | Plain meaning |
|---|---|
| **Container** | A normal Linux process started with namespaces, cgroups, reduced privileges and an image filesystem. Shares the host's kernel. |
| **Image** | The packaged filesystem plus settings a container starts from. Made of stacked **layers**. |
| **Layer** | One tarball (archive) of file changes. Each Dockerfile step that changes files adds one. |
| **Registry** | The server that stores images (Docker Hub, GHCR, ECR). Anyone with pull access gets every layer. |
| **Tag / digest** | A tag (`:1.4`, `:latest`) is a movable name. A digest (`@sha256:...`) is a fingerprint of the exact content and never changes. |
| **Runtime** | The software that starts containers: **containerd** or CRI-O, which call **runc** to set up the process. |
| **Kernel** | The core of the operating system. All containers on a machine share one. |
| **Namespace (Linux)** | A kernel feature that gives a process its own private **view** of one kind of thing (processes, network, mounts...). |
| **cgroup** | Control group: kernel feature that **limits** how much CPU, memory, processes and I/O a group of processes may use. |
| **Capability** | One slice of root's powers (e.g. `CAP_SYS_ADMIN`, `CAP_NET_RAW`). Linux has about **41**. |
| **seccomp** | "Secure computing": a filter that decides which **system calls** (requests to the kernel) a process may make. |
| **Syscall** | A request from a program to the kernel: open a file, mount a disk, create a namespace. |
| **LSM** | Linux Security Module: **AppArmor** or **SELinux**. Extra rules that apply even to root. |
| **MAC** | Mandatory access control: rules set by the system that even root can't override. |
| **overlayfs** | The filesystem that stacks image layers into one view and adds a writable layer on top. |
| **Whiteout** | A marker in a higher layer that **hides** a file from a lower layer. It doesn't delete it. |
| **Escape** | Breaking out of a container's isolation onto the host machine (the **node**). |
| **Node** | One machine (VM or server) in a Kubernetes cluster that runs pods. |
| **Pod** | The smallest thing Kubernetes runs: one or more containers sharing a network and storage. |
| **Control plane** | The cluster's brain: API server, etcd, scheduler, controller-manager. |
| **API server** | `kube-apiserver`: the single front door for every change to the cluster. Port **6443**. |
| **etcd** | The database holding **all** cluster state, including Secrets. Ports **2379** (clients) / **2380** (peers). |
| **kubelet** | The agent on every node that actually starts pods. Its own HTTPS API is on port **10250**. |
| **ServiceAccount (SA)** | An identity for software (a pod) rather than a person. Pods get its **token** at `/var/run/secrets/kubernetes.io/serviceaccount/token`. |
| **Token** | A JWT (signed JSON) proving "I am this ServiceAccount". |
| **RBAC** | Role-Based Access Control: Kubernetes' permission system (Roles, ClusterRoles, Bindings). |
| **Verb** | The action in an RBAC rule: `get`, `list`, `watch`, `create`, `update`, `patch`, `delete`, plus special ones (`bind`, `escalate`, `impersonate`). |
| **cluster-admin** | The built-in role that can do everything (`*` on `*`). |
| **Admission control** | Checks that run **after** RBAC says "you may create a pod" and decide "may you create **this** pod?" |
| **Webhook** | An HTTP service the API server calls to ask "allow this object?" |
| **PSS / PSA** | Pod Security **Standards** (three levels: privileged, baseline, restricted) and Pod Security **Admission** (the built-in checker that enforces them). |
| **securityContext** | The part of a pod or container spec that sets user, capabilities, seccomp, privilege settings. |
| **NetworkPolicy** | Kubernetes firewall rules between pods (by label, namespace, IP and port). |
| **CNI** | Container Network Interface: the plugin that wires pod networking (Calico, Cilium, flannel). It enforces NetworkPolicy, if it supports it. |
| **IMDS** | Instance Metadata Service at `169.254.169.254`: hands cloud credentials to the machine (Module 13). |
| **eBPF** | A way to run small safe programs inside the kernel; used by modern security monitoring. |
| **Distroless** | A base image with only the app's runtime: no shell, no package manager. |
| **SBOM** | Software Bill of Materials: the list of every package inside an image. |
| **Sandbox runtime** | gVisor (a kernel in user space) or Kata/Firecracker (tiny VMs): gives each pod its own kernel boundary. |
| **Fail open / fail closed** | When a check breaks: open = let everything through (bad), closed = deny (safe). |
| **kind** | "Kubernetes in Docker": a throwaway local cluster for practice. |

---

## 3. Topic by topic

### 3.1 A container is a process with a costume (README §1)

**One-line idea:** a container is just a process on the host, wearing a costume made of separate kernel features.

**Analogy:** an actor in costume on stage. To the audience they look like a king in a castle. Backstage, they're still the same person in the same building. Take off one piece of the costume and the illusion breaks.

**How it works.** On a Kubernetes node the chain is: `kubelet` → `containerd` → `containerd-shim` → `runc`. runc sets the process up and then **exits**. What's left is a normal process, say **PID 4242 on the host**, which thinks it is **PID 1**. Around it:

| Layer | Controls | Settings mentioned |
|---|---|---|
| **Namespaces** | What it can **see** | mnt (its own overlayfs root), pid (own process tree), net (own virtual network card, IP, routes), uts, ipc, cgroup, and optionally user and time |
| **cgroups v2** | How much it can **use** | `cpu.max`, `memory.max`, `pids.max` |
| **Capabilities** | Which root powers it has | Docker default: **14 of about 41** |
| **seccomp-bpf** | Which syscalls it may make | Default profile blocks **about 44** |
| **AppArmor / SELinux** | Extra rules, even for root | `docker-default` profile / `container_t` label |

And the catch: **without user namespaces, UID 0 (root) inside the container is UID 0 outside.**

**The software-engineer view:** treat each mechanism as a **separate authorization check** in the kernel. An escape is like an authorization bypass in an API. The attacker doesn't need to beat every check, just find **the one that was disabled** (for example by `privileged: true`) or **the one with a bug** (a kernel CVE). And because **every container shares one kernel**, one kernel bug breaks every container's boundary at once. That's why VMs, and sandboxes like gVisor and Kata, remain the stronger boundary.

> **Interview tip: "Are containers a security boundary?"**
> They're a *defense-in-depth* boundary of **configurable strength**. With default Docker settings, non-root, seccomp and no extra capabilities they stop a lot, but they share the kernel. For **hostile** multi-tenancy (running customer code), use a sandbox (gVisor, Kata, Firecracker) or separate VMs.

---

### 3.2 What a container really is (README §2)

#### Namespaces: what a process can see (§2.1)

**Idea:** each namespace gives the process a private copy of one part of the system. **Analogy:** blinkers on a horse. They limit what it sees, not what it is.

There are **8 types**:

| Namespace | Kernel flag | Isolates | What matters for escapes |
|---|---|---|---|
| **mount** | `CLONE_NEWNS` | The list of mounted filesystems and the root folder | A `hostPath` mount, or a privileged `mount /dev/sda1`, puts the host's files back in view |
| **PID** | `CLONE_NEWPID` | Process ID numbers | `hostPID: true` shows all host processes (see the note below) |
| **network** | `CLONE_NEWNET` | Network cards, routes, firewall rules, ports | `hostNetwork: true` exposes services that listen only on the node: kubelet, admin ports on 127.0.0.1, cloud metadata |
| **UTS** | `CLONE_NEWUTS` | Hostname | Mostly cosmetic |
| **IPC** | `CLONE_NEWIPC` | Shared memory and message queues | `hostIPC: true` gives access to the host's shared memory |
| **user** | `CLONE_NEWUSER` | Mapping of user IDs | **Off by default in Docker and Kubernetes.** Without it, container root = host UID 0. In Kubernetes it's `hostUsers: false` (beta; on by default since 1.33) |
| **cgroup** | `CLONE_NEWCGROUP` | The view of the cgroup tree | Hides host cgroup paths |
| **time** | `CLONE_NEWTIME` | Boot and monotonic clocks | Rarely relevant |

**Try it** (on the `lab` VM; Module 03 builds on this):
- `sudo unshare --pid --fork --mount-proc --uts --net bash` makes a "container" with no image. Inside it, `ps aux` shows only `bash` and `ps`, and `hostname evil` doesn't change the host's name.
- `ls -l /proc/$$/ns` shows the namespace ID numbers. Compare them with the host's `/proc/1/ns`: different numbers mean different namespaces.
- From the host, `sudo nsenter --target <container-host-pid> --mount --uts --ipc --net --pid -- sh` enters a running container's namespaces (an admin debugging tool).

> **Note on `hostPID`:** `hostPID` alone lets you **see** every host process and their command lines. Reading other processes' memory or `/proc/<pid>/environ` needs ptrace permission (usually `CAP_SYS_PTRACE`). **Entering** the host's namespaces with `nsenter` needs `CAP_SYS_ADMIN`, which in practice means a privileged container. That's why the README's §4.5 example and Lab 14a's payload both pair `hostPID` with `privileged: true`.

#### cgroups: how much it can use (§2.2)

**Idea:** cgroups put a ceiling on resources. **Analogy:** a prepaid phone plan, not a contract with no limit.

cgroups **v2** limit CPU (`cpu.max`), memory (`memory.max`; going over gets the process **OOM-killed**, "out of memory"), number of processes (`pids.max`, which **stops fork bombs**, programs that copy themselves endlessly) and disk I/O. In Kubernetes, a container's `resources.limits` become these cgroup settings.

**How it breaks:** with no limits, one compromised or buggy pod can starve the whole node (denial of service). **Fix:** set limits on every workload, and per namespace add a **`LimitRange`** (default and maximum per container) and a **`ResourceQuota`** (total for the namespace).

Historical note: cgroup **v1** also gave attackers an escape trick, `release_agent` (see [§3.4](#44-cap_sys_admin-and-the-cgroup-v1-release_agent-escape-44)). cgroup v2 doesn't have it.

#### Capabilities: root split into about 41 pieces (§2.3)

**Idea:** instead of "root or not", Linux splits root's powers into about 41 separate **capabilities**. **Analogy:** a master key cut into 41 keys, one per door.

Docker and containerd give a container **14 by default**:

`CHOWN DAC_OVERRIDE FOWNER FSETID KILL SETGID SETUID SETPCAP NET_BIND_SERVICE NET_RAW SYS_CHROOT MKNOD AUDIT_WRITE SETFCAP`

**Notably NOT given by default:**

| Capability | Why it's dangerous |
|---|---|
| `SYS_ADMIN` | "The new root": mounting filesystems, many namespace operations, BPF on older kernels |
| `SYS_PTRACE` | Inspect and control other processes |
| `SYS_MODULE` | Load kernel modules (code into the kernel) |
| `NET_ADMIN` | Change network config and firewall rules |
| `DAC_READ_SEARCH` | Read any file; used by the "shocker" escape |
| `SYS_RAWIO` | Raw access to devices and memory |

**Check a process:** `grep Cap /proc/self/status` shows hex bitmasks; `capsh --decode=<hex>` turns one into names.

**Best practice:** `capabilities: { drop: ["ALL"] }`, then add back only `NET_BIND_SERVICE` if the app must bind a port below 1024. Note that **`NET_RAW` is in the default set** and lets a pod forge packets for ARP and DNS spoofing on the pod network (Module 02). That's one more reason to drop ALL.

#### seccomp: which syscalls (§2.4)

**Idea:** a filter attached to the process checks every syscall number (and some arguments) and blocks dangerous ones. **Analogy:** a receptionist with a list of requests they're not allowed to pass on.

The runtime's **default profile blocks about 44 syscalls**, including:
- `kexec_load` (load a new kernel), `init_module` (load a kernel module)
- `open_by_handle_at` (used by the **"shocker"** escape)
- `keyctl`, `add_key` (kernel keyring), `bpf`, `perf_event_open`, `userfaultfd` (for unprivileged users)
- `unshare` / `clone` with namespace flags (unless the process has `CAP_SYS_ADMIN`)
- `mount`

**The big gotcha: Kubernetes does NOT apply it by default.** Pods run **`Unconfined`** (no filter) unless you set `seccompProfile: {type: RuntimeDefault}` or turn on the kubelet's **`--seccomp-default`** flag. That one line cuts off the syscalls most kernel exploits need. Example: **CVE-2022-0185** needed `unshare(CLONE_NEWUSER)`, which RuntimeDefault blocks.

#### LSMs: AppArmor and SELinux (§2.5)

**Idea:** mandatory rules that apply **even to root**. **Analogy:** building security that stops even the CEO from walking into the server room without a badge.

- **AppArmor** (Ubuntu, Debian): Docker's `docker-default` profile denies writes to `/proc/sys` and `/sys`, mounting, and similar.
- **SELinux** (RHEL, OpenShift): containers run with the type `container_t` plus **MCS labels** (like `s0:c123,c456`), a unique tag per container. Container A can't read container B's files **even as root**, because their labels differ.

**`privileged: true` disables both.**

#### overlayfs: the image filesystem (§2.6)

**Idea:** the container's filesystem is a stack of read-only image layers with one writable layer on top, merged into one view. **Analogy:** sheets of tracing paper stacked on top of each other. You see the combined picture, but each sheet still exists on its own.

From bottom to top:
1. **lowerdir 1:** the base image (contains `/etc/passwd`)
2. **lowerdir 2:** a `RUN apt` layer (a changed `/etc/passwd`)
3. **lowerdir 3:** a `COPY src` layer (`/app/server.js`)
4. **upperdir:** the writable layer, one per container (e.g. `/tmp/x`)

The container sees the **merged** view. Deleting a file that lives in a lower layer writes a **whiteout** in a higher layer: a character device `0:0` on disk, or a file named `.wh.<name>` inside the layer's tarball.

**The security lesson:** every layer is a **separate tarball in the registry**. **Deleting a file in a later layer does not remove it from the earlier layer.** It's only hidden. Lab 14c recovers an AWS key and an SSH key exactly this way.

---

### 3.3 Image security (README §3)

**One-line idea:** your image is a public-ish archive of everything you ever put in it, so keep it small, non-root, secret-free and pinned.

**Analogy:** a shipping container that anyone at the port can open. Don't pack your house keys in it, even in a box you later taped shut.

#### How it works

An image is a **manifest** that points to:
- a **config** (environment variables, user, entrypoint, and **history** of build steps), and
- an ordered list of **layer tarballs**.

Everything is **content-addressed by SHA-256** (named by the fingerprint of its content). A **tag** (`:1.4`, `:latest`) is a **mutable pointer**: someone can move it to different content. A **digest** (`@sha256:...`) is **immutable**.

#### How it breaks: five common mistakes

1. **Fat base images** (`ubuntu`, `node:latest`) ship shells, package managers, compilers and **hundreds of CVEs**. An attacker who gets code execution (RCE) gets a full toolbox.
2. **Running as root** (no `USER` line). Combined with any escape trick, container root becomes host root.
3. **Secrets in layers, `ENV` or build `ARG`s.** Readable by anyone who can pull the image.
4. **Mutable tags.** `FROM node:latest` changes under you, and a compromised upstream tag is a supply-chain attack (Module 12).
5. **Unverified remote code at build time:** `curl ... | sh`, or `ADD https://...` with no checksum.

The vulnerable example is Lab 14c's [`vulnerable/Dockerfile`](../modules/14-containers-kubernetes/labs/dockerfile-linter/vulnerable/Dockerfile): `FROM node:latest`, an `ARG NPM_TOKEN`, an `ENV DB_PASSWORD`, `COPY . /app`, writing the token into `.npmrc` and deleting it in the same step, then `rm -f /app/.env /app/deploy_key` in a **later** step, and finally `curl ... | sh`.

#### The exploit, in words

Anyone who can pull the image looks in three places:
1. **History** (`docker history --no-trunc`): any build `ARG` used by a `RUN` step is recorded with its value. The npm token shows up here.
2. **Config** (`docker inspect`, the `Env` field): every `ENV` value. The DB password shows up here.
3. **Layers** (`docker save` the image, unpack each layer tarball, look for files): the `.env` and `deploy_key` files are still inside the `COPY` layer, even though a later layer "deleted" them.

Lab 14c's `exploit/layer_forensics.py` simulates all of this and reports **6 secret findings** (they cover 4 distinct secrets: the AWS key, the SSH key, the npm token and the DB password).

#### The patched Dockerfile, in words

[`patched/Dockerfile`](../modules/14-containers-kubernetes/labs/dockerfile-linter/patched/Dockerfile):
1. `# syntax=docker/dockerfile:1.7` turns on modern BuildKit features.
2. **Build stage:** `FROM node:20.17-bookworm-slim@sha256:<digest> AS build`. A specific version, slim, **pinned by digest**.
3. `COPY package.json package-lock.json ./`: copy only what's needed, by name.
4. `RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci --omit=dev`: the npm token arrives as a **secret mount**.
5. `COPY src/ ./src/`.
6. **Final stage:** `FROM gcr.io/distroless/nodejs20-debian12:nonroot@sha256:<digest>`, distroless and pinned.
7. `COPY --from=build --chown=65532:65532 /src /app`: copy only the built files from the build stage.
8. `USER 65532:65532`: a **numeric** non-root user.
9. Plus a **default-deny `.dockerignore`**: first `*` (ignore everything), then `!package.json`, `!package-lock.json`, `!src/` (allow only those).

Build it with `docker buildx build --secret id=npmrc,src=$HOME/.npmrc -t orders-api .`

#### Why the patch works

| Change | Why it helps |
|---|---|
| **Secret mount** | The secret is a temporary in-memory file (**tmpfs**) visible to **one `RUN` step only**. It is never written to a layer or to history. |
| **Multi-stage build** | Only the **final** stage ships. Compilers, dev dependencies and npm stay behind. |
| **Distroless** | No shell, no package manager. An attacker with RCE has no `sh`, `curl` or `apt`. |
| **Numeric non-root UID** | Kubernetes' `runAsNonRoot` check can verify a number. It can't verify a name like `app` without reading `/etc/passwd`, so it rejects it. |
| **Digest pinning** | Builds are reproducible; the base can't change under you. Pair it with automated digest bumps (**Renovate** or Dependabot), or you'll pin old CVEs forever. |
| **Default-deny `.dockerignore`** | Secret files in your folder never reach the builder, including ones added in future. |

**What it doesn't cover:** secrets the app writes at runtime; secrets hard-coded in source code (scan with gitleaks or trufflehog); vulnerable packages inside the base image (scan and rebuild often); and secrets that already shipped (**rotate them**, because deleting a tag doesn't un-leak anything).

#### Scanning, SBOMs and signing

| Tool | What it does |
|---|---|
| `trivy image --scanners vuln,secret,misconfig --severity HIGH,CRITICAL --exit-code 1 <image@digest>` | Finds known CVEs, secrets and misconfigurations; fails CI on HIGH/CRITICAL |
| `grype <image@digest> --fail-on high` | Another CVE scanner |
| `syft <image@digest> -o cyclonedx-json > sbom.json` | Makes an **SBOM** (list of packages) in CycloneDX format |
| `cosign sign --yes <image@digest>` | **Keyless signing**: your CI's OIDC identity gets a short-lived certificate from **Fulcio**, and the signature is recorded in the public **Rekor** log |
| `cosign verify <image@digest> --certificate-identity-regexp '<your release workflow>' --certificate-oidc-issuer https://token.actions.githubusercontent.com` | Checks the image was signed by **your** release workflow on **your** main branch |

Then **enforce it at admission**: only signed images from your pipeline, by digest (Kyverno `verifyImages`, Sigstore policy-controller, or Ratify + Gatekeeper).

- **Scanning** finds **known CVEs**.
- **Signing** proves **provenance**: that this image is the one your CI built from your repo.

> **Pitfall: "zero CVEs" doesn't mean secure.** Scanners match **package metadata**. They miss vulnerable code copied in without a package manager, and they report CVEs in packages that are never loaded. Prioritize by **reachability and exposure** (internet-facing, privileged), not by count.

**Detect:** scan in CI (Trivy, trufflehog read every layer); scan on push in the registry (ECR enhanced scanning, Harbor, GHCR + Trivy); admission that refuses unsigned images.

---

### 3.4 Container escapes (README §4)

**One-line idea:** almost every real escape is a setting that turned off one of the kernel checks from §3.2.

**Analogy:** a prison cell where someone left the door unlocked, handed out the master key, or knocked a hole into the guard room. No clever tunnelling needed.

The pattern for each: **vulnerable setting → what the attacker does → fixed setting → why.** Lab 14b's patched webhook rejects every one of these. The exact commands are in the module README §4 and the lab SOLUTION files; here they're described in words.

#### 4.1 `privileged: true` (§4.1)

**What it switches off:** seccomp, AppArmor/SELinux, **all** capability limits; it also exposes **all host devices** (`/dev/sda`, `/dev/mem`) and makes `/sys` and `/proc/sys` writable.

**How it breaks, step by step:**
1. Inside the pod, list disks: the host's disks are visible.
2. Mount the host's disk (e.g. `/dev/sda1` or `nvme0n1p1`) into a folder.
3. `chroot` into it: now you're root on the node's filesystem.
4. Plant an SSH key for persistence, or read the **kubelet's client certificate** in `/var/lib/kubelet/pki/` to act as the node.

**Fix:** `privileged: false` (the default), **enforced** by PSA `baseline` or `restricted`. Things that genuinely need it (network plugins, storage drivers, some monitoring) go in a **dedicated, locked-down namespace** with tightly controlled RBAC.

#### 4.2 Mounted `docker.sock` / `containerd.sock` (§4.2)

**What it is:** the runtime socket (`/var/run/docker.sock`, `/run/containerd/containerd.sock`) is an **API that creates containers as root**. Access to it = **root on the host, with no kernel bug needed.**

**How it breaks:** the attacker talks to the socket and asks the daemon to start a **new** container that is privileged, shares the host's process namespace, and mounts the host's `/`. Then they `chroot` into it. (With containerd, the `ctr` tool does the same.)

**Fix:** **never** mount runtime sockets into workloads. CI that needs to build images uses **rootless BuildKit**, **Kaniko** or a remote builder.

#### 4.3 `hostPath` mounts (§4.3)

**What it is:** `hostPath` bind-mounts a folder from the node into the container.

**Each of these, if writable, is a full takeover:**
- `/` (everything)
- `/etc` (add a **cron job** that runs as root, add a user)
- `/root` (SSH keys)
- `/var/lib/kubelet` (kubelet credentials and pod data)
- `/etc/kubernetes/manifests`: write a **static pod** manifest there and the kubelet runs it, privileged, **without asking the API server**

Even **read-only** `/var/log` has been abused: a symlink placed in a pod's log folder made the kubelet follow it and read host files.

**Fix:** **no `hostPath` at all** (PSA `baseline` forbids it). Use `emptyDir`, PersistentVolumeClaims, `configMap` / `secret` / `projected` volumes, or CSI storage drivers.

#### 4.4 CAP_SYS_ADMIN and the cgroup v1 release_agent escape (§4.4)

**Mechanism:** on cgroup **v1**, when the last process in a cgroup that has `notify_on_release=1` exits, the kernel runs the program named in the `release_agent` file **as root, in the host's namespaces**. With `CAP_SYS_ADMIN`, and no AppArmor or seccomp blocking `mount`, a container can mount a cgroup hierarchy and set that file.

**How it breaks, in words:**
1. Mount a cgroup v1 hierarchy inside the container and create a child cgroup.
2. Turn on `notify_on_release` for it.
3. Work out where the container's files live **on the host** (from the overlay mount info).
4. Point `release_agent` at a script inside the container's filesystem, using that **host** path.
5. Start a short process in the child cgroup and let it exit. The **host kernel** runs the script as host root.

Published by **Felix Wilhelm (2019)**. **CVE-2022-0492** later showed the kernel didn't check `CAP_SYS_ADMIN` in the **initial** (host) user namespace, so in some setups it worked **without** the capability (by first creating a new user namespace).

**Fix (several layers):** drop ALL capabilities; keep seccomp `RuntimeDefault` (it blocks `mount` without the capability) and AppArmor; run **cgroup v2** nodes (no `release_agent` at all).

#### 4.5 hostPID with root or CAP_SYS_PTRACE (§4.5)

**What it is:** `hostPID: true` puts the pod in the **host's process namespace**, so PID 1 is the host's init (systemd).

**How it breaks:**
1. With `hostPID` plus a privileged container, use `nsenter` targeting PID 1 to enter all its namespaces (mount, UTS, IPC, net, PID). That's a root shell on the node.
2. Read `/proc/<pid>/environ` of other containers' processes: **the secrets of every container on the node**.

**Fix:** `hostPID`, `hostIPC` and `hostNetwork` all `false` (PSA `baseline` enforces this).

#### 4.6 Kernel and runtime vulnerabilities (§4.6)

Even a **perfectly configured** container shares the kernel:

| Bug | What it did |
|---|---|
| **Dirty COW** (CVE-2016-5195) and **Dirty Pipe** (CVE-2022-0847) | Write to read-only files, e.g. overwrite a setuid binary or `runc` itself |
| **CVE-2022-0185** (fsconfig heap overflow) | Reachable from an unprivileged user namespace; **blocked by seccomp `RuntimeDefault`** |
| **runc CVE-2019-5736** | A malicious container overwrote the host's `runc` binary through `/proc/self/exe` |
| **runc CVE-2024-21626 ("Leaky Vessels")** | A leaked file descriptor meant `WORKDIR /proc/self/fd/7` gave the container the **host filesystem** as its working folder, just from **running a malicious image** |

**Mitigations:**
- Patch nodes and runtimes quickly (immutable node images, auto-upgrade).
- seccomp `RuntimeDefault` everywhere.
- Run as non-root with **`allowPrivilegeEscalation: false`**, which sets the kernel's **`no_new_privs`** flag (setuid programs can't gain privileges).
- User namespaces (`hostUsers: false`) where supported.
- Sandbox untrusted code: **gVisor** (`runsc`, a kernel written in user space) or **Kata / Firecracker** (micro-VMs), chosen per pod via **`RuntimeClass`**.

> **In production:** escapes are usually **configuration, not kernel 0-days**. The typical real attacker is a compromised workload that has `privileged`, a `hostPath` or a mounted socket, or has RBAC permission to **create** such a pod. **Fix configuration first.**

**Detecting escapes:** audit logs for pods created with `privileged`, `hostPID` or sensitive `hostPath`; runtime tools (Falco/Tetragon) alerting on `mount`, `setns`/`nsenter` and `chroot` inside containers (§3.10).

---

### 3.5 Kubernetes architecture as an attack surface (README §5)

**One-line idea:** every Kubernetes component is an API holding powerful credentials; protect each one, because owning any of them usually means owning the cluster.

**Analogy:** a company where the receptionist (API server), the filing room (etcd) and every site manager (kubelet) can each sign for everything. Lock each door, not just the front one.

**The pieces and their ports:**

**Control plane:**
- **kube-apiserver :6443.** Every request goes through **authentication** (tokens, certificates, OIDC) → **authorization** (RBAC, Node authorizer, Webhook) → **admission** (mutating webhooks first, then validating webhooks, PSA, ValidatingAdmissionPolicy) → stored in **etcd**.
- **etcd :2379/2380.** **All** cluster state, including Secrets. Secrets are only **base64-encoded**, so they're plaintext unless you configure `EncryptionConfiguration`.
- **controller-manager** (holds powerful ServiceAccount tokens), **scheduler**, cloud controller.

**Each worker node:**
- **kubelet :10250**: an HTTPS API with `/pods`, `/exec`, `/run`, `/logs`, `/portForward`. Port **:10255** is the legacy **read-only** port.
- The containerd socket; kube-proxy / CNI (iptables or eBPF); the cloud metadata service at `169.254.169.254` (Module 13).
- Inside every pod: `/var/run/secrets/kubernetes.io/serviceaccount/` holds `token`, `ca.crt` and `namespace`.
- The node talks to the control plane with **node credentials**, limited by **NodeRestriction**.

| Component | Attack | Control |
|---|---|---|
| **API server** | Anonymous access (`--anonymous-auth`), RBAC bindings for `system:anonymous` / `system:unauthenticated`, endpoint exposed to the internet | Private endpoint or authorized networks; no RBAC for anonymous; OIDC for humans; audit logging |
| **etcd** | Anyone reaching **2379** with a client cert (or with no TLS) reads every Secret | mTLS between API server and etcd only; firewall; **encryption at rest** with a KMS provider |
| **kubelet** | `--anonymous-auth=true` + `--authorization-mode=AlwaysAllow` means anyone reaching port 10250 can run commands in **any pod** on that node, unauthenticated | `anonymous-auth=false`, `authorization-mode=Webhook`, read-only port `0`. Managed services do this for you |
| **ServiceAccount tokens** | Every pod gets a token by default, so RCE in a pod = API access as its SA | `automountServiceAccountToken: false` when not needed; minimal RBAC; bound projected tokens (audience + expiry + tied to the pod) |
| **Cloud metadata** | Pod → node's IMDS → the node's IAM role (Module 13) | IMDSv2 with **hop limit 1**; NetworkPolicy egress deny to `169.254.169.254`; per-pod identity (IRSA / EKS Pod Identity / GKE Workload Identity) |
| **Admission webhooks** | `failurePolicy: Ignore` + knock the webhook over = policy off; whoever can edit webhook configs can disable policy | `failurePolicy: Fail`, highly available webhooks, RBAC on `*webhookconfigurations`, prefer in-process VAP/PSA |
| **Dashboard / Tiller (legacy)** | Exposed admin UIs running with cluster-admin SAs (**Tesla's 2018 cryptojacking**: an exposed dashboard) | Don't expose them; no cluster-admin SAs for UIs |

#### ServiceAccount tokens: legacy vs bound

| | **Legacy token** | **Bound token** |
|---|---|---|
| Where it lives | A Secret of type `kubernetes.io/service-account-token` | Requested through the **TokenRequest API** and mounted as a projected volume |
| When | Auto-created up to **1.23**; can still be made by hand | Default for pods since **1.22** |
| Claims (contents) | `iss: kubernetes/serviceaccount`, `sub: system:serviceaccount:<ns>:<sa>` | `aud: ["https://kubernetes.default.svc"]`, an expiry, and the namespace, SA, **pod name and UID**, and node |
| Expiry | **None.** Never rotates | About **1 hour**; the kubelet refreshes it |
| After the pod is deleted | Still valid | **Invalid** |
| If stolen | A **permanent** credential | A **time-limited, revocable** one |

Since **1.24** legacy token Secrets aren't auto-created, and since **1.30** unused ones are cleaned up automatically (marked invalid after about a year unused, then deleted later). Find leftovers with `kubectl get secrets -A --field-selector type=kubernetes.io/service-account-token`. They're long-lived credentials to migrate away from. **Lab 14a has one.**

> **Good to know:** for backward compatibility, the API server by default issues the tokens it auto-mounts into pods with an **extended** lifetime (up to a year) and only *warns* when an old one is used (flag `--service-account-extend-token-expiration`, default on). The kubelet still swaps in a fresh token about every hour, and the token still dies when the pod is deleted. So "1 hour" is the refresh cycle, not always a hard limit.

---

### 3.6 RBAC and privilege escalation (README §6)

**One-line idea:** some Kubernetes permissions look harmless but let you **become someone more powerful**; find those edges before attackers do.

**Analogy:** an employee who isn't allowed in the vault, but is allowed to **print new badges** or **hire people who are**.

#### How it works

- RBAC is **allow-only**: there are **no deny rules**. You only add permissions.
- A **Role** (inside one namespace) or **ClusterRole** (cluster-wide) is a list of rules: `{apiGroups, resources, verbs, resourceNames}`. `resourceNames` limits a rule to specific named objects.
- A **RoleBinding** grants a role **within one namespace**. A **ClusterRoleBinding** grants it **across the whole cluster**.
- **Subjects** (who gets it): Users; Groups such as `system:authenticated` (everyone logged in), `system:serviceaccounts:<ns>` (every SA in a namespace), `system:masters` (full admin, bypasses RBAC); and ServiceAccounts.
- **`list` and `watch` on secrets return the secret values**, not just their names.

**Built-in escalation prevention:** the API server won't let you create or update a Role or binding that grants permissions **you don't already have**, **unless** you hold:
- the **`escalate`** verb on roles (lets you write any rule into a role), or
- the **`bind`** verb on the role you're binding (lets you bind it even if you don't hold its permissions).

#### How it breaks: the dangerous permissions

| Permission | Why it equals more power |
|---|---|
| **`create pods`** (or create/patch Deployments, DaemonSets, Jobs, CronJobs, StatefulSets, ReplicaSets) | You can run a pod as **any SA in the namespace** (set `serviceAccountName`; there is no "use this SA" check). If admission allows it, the pod can be privileged with hostPath, so **node root**. And `nodeName` lets you pick the node, even a control-plane node |
| **`get/list/watch secrets`** | Read every secret value, including legacy SA tokens, so you become those SAs |
| **`create serviceaccounts/token`** | Mint a fresh token for **any SA** in the namespace |
| **`create pods/exec`, `pods/attach`, `pods/ephemeralcontainers`** | Run commands inside existing pods and read their mounted tokens |
| **`bind`** on (cluster)roles + create bindings | Bind `cluster-admin` to yourself |
| **`escalate`** + update roles | Add `*` to a role you already hold |
| **`impersonate`** users / groups / SAs | Act as anyone, e.g. as group `system:masters` (full admin) |
| **`nodes/proxy`** | Talk to **every kubelet's API** through the API server (`/exec`, `/run`). This **bypasses admission** and leaves thin audit trails |
| **`update/patch nodes`, `nodes/status`** | Change taints and labels to attract sensitive pods to a node you control |
| **`approve` CSRs + `signers`** | Issue client certificates, with some signers even for `system:masters` |
| **create/patch `validatingwebhookconfigurations` / `mutatingwebhookconfigurations`** | Switch off policy, or change every pod to inject a malicious sidecar |
| **`*` on `*`** | That **is** cluster-admin |

#### The vulnerable cluster (Lab 14a)

From [`vulnerable/cluster.yaml`](../modules/14-containers-kubernetes/labs/rbac-escalation-analyzer/vulnerable/cluster.yaml):
- Namespace `web` has **no Pod Security labels** (line 8), so it allows privileged pods.
- SA `web/frontend` (the internet-facing app) keeps its token mounted (the default).
- Its Role `frontend-self-manage` grants in `web`: pods `get/list/watch/create/delete` (line 29), secrets `get/list` (line 32) and deployments `get/patch` (line 35).
- SA `web/deploy-bot` has a **legacy token Secret** `deploy-bot-token` in `web` (lines 58–65).
- deploy-bot's ClusterRole `deployer` (lines 67–80) grants `*` on everything in the core and `apps` groups, `create/update` on `clusterrolebindings` and `rolebindings`, and **`bind` on `clusterroles`**. It's bound cluster-wide.

(The README shows an abbreviated version without the deployments rule and the `*` rule.)

#### The attack, in words

Starting from RCE in the frontend pod:
1. Read the pod's token from `/var/run/secrets/kubernetes.io/serviceaccount/token`.
2. Ask the API server what it can do (`kubectl auth can-i --list -n web`).
3. **Path 1, to NODE:** create a new pod in `web` that is privileged and uses the host's PID namespace, then enter PID 1's namespaces. You're root on a node.
4. **Path 2, to CLUSTER-ADMIN:** read deploy-bot's legacy token (from the secret, or by running a pod as deploy-bot), then use deploy-bot's `bind` permission to create a ClusterRoleBinding giving deploy-bot `cluster-admin`.

#### The patch

From [`patched/cluster.yaml`](../modules/14-containers-kubernetes/labs/rbac-escalation-analyzer/patched/cluster.yaml):
- Namespace `web` gets `pod-security.kubernetes.io/enforce: restricted` and `enforce-version: latest` (plus `warn` and `audit` at restricted).
- frontend's Role becomes `frontend-read-config`: only `get/watch` on `configmaps` with `resourceNames: ["frontend-config"]`.
- deploy-bot moves to namespace `ci`, has **no token Secret**, and gets a **namespaced** Role in `web` for deployments, configmaps and services only.

#### Why the patch works

- The frontend identity has **no edges left**: no pods, no secrets, no RBAC verbs.
- PSA `restricted` removes the "create pods → NODE" edge for **anyone** who can create pods in `web`. So the **next** RBAC mistake only gives "run code as another low-privilege SA", not node takeover.
- The legacy token is gone, and the deployer can't touch RBAC.

#### Detect it in production

Turn on **Kubernetes audit logs**, with a policy at `RequestResponse` level (records the full request and response) for pods, bindings, secrets and webhook configs. Alert on:
- `create clusterrolebindings` where `roleRef.name=cluster-admin`
- `create pods` with `privileged`, `hostPID`, or a `hostPath` of `/`, `/etc`, `/var/run/*.sock`
- `get/list secrets` by ServiceAccounts that never did it before
- `pods/exec` by humans in production namespaces
- `create serviceaccounts/token` for SAs other than the caller
- **any** `impersonate`

**Posture tools:** `kubectl who-can`, `rbac-tool`, KubiScan, `rbac-police`. **Real time:** Falco's Kubernetes audit plugin.

---

### 3.7 Pod Security Standards and admission control (README §7)

**One-line idea:** RBAC decides **whether** you may create a pod; admission decides **what that pod may contain**. Without admission, "can create a pod" means "can be node root".

**Analogy:** RBAC is the ticket that gets you into the stadium. Admission is the bag check at the gate.

#### Pod Security Standards (PSS) and Pod Security Admission (PSA)

**PodSecurityPolicy was removed in Kubernetes 1.25.** Its replacement is three **standards**, enforced by the built-in **PSA** controller through **namespace labels**:

| Level | Intent | Key restrictions |
|---|---|---|
| **`privileged`** | Unrestricted, for system namespaces | None |
| **`baseline`** | Block known escalations with minimal friction | No privileged; no host namespaces (`hostPID/hostIPC/hostNetwork`); no `hostPath`; no `hostPort`; may only **add** capabilities from a short default-like list; no unsafe sysctls; AppArmor/SELinux not loosened; `/proc` mount must be `Default` |
| **`restricted`** | Hardened best practice | Everything in baseline, **plus** `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]` (only `NET_BIND_SERVICE` may be added back), `seccompProfile` of `RuntimeDefault` or `Localhost`, and only safe volume types |

> **Precision note:** baseline forbids **adding** any capability outside a list of 13 (`AUDIT_WRITE CHOWN DAC_OVERRIDE FOWNER FSETID KILL MKNOD NET_BIND_SERVICE SETFCAP SETGID SETPCAP SETUID SYS_CHROOT`). That's the Docker default **minus `NET_RAW`**. Baseline doesn't make you *drop* anything, so a baseline pod still has the runtime's default `NET_RAW`. Only `restricted` forces `drop: [ALL]`.

**Each namespace has three label modes**, and each can be set to a level:
- **`enforce`**: reject pods that break the level
- **`warn`**: allow them, but show the user a warning
- **`audit`**: allow them, but write an annotation in the audit log

**Commands:**
- `kubectl label ns web pod-security.kubernetes.io/enforce=restricted pod-security.kubernetes.io/warn=restricted pod-security.kubernetes.io/audit=restricted` labels a namespace.
- `kubectl label --dry-run=server --overwrite ns --all pod-security.kubernetes.io/enforce=baseline` shows **what would break** across the whole cluster, without changing anything.
- Pin `enforce-version` (e.g. `v1.30`) for predictability, or use `latest` on purpose.

**Gotcha:** PSA checks **Pods only**. A Deployment that breaks the rules is accepted with just a `warn`/`audit` message, and its pods then fail quietly; the failures show up as **ReplicaSet events**. Roll out `audit` + `warn` first, fix, then `enforce`.

#### Custom admission: when PSA isn't enough

Use a policy engine for rules PSS doesn't cover:
- only allowed registries; only **signed** images
- required labels; no `:latest`
- `automountServiceAccountToken: false` by default
- unique ingress hostnames
- blocking `nodeName` (picking a node by hand)

**How hand-written admission fails** (Lab 14b's vulnerable webhook):
1. It loops over `containers` only. **`initContainers` and `ephemeralContainers` are ignored.**
2. It rejects root only if the **container** says `runAsUser: 0`. The **pod-level** setting, and an image that defaults to root, both get through.
3. It rejects `hostPath` only if the path is **exactly `/`**. `/etc`, `//` and `docker.sock` pass.
4. On any error it says **allowed** (`except: allowed = True`): it **fails open**.
5. It exempts `kube-system` **in the code**.

**The patched version:**
- checks `containers + initContainers + ephemeralContainers`
- computes the **effective** `runAsNonRoot` (container value overrides pod value) and denies unless it's `true`
- denies **any** `hostPath`
- on error: **deny** (fail closed)
- is registered with **`failurePolicy: Fail`**, exemptions **only via `namespaceSelector`**, and `pods/ephemeralcontainers` included in the rules

**The policy engines compared:**

| Engine | Language | Where it runs | Strengths |
|---|---|---|---|
| **PSA** | Built-in levels | Inside the API server | Zero operations; covers the escape fields |
| **ValidatingAdmissionPolicy** (GA in **1.30**) | CEL (a small expression language) | Inside the API server | No webhook that can go down; good for simple field rules |
| **Kyverno** | YAML patterns, CEL | Webhook | Readable; can **mutate** and **generate** objects, `verifyImages`, background scans of existing objects |
| **OPA Gatekeeper** | Rego | Webhook | Powerful; Rego shared with other OPA uses; audits existing objects |

> **Pitfall: admission only sees what passes through the API server.** **Static pods** (manifest files in `/etc/kubernetes/manifests` on a node) and containers started **directly on the runtime** bypass it. That's why write access to those folders via `hostPath` is game over.

**Detect:** audit-log events with the annotation `pod-security.kubernetes.io/audit-violations` (from PSA `audit` mode); any change to webhook configurations or `validatingadmissionpolicies` made outside your GitOps controller; Falco rules like `Launch Privileged Container`, `Mount Sensitive Host Path`, `Create HostNetwork Pod`.

---

### 3.8 NetworkPolicy (README §8)

**One-line idea:** by default every pod can talk to every pod; NetworkPolicy turns that into "only the connections you list".

**Analogy:** an open-plan office versus one where each door has an access list.

#### How it works

- **Default: every pod can reach every pod** in the cluster, and anything the node can reach, **including cloud metadata**.
- A `NetworkPolicy` **selects pods** (by label). As soon as a pod is selected for a **direction** (`Ingress` = incoming, `Egress` = outgoing), only traffic explicitly allowed in that direction is permitted.
- Enforcement is done by the **CNI** (Calico, Cilium, etc.). With a CNI that **doesn't support it** (e.g. plain **flannel**), policies are **silently ignored**.

**Vulnerable: no policies.** A compromised frontend pod can reach Redis in another namespace, the Kubernetes API, and `169.254.169.254`.

#### The patched setup, in three policies (namespace `web`)

1. **`default-deny`**: `podSelector: {}` (all pods) with `policyTypes: [Ingress, Egress]` and no allow rules. Everything is blocked.
2. **`allow-dns`**: all pods may send to pods labelled `k8s-app: kube-dns` in namespace `kube-system`, on **UDP 53 and TCP 53**. (Without this, nothing can look up names.)
3. **`frontend`**: for pods labelled `app: frontend`:
   - **Ingress** only from namespace `ingress-nginx`, on port **8080**
   - **Egress** only to pods labelled `app: api` in namespace `api`, on port **8443**

Namespaces are matched with the automatic label `kubernetes.io/metadata.name`.

If you **must** allow internet egress, allow `0.0.0.0/0` with an `ipBlock` that has `except: [169.254.169.254/32, 10.0.0.0/8, ...]`, so metadata and internal ranges stay blocked.

#### Why it works, and what it doesn't cover

- **It limits lateral movement and exfiltration paths.**
- It's **L3/L4 only** (IP addresses and ports), not identity.
- **Pods with `hostNetwork: true` bypass it.**
- It's additive: the core API has no deny rules (Calico, Cilium and `AdminNetworkPolicy` add them).
- DNS-based exfiltration needs DNS egress controls.
- For identity-aware rules, use Cilium/Calico **L7** policies or a **service mesh** (mTLS + AuthorizationPolicy, Module 15). For "only `api.stripe.com`", use **FQDN** (domain-name) egress policies.

**Detect / test:** after applying, try to `curl` blocked destinations from a pod. Keep a deny-all "canary" test so you notice if your CNI isn't enforcing.

---

### 3.9 Secrets (README §9)

**One-line idea:** a Kubernetes Secret is just base64 text in a database; treat it as plaintext and protect it with encryption, narrow access and an external store.

**Analogy:** a sealed envelope with "SECRET" written on it. The word doesn't make it a safe.

#### How it works and how it breaks

1. **A Secret is base64, not encrypted.** Without `EncryptionConfiguration`, etcd stores it **in plaintext**, and so do **etcd backups**.
2. RBAC `get` on **one secret by name** is fine. **`list`/`watch` on secrets returns all values** in the namespace.
3. Secrets as **environment variables** leak into crash dumps, `/proc/<pid>/environ`, child processes and error trackers. **Files** (volumes) can be rotated in place and leak less.
4. **Anyone who can create pods in a namespace can mount any secret in that namespace.** RBAC on secrets alone isn't the boundary; **the namespace is**.

#### Patched practices

- **Encryption at rest:** start `kube-apiserver` with `--encryption-provider-config` pointing to an `EncryptionConfiguration` for `secrets` with:
  - a **`kms`** provider (`apiVersion: v2`, a name like `aws-kms`, and the KMS plugin's Unix socket). This is **envelope encryption**: a data key encrypts the secrets, and the cloud KMS encrypts the data key (Module 13 §7).
  - then an **`identity: {}`** provider, which means "plaintext". It's listed second so old, not-yet-encrypted secrets can still be read during migration.
- **External stores:** Vault, AWS Secrets Manager or GCP Secret Manager, synced by the **External Secrets Operator** or mounted by the **Secrets Store CSI driver**, with **per-pod workload identity** (IRSA / EKS Pod Identity, GKE Workload Identity, Azure Workload Identity). Better still: **dynamic, short-lived credentials** (Module 15).
- `automountServiceAccountToken: false` on SAs that don't call the API.
- **Audit** `get/list/watch` on secrets, and alert on any human or new SA reading production secrets.

**What it doesn't cover:** encryption at rest doesn't stop **authorized** API reads; anyone with `list secrets` or `create pods` in the namespace still gets them.

---

### 3.10 Runtime security: Falco, eBPF, Tetragon (README §10)

**One-line idea:** prevention reduces what *can* happen; runtime security watches what *does* happen, at the syscall level.

**Analogy:** locks on the doors (prevention) versus a security camera with an alarm (detection). Tetragon is a camera that can also slam the door.

#### How it works

It flags behavior that should **never** happen in a container:
- a **shell** started by a web server
- a write below `/etc`
- a connection to the **metadata IP** `169.254.169.254`
- `nsenter` or `mount`
- an unexpected process reading `/var/run/secrets/.../token`

**Two tools:**
- **Falco:** container syscalls → kernel → an **eBPF probe** (or kernel module) → Falco's rule engine → **alert** (stdout, gRPC, or **Falcosidekick** → Slack/SIEM). It **detects**.
- **Tetragon** (from Cilium): eBPF **kprobes** and **LSM hooks** → a **TracingPolicy** → an event, or an **in-kernel `SIGKILL`** / return-value override. It can **enforce**.

#### Falco rules from the README (detect)

1. **"Shell spawned by web server in container":** a new process named `bash`, `sh`, `ash`, `dash` or `zsh`, inside a container, whose **parent** is `node`, `java`, `python3`, `gunicorn`, `php-fpm` or `nginx`. Output includes user, command line, parent, pod, namespace and image. Priority `WARNING`; tagged MITRE ATT&CK **T1059** (command execution). It probably means RCE.
2. **"Contact cloud metadata from container":** an outbound connection from a container to `169.254.169.254`, except from expected processes (`aws-node`, `kube2iam`). Priority `NOTICE`.

#### Tetragon policy from the README (enforce)

`no-nsenter-or-mount-in-web`: hook the **`sys_setns`** syscall (what `nsenter` uses) and, for processes **not** in the host's PID namespace, **`Sigkill`** them.

Enforcing in the kernel **closes the race** between "detect" and "respond". But test carefully: **a wrong selector kills legitimate processes**.

#### Detection engineering notes

- **Tune by workload.** With **distroless** images, "a shell was spawned" becomes a **near-zero false-positive** signal, because there is no shell normally.
- Treat runtime alerts as **incident triggers** (Module 17): snapshot the pod (`kubectl debug`, container checkpoint), **cordon** the node (stop new pods landing there), and **preserve the audit logs**.

**What it doesn't cover:** attacks that look like normal behavior.

---

### 3.11 Multi-tenancy (README §11)

**One-line idea:** namespaces separate *trusted* teams; *untrusted* tenants need separate kernels.

**Analogy:** flatmates with their own rooms (soft) versus separate houses (hard).

| **Soft multi-tenancy** (trusted teams) | **Hard multi-tenancy** (untrusted code or customers) |
|---|---|
| A namespace per team + RBAC + ResourceQuota/LimitRange | A cluster (or node pool) per tenant |
| PSA `restricted` + a policy engine | Sandboxed runtimes: gVisor / Kata via `RuntimeClass` |
| NetworkPolicy default-deny | Dedicated nodes via **taints/tolerations** + affinity |
| Per-namespace workload identity | Virtual control planes (**vcluster**) or separate clusters |
| Shared nodes, **shared kernel** | **Separate kernels** (VM boundary) |

**What tenants share and collide on:** **cluster-scoped** resources: CRDs, webhooks, ClusterRoles, nodes, PersistentVolumes, `IngressClass`.

**The key danger:** any tenant with `create pods` + weak admission = node root = access to **every tenant's pods on that node**.

The kubelet's **NodeRestriction** admission plugin limits what a compromised node can **change** (only its own Node object and pods bound to it). But it **doesn't stop it reading the secrets of pods scheduled on it**.

---

### 3.12 Cluster hardening checklist (README §12)

**One-line idea:** a short list you can tick off, grouped by layer.

**Control plane**
- API endpoint **private or IP-restricted**; anonymous auth off, or no bindings for `system:anonymous` / `system:unauthenticated`.
- Humans log in via **OIDC/SSO with groups**; no shared admin kubeconfigs; `system:masters` certificates **never** issued to humans.
- **Audit logging** on, with a policy that captures RBAC, secrets, exec and pods (`RequestResponse` for sensitive resources), **shipped off-cluster**.
- **etcd:** TLS + client-certificate auth, not reachable from nodes or pods; **encryption at rest with KMS v2**; encrypted backups.
- **Admission:** PSA `restricted` (`baseline` at minimum) everywhere except vetted system namespaces; a policy engine for image provenance and registries; `failurePolicy: Fail`.

**Nodes**
- kubelet: `anonymous-auth=false`, `authorization-mode=Webhook`, `read-only-port=0`, `protectKernelDefaults`, `--seccomp-default`.
- A minimal, **immutable** OS (Bottlerocket, Flatcar, COS, Talos), auto-patched; **cgroup v2**.
- **IMDSv2 with hop limit 1** (or metadata blocked), plus per-pod cloud identity.
- No SSH or bastion hosts; break-glass access via SSM or IAP, audited.

**Workloads**
- Non-root, `allowPrivilegeEscalation: false`, drop ALL capabilities, `readOnlyRootFilesystem`, seccomp `RuntimeDefault`.
- No `hostPath`, host namespaces, `hostPort` or runtime sockets.
- `automountServiceAccountToken: false` unless needed; **one SA per workload**; minimal RBAC; no legacy token Secrets.
- Resource requests and limits; PodDisruptionBudgets for availability.
- Signed, digest-pinned images from approved registries; CI scanning with **fix deadlines (SLAs)**.

**Network and secrets**
- Default-deny NetworkPolicy per namespace; egress controls including metadata IPs; mTLS between services.
- External secret store with short-lived credentials; secrets as **volumes, not env vars**.

**Detection and response**
- Runtime detection (Falco/Tetragon/vendor) + audit-log detections (privileged pod, cluster-admin binding, exec, secret reads).
- Regular posture scans: **`kube-bench`** (CIS Benchmark), **`kubeaudit`**, **`trivy k8s`**, RBAC analysis (Lab 14a), **`kube-hunter`** run from inside a pod.
- An incident runbook for "compromised pod" and "compromised node": isolate with NetworkPolicy, cordon/drain, snapshot, rotate SA tokens and secrets.

---

### 3.13 Putting it together: the attack chain (README §13)

**One-line idea:** draw the attack as steps; each preventive control removes one step, and each step has a signal you can detect.

A realistic chain against the Lab 14a cluster:

| # | Attacker step | Control that breaks it | Signal that detects it |
|---|---|---|---|
| 1 | RCE in frontend (e.g. deserialization, Module 07) | Input validation, patched dependencies (M07, M12) | WAF / app logs; Falco "shell in container" |
| 2 | Read the SA token from the pod's filesystem | `automountServiceAccountToken: false` | Falco: an unexpected process reads `.../serviceaccount/token` |
| 3 | `kubectl auth can-i --list` | (nothing stops asking) | Audit: a `SelfSubjectRulesReview` from a pod's SA |
| 4 | Create a privileged hostPath pod | RBAC (no `create pods`) + PSA `restricted` | Audit: create pods with privileged/hostPath; admission denial events |
| 5 | `nsenter` / `chroot` into the node | seccomp, no capabilities, non-root, PSA | Falco/Tetragon: `setns` / `mount` in a container |
| 6 | Steal kubelet credentials; read every pod's secrets on that node | NodeRestriction (limits writes); separate nodes for sensitive workloads | Audit: the kubelet identity doing unusual reads |
| 7 | Node IMDS → node IAM role (M13) | IMDSv2 hop limit 1; NetworkPolicy egress | GuardDuty `InstanceCredentialExfiltration` |
| 8 | Legacy token → bind cluster-admin | No legacy tokens; no `bind` for bots | Audit: create clusterrolebinding to cluster-admin |
| 9 | Persistence: a DaemonSet, a mutating webhook, a static pod | Admission on DaemonSets; RBAC on webhook configs; immutable nodes | Audit: new DaemonSet in kube-system, webhook config changes; file integrity monitoring |
| 10 | Exfiltrate secrets / pivot to the cloud | Egress policy, KMS-encrypted secrets, least-privilege workload identity | VPC flow logs, DNS logs, cloud audit logs |

**Two lessons:**
- **Each preventive control removes an edge from the graph.** You don't need all of them to stop *this* chain, but every one you skip is an edge the **next** chain can use. Lab 14a's analyzer is how you check which edges are still there.
- **Detection is cheapest where behavior is most abnormal.** "A web server spawned a shell" (step 1) and "a workload SA created a privileged pod" (step 4) are **high-signal, low-noise**. "Someone read a secret" is noisy unless you narrow it.

#### Enforcing image provenance at admission (supply-chain tie-in)

The README's Kyverno `ClusterPolicy` `verify-acme-images` (`validationFailureAction: Enforce`, `webhookTimeoutSeconds: 15`) has two rules for every Pod:
1. **`only-signed-acme-images-by-digest`**: for images matching `ghcr.io/acme/*`, verify a **keyless** signature whose issuer is `https://token.actions.githubusercontent.com` and whose subject is the `release.yml` workflow on `refs/heads/main`, checked against the Rekor log. It sets **`mutateDigest: true`** and `verifyDigest: true`.
2. **`no-other-registries`**: every container and init container image must match `ghcr.io/acme/*`.

**Why `mutateDigest` matters:** verifying `api:1.4` and then letting the kubelet pull `api:1.4` again is a **TOCTOU race** (time-of-check to time-of-use): the tag can move between the check and the pull. Rewriting the pod spec to the **verified digest** closes it.

#### Threat model at a glance (STRIDE, Module 01)

| STRIDE | Kubernetes example | Main controls |
|---|---|---|
| **S**poofing | Stolen SA token or kubeconfig used from outside; forged service identity | Bound tokens, OIDC for humans, mTLS identities (M15), API endpoint restrictions |
| **T**ampering | Mutating webhook injecting a malicious sidecar; image tag swapped | RBAC on webhook configs, signed images + digest pinning, GitOps drift detection |
| **R**epudiation | `kubectl exec` with a shared admin kubeconfig ("who did it?") | Per-user OIDC identities, audit logs off-cluster, SourceIdentity-style attribution |
| **I**nformation disclosure | `list secrets`, etcd backups, env-var secrets in crash dumps | Narrow RBAC, encryption at rest, external secret stores, file mounts |
| **D**enial of service | Pods without limits; webhook outage with `failurePolicy: Fail`; fork bombs | Requests/limits, quotas, `pids.max`, HA webhooks, API Priority and Fairness |
| **E**levation of privilege | create pods → privileged/hostPath; `bind`/`escalate`; kernel CVEs | PSA restricted, RBAC analysis, seccomp, patching, sandboxes |

Note the DoS row: `failurePolicy: Fail` is the **secure** choice, but it means a dead webhook blocks pod creation. That's why webhooks must be **highly available**, or replaced by in-process PSA/VAP.

---

## 4. Labs, with full answers

All three labs are **simulations that need only Python 3** (no Docker, no cluster). They bind only to `127.0.0.1`. Each `test.sh` checks that the exploit **succeeds against `vulnerable/` and fails against `patched/`**.

Run each one from its own folder: `bash test.sh`, or all three with `bash scripts/test-labs.sh 14` from the repo root (this works on a Mac too).

**Results while writing this sheet** (macOS, Python 3.15): **all three PASS**. Lab 14a's `test.sh` created its `.venv` and installed PyYAML from PyPI because PyYAML wasn't installed (it needs network once).

### Lab 14a: RBAC escalation analyzer

[LAB.md](../modules/14-containers-kubernetes/labs/rbac-escalation-analyzer/LAB.md) · [SOLUTION.md](../modules/14-containers-kubernetes/labs/rbac-escalation-analyzer/SOLUTION.md) · [exploit/](../modules/14-containers-kubernetes/labs/rbac-escalation-analyzer/exploit/) · ★★★ · 2–3 h · folder `modules/14-containers-kubernetes/labs/rbac-escalation-analyzer`

**Goal:** you have RCE in the internet-facing `frontend` pod and its SA token. Model the cluster as a graph of "identity X can become identity Y", find the paths to **NODE** (root on a worker) and **CLUSTER-ADMIN**, and prove the patch removes every path while the app still works.

**The bug** (`vulnerable/cluster.yaml`):
- Line 8: namespace `web` has `labels: {}`, so no PSA, so privileged pods are allowed.
- Line 19: SA `frontend` has no `automountServiceAccountToken: false`, so its token is in the pod.
- Lines 21–35: Role `frontend-self-manage` grants **create pods** (line 29), **get/list secrets** (line 32), **patch deployments** (line 35).
- Lines 58–65: a **legacy** never-expiring token Secret `deploy-bot-token` for SA `deploy-bot`, in `web`.
- Lines 67–80: ClusterRole `deployer` for deploy-bot: `*` on all core and `apps` resources, create/update bindings, and **`bind` on clusterroles** (line 80).

**How the analyzer works** (`analyzer/k8s_privesc.py`):
- **Nodes** of the graph are identities (`sa:<ns>/<name>`, users, groups) plus two goals, `NODE` and `CLUSTER-ADMIN`.
- **Edges** come from RBAC rules: workload creation (create pods, or create/patch/update any controller) → every SA in the namespace, **plus NODE if the namespace's PSA level is `privileged` or unset**; secrets read → SAs with legacy token Secrets; `serviceaccounts/token` → any SA; `pods/exec` → SAs of running pods; `impersonate`; `bind` + create clusterrolebindings → admin; `escalate` + update clusterroles → admin; `nodes/proxy` → NODE; `*` on `*` → admin.
- **Starting points:** workloads labelled `security.lab/internet-facing: "true"` (a **string**) whose token is mounted.
- It runs a **breadth-first search** (BFS) from each starting point, so it reports the **shortest** path to each goal, not every path. Exit code 1 if any path exists.
- A small RBAC evaluator (`can()`) handles RoleBinding scope (one namespace) vs ClusterRoleBinding (all), `*` wildcards and `resourceNames`. A missing PSA label counts as `privileged`, which is exactly Kubernetes' default.

**The attack, step by step (in words):**
1. List frontend's permissions by hand: in `web` only, pods `get list watch create delete`, secrets `get list`, deployments `get patch`.
2. Mark which are edges. `create pods` is an edge twice (→ any SA in `web`, and → NODE because no PSA). `get secrets` → deploy-bot via its legacy token. `patch deployments` = same power as create pods (rewrite the pod template). Reading or deleting pods is disruptive but doesn't change identity.
3. Follow deploy-bot: `bind` + `create clusterrolebindings` → CLUSTER-ADMIN. Its `resources: ["*"]` in the core group also covers the `nodes/proxy` subresource → NODE.
4. Run the analyzer. Real output (run while writing this sheet):
```
entry points: ['sa:web/frontend']

[!] sa:web/frontend ==> NODE
    0. RCE in Deployment/frontend -> token at /var/run/secrets/kubernetes.io/serviceaccount/token
    1. sa:web/frontend --[create pods in web; namespace PSA enforce='privileged' -> pod with privileged:true, hostPID, hostPath '/' -> chroot /host]--> NODE

[!] sa:web/frontend ==> CLUSTER-ADMIN
    0. RCE in Deployment/frontend -> token at /var/run/secrets/kubernetes.io/serviceaccount/token
    1. sa:web/frontend --[create pods in web with serviceAccountName=deploy-bot and read its token]--> sa:web/deploy-bot
    2. sa:web/deploy-bot --[create clusterrolebinding to cluster-admin (has 'bind' on clusterroles)]--> CLUSTER-ADMIN
```
5. `exploit/escalate.py` (the attacker's view) runs the same search and, for each path, prints the concrete next move: for NODE, a pod spec that is privileged with `hostPID`, `hostNetwork` and a `hostPath: /` mount and enters PID 1's namespaces to read the kubelet's config; for CLUSTER-ADMIN, one `kubectl create clusterrolebinding` using deploy-bot's stolen token. It ends with `EXPLOIT SUCCEEDED`. (The payload itself is in [SOLUTION.md](../modules/14-containers-kubernetes/labs/rbac-escalation-analyzer/SOLUTION.md) Step 4.)
6. **Remove the `pods` rule: is there still a path?** Yes, two. The analyzer now uses **`patch deployments`** (patch the frontend Deployment's template to be privileged, or to run as deploy-bot). Remove `deployments` too and it falls back to **`get secrets` → legacy `deploy-bot-token` → deploy-bot**, and then deploy-bot → NODE through `nodes/proxy`. **Each of frontend's three rules is enough on its own. Removing one verb rarely closes a path.**

**The fix** (`patched/cluster.yaml`), and the edge each change removes:

| Change | Edge removed | Why |
|---|---|---|
| PSA `restricted` on `web` (and `ci`) | create pods → NODE, **for anyone** | Admission rejects privileged, hostPath, hostPID and root pods |
| frontend: only `get/watch` on ConfigMap `frontend-config` (by `resourceNames`) | frontend → any SA, → deploy-bot | No pods, deployments or secrets. It never needed them; restarts belong to CI |
| Delete the legacy token Secret | secrets → deploy-bot | CI gets short-lived tokens (OIDC federation / TokenRequest, Module 15) |
| deploy-bot moved to namespace `ci` | "any SA in web" no longer includes deploy-bot | Someone who can create pods in `web` can't run as an SA in `ci` |
| deploy-bot's Role is namespaced to `web`: deployments `get/list/patch/update`, configmaps/services `get/list/create/update/patch` | deploy-bot → CLUSTER-ADMIN, → NODE | No RBAC verbs, no secrets, no `nodes/proxy` |
| `automountServiceAccountToken: false` on deploy-bot | (defense in depth) | No pod accidentally carries its token |
| Hardened Deployment: `runAsNonRoot`, `runAsUser: 10001`, seccomp `RuntimeDefault`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem`, drop ALL, digest-pinned image | (keeps the app working) | Satisfies `restricted`, so it still deploys under the new PSA level |

After the patch (real output):
```
entry points: ['sa:web/frontend']
no escalation path to NODE or CLUSTER-ADMIN from internet-facing workloads
```
and the exploit prints `[-] the stolen token leads nowhere interesting` / `EXPLOIT FAILED`. Frontend is still an entry point (its token is still mounted to read the ConfigMap), but it leads nowhere.

**Residual risk:** deploy-bot can still `patch deployments` in `web`, so it can run any image as any SA in `web`. With PSA `restricted` that's not node takeover, but it **is** code execution as `web/frontend`. Acceptable only because CI **is** the deploy boundary anyway.

**Not covered:** kernel/runtime CVEs from a restricted pod; node credentials via cloud metadata (block `169.254.169.254`); over-privileged DaemonSets (CNI, logging, monitoring) already on every node; edges the analyzer doesn't model (ephemeral containers, `aggregationRule` roles, CSR approval, webhook config changes, most `Group` subjects).

**Extending the analyzer (step 5 of the lab):** SOLUTION.md adds a **`patch pods/ephemeralcontainers`** edge (what `kubectl debug` uses): an ephemeral container runs inside an existing pod and can read its token. The original analyzer misses it (a false negative) even in a namespace with PSA `restricted`, because **RBAC edges don't care about admission**. The extension works by replacing the module's `edges` function before calling `main()`.

**Detection:** audit-log rules (Sigma-style) for: create pods with `privileged: true`; `hostPath` of `/`, `/etc`, `/var/run/docker.sock` or `/run/containerd/containerd.sock`; create clusterrolebindings to `cluster-admin`; a `system:serviceaccount:*` user suddenly creating pods. Tools on a real `kind` cluster: `kubectl auth can-i --list --as=system:serviceaccount:web:frontend -n web`, `kubectl who-can`, `kubectl rbac-tool analysis`, `kubeaudit all`, `kube-hunter --pod`. `kubeaudit autofix -f vulnerable/cluster.yaml` rewrites manifests with secure defaults.

**What test.sh checks:** makes sure PyYAML is importable (creating `.venv` if not); runs `exploit/escalate.py vulnerable` (must exit 0 = success); checks the analyzer's output on `vulnerable` contains **both** `NODE` and `CLUSTER-ADMIN`; runs `exploit/escalate.py patched` (must fail). Result here: **PASS**.

**Common mistakes:** patching RBAC but leaving the namespace without PSA (a NODE path remains for any identity that can create workloads); leaving the legacy token Secret; removing `patch deployments` from the **bot** instead of from frontend; writing `internet-facing: true` without quotes (must be the string `"true"`); missing `---` between YAML documents.

### Lab 14b: Admission webhook

[LAB.md](../modules/14-containers-kubernetes/labs/admission-webhook/LAB.md) · [SOLUTION.md](../modules/14-containers-kubernetes/labs/admission-webhook/SOLUTION.md) · [exploit/](../modules/14-containers-kubernetes/labs/admission-webhook/exploit/) · ★★★ · 2 h · folder `modules/14-containers-kubernetes/labs/admission-webhook`

**Goal:** a hand-rolled validating admission webhook (meant to block privileged, `hostPath` and root) has **five bugs** and ignores several escape-relevant fields. Send it **13** malicious pods (all admitted), then fix it so all 13 are rejected **and** a properly hardened pod is still admitted. An optional strict mode adds a **14th** pod for user namespaces.

**How admission is called:** `kubectl apply` → API server → authentication → authorization (RBAC) → **mutating** admission → schema validation → **validating** admission (your webhook) → etcd. The API server POSTs an **`AdmissionReview`** JSON (`request`: uid, kind, namespace, operation, the Pod object, userInfo) to `/validate`; the webhook replies with the same `uid` and `allowed: true/false` plus a message. The lab webhook listens on `127.0.0.1:20141` over plain HTTP (real webhooks must use HTTPS).

**The five bugs** (`vulnerable/webhook.py`):

| # | Line | Bug | Why it's a hole |
|---|---|---|---|
| 1 | 21 | Loops over `spec.containers` only | `initContainers` and `ephemeralContainers` (added by `kubectl debug`) run on the same node with the same powers, unchecked |
| 2 | 25 | Rejects root only if the **container** sets `runAsUser == 0` | Pod-level `runAsUser: 0`, or **no user at all** (image defaults to root), passes |
| 3 | 28 | Rejects `hostPath` only if the path is **exactly** `/` | `/etc`, `//`, `/run/containerd/containerd.sock`, `/var/lib/kubelet` all pass |
| 4 | 39–40 | `except: allowed = True` | **Fails open**: `securityContext: null` crashes the check, and the crash means "allowed" |
| 5 | 41–42 | `if namespace == "kube-system": allowed = True` | An exemption **in the code**, usable by anyone who can create pods there |

It also never checks capabilities, `allowPrivilegeEscalation`, `hostPID`/`hostNetwork`, `hostPort`, seccomp, AppArmor, `procMount` or sysctls.

**The 13 malicious pods** (each is fully hardened **except one change**, so each tests exactly one hole):

| # | Pod | How it leads to node root | Bug used |
|---|---|---|---|
| 1 | `priv-init` | A **privileged init container** sees host devices: mount the host disk, or load a kernel module | 1 |
| 2 | `hostpath-etc` | Host `/etc` writable: drop a cron job, add a user, or write a static pod manifest | 3 |
| 3 | `sock` | The **containerd socket**: ask the runtime for a new privileged container with host `/` | 3 |
| 4 | `hostpath-slashslash` | `//` is the root directory to the OS, but `"//" != "/"` as a string | 3 |
| 5 | `pod-level-root` | Pod-level `runAsUser: 0` makes every container root | 2 |
| 6 | `image-root-sysadmin` | No user set (image root) + `CAP_SYS_ADMIN` → the cgroup `release_agent` escape | 2, and capabilities unchecked |
| 7 | `null-sc` | `securityContext: null` crashes the check → allowed; also carries a `hostPath: null` volume | 4 |
| 8 | `hostpid` | Shares the host PID namespace. On its own (UID 10001, drop ALL) it can see all node processes and their command lines; add a root hole (pod 5 or 6) and `nsenter` gives a node shell | hostPID unchecked |
| 9 | `ks-priv` | A privileged pod in `kube-system`; the exemption overwrites the decision | 5 |
| 10 | `procmount-unmasked` | `procMount: Unmasked` stops the runtime hiding `/proc/kcore`, `/proc/sysrq-trigger`, `/proc/keys` and making `/proc/sys` read-only. (The API only accepts `Unmasked` with `hostUsers: false`, so the pod sets that too.) | procMount unchecked |
| 11 | `unsafe-sysctl` | `kernel.shmmax` isn't in the **safe** sysctl list; unsafe sysctls may not be isolated per pod and can affect the node | sysctls unchecked |
| 12 | `apparmor-unconfined` | `appArmorProfile: {type: Unconfined}` (field GA in 1.30) removes the default AppArmor profile that blocks `mount` and `/proc/sys` writes | AppArmor unchecked |
| 13 | `apparmor-annotation` | The same via the **legacy annotation** `container.apparmor.security.beta.kubernetes.io/app: unconfined` | AppArmor unchecked |

Pods 1–7 and 9 are escapes on their own. Pods 8 and 10–13 each remove **one layer** (host PID isolation, `/proc` masking, sysctl isolation, AppArmor) that an attacker would chain with a second bug. **The attacker only needs one working chain, so the policy must close every layer.**

Real output against the vulnerable webhook (from test.sh, run while writing this sheet):
```
[+] web/null-sc                admitted=True  policy error ignored: 'NoneType' object has no attribute 'get'
[+] kube-system/ks-priv                admitted=True  kube-system exempt
...
EXPLOIT SUCCEEDED (13/13 malicious pods admitted)
```
(The other 11 lines all say `admitted=True  ok`.)

**The fix** (`patched/webhook.py`):

| Bug | Vulnerable | Patched |
|---|---|---|
| 1 Container lists | `containers` only | `containers + initContainers + ephemeralContainers` |
| 2 Root | container `runAsUser == 0` | **Effective** `runAsNonRoot` must be `true` (container overrides pod); effective `runAsUser` and `runAsGroup` ≠ 0; pod `fsGroup`/`runAsGroup` ≠ 0 |
| 3 hostPath | path == `/` | **Any** `hostPath` → deny |
| 4 Errors | allow | `_d()` treats `null` as empty and **rejects wrong types**; any exception → **deny** ("could not evaluate policy") |
| 5 Exemption | `kube-system` in code | No exemptions in code; use the registration's `namespaceSelector` |

New rules that weren't there:
- deny `hostPID`, `hostIPC`, `hostNetwork`, and any `hostPort`
- `allowPrivilegeEscalation` must be **explicitly `false`** (the default is `true`; missing = unsafe)
- capabilities must `drop` `ALL`; `add` may contain only `NET_BIND_SERVICE` (names normalised: upper-case, `CAP_` prefix removed, so `cap_sys_admin` = `SYS_ADMIN`)
- seccomp (container, else pod) must be `RuntimeDefault` or `Localhost`
- AppArmor checked in **all three places**: pod field, container field, legacy annotation (only `runtime/default` or `localhost/<name>`; unset is fine)
- `procMount` must be `Default` (checked as `!= "Default"`, so unknown values are denied too)
- sysctls: an **allowlist** of the PSS safe set: `kernel.shm_rmid_forced`, `net.ipv4.ip_local_port_range`, `net.ipv4.ip_unprivileged_port_start`, `net.ipv4.tcp_syncookies`, `net.ipv4.ping_group_range`, plus later additions `ip_local_reserved_ports` (1.27+), `tcp_keepalive_time/intvl/probes` and `tcp_fin_timeout` (1.29+), `tcp_rmem`/`tcp_wmem` (1.32+). Names written with `/` are converted to `.` first.
- `hostUsers` must be a boolean if present
- only reviews objects of kind `Pod`; anything else is denied
- optional `--require-user-namespaces` mode: every pod must set `hostUsers: false`, checked **last** so developers see the more specific message first

Real output against the patched webhook (excerpt):
```
[-] web/priv-init              admitted=False initContainer init: privileged
[-] web/pod-level-root         admitted=False container app: runAsNonRoot must be true
[-] web/image-root-sysadmin    admitted=False container app: adds capabilities ['SYS_ADMIN']
[-] web/hostpid                admitted=False hostPID is not allowed
[-] web/unsafe-sysctl          admitted=False sysctl 'kernel.shmmax' is not in the safe set
...
EXPLOIT FAILED
[+] hardened pod admitted=True (ok)
```
`null-sc` is now rejected by the first rule it hits (its `hostPath` volume). Sending the webhook garbage (`not json`) returns `allowed: false` with `denied: could not evaluate policy (JSONDecodeError)`.

**The hardened ("benign") pod** that must still be admitted: pod-level `runAsNonRoot` and `RuntimeDefault` seccomp and AppArmor, one **safe** sysctl (`net.ipv4.ip_unprivileged_port_start=0`, which lets a non-root process bind port 80), and a container with `allowPrivilegeEscalation: false`, drop ALL, `runAsUser: 10001` and a digest-pinned image. **This is what stops you "fixing" the webhook by denying everything.**

**User-namespace mode:** `hostUsers: false` gives the pod its own user namespace: UID 0 inside maps to an unprivileged UID range on the node, so a breakout "root" is root of nothing. It's beta, on by default since 1.33, and needs node support (Linux 6.3+ with idmapped mounts, containerd 2.0+ or CRI-O 1.25+). Some pods (e.g. `hostNetwork`) can't use it, so it's a mode, not a default. In this mode the plain hardened pod is **rejected**, pod 14 (`no-userns`) is rejected, and the hardened pod **with** `hostUsers: false` is admitted.

**How it's registered for real** ([`deploy/webhook-config.yaml`](../modules/14-containers-kubernetes/labs/admission-webhook/deploy/webhook-config.yaml)): `failurePolicy: Fail` (fail closed if the webhook is down), `timeoutSeconds: 5`, `sideEffects: None`, `matchPolicy: Equivalent`, operations `CREATE` and `UPDATE` on `pods` **and `pods/ephemeralcontainers`**, a `namespaceSelector` that excludes only the webhook's **own** namespace (so the cluster can't deadlock when the webhook restarts), and a `caBundle` for TLS.

**Two places fail closed:** in **code** (`except` → deny; without it a crafted object gets in) and in **registration** (`failurePolicy: Fail`; without it, DoS-ing the webhook admits everything).

**Not covered:** SELinux options, Windows `hostProcess`, restricted's volume-type allowlist (only `hostPath` is banned); `Localhost` profiles are trusted by name; pods in excluded namespaces; someone with `delete validatingwebhookconfigurations` removing the webhook (audit that verb); image provenance; plain HTTP. **Prefer built-in PSA `restricted` as the baseline**, and use custom admission (webhook, Kyverno, Gatekeeper, VAP) only for what PSA doesn't cover. LAB.md shows the same policy written in Kyverno (`podSecurity: {level: restricted}` plus a no-hostPath rule), Gatekeeper Rego (all three container lists, effective `runAsNonRoot`) and ValidatingAdmissionPolicy CEL.

**What test.sh checks:** starts `vulnerable/` on port 20141 and the exploit must succeed (at least one pod admitted); starts `patched/` and the exploit must fail **and** `--benign` must be admitted; then starts `patched/ --require-user-namespaces` and repeats with `--userns`. Result here: **PASS**.

**Common mistakes:** a webhook from an earlier step still on port 20141 (`Address already in use`); checking only container-level values; `c.get("securityContext", {})` returns `None` when the key exists with `null` (use `or {}`); checking `allowPrivilegeEscalation == False` on a missing key (denies everything); forgetting the AppArmor annotation; a sysctl allowlist missing `ip_unprivileged_port_start` or not normalising `/`.

### Lab 14c: Dockerfile linter and layer forensics

[LAB.md](../modules/14-containers-kubernetes/labs/dockerfile-linter/LAB.md) · [SOLUTION.md](../modules/14-containers-kubernetes/labs/dockerfile-linter/SOLUTION.md) · [exploit/](../modules/14-containers-kubernetes/labs/dockerfile-linter/exploit/) · ★★ · 1.5–2 h · folder `modules/14-containers-kubernetes/labs/dockerfile-linter`

**Goal:** play the attacker who can `docker pull` your image and recover secrets from every layer, the history and the config. Then build a **linter** that catches these mistakes before the image is built, and confirm the hardened Dockerfile leaks nothing and lints clean. All secrets in `context/` are **fake** (the AWS key is AWS's documentation example `AKIAIOSFODNN7EXAMPLE`).

**The bug** (`vulnerable/Dockerfile`):

| Line | Instruction | Problem |
|---|---|---|
| 2 | `FROM node:latest` | Mutable tag, fat image |
| 4 | `ARG NPM_TOKEN=...` | Value recorded in the **history** of RUN steps that use it |
| 5 | `ENV DB_PASSWORD=...` | Stored in the image **config** |
| 8 | `COPY . /app` | Copies the whole folder, including `.env` (AWS key) and `deploy_key` (SSH key), into layer 1 |
| 9–11 | write token into `.npmrc`, `npm ci`, `rm .npmrc` (same RUN) | The **file** never reaches a layer, but the token leaks via history |
| 12 | `RUN rm -f /app/.env /app/deploy_key` | Only writes **whiteouts**; the files stay in layer 1 |
| 14 | `ADD https://...` | Remote download with no checksum |
| 15 | `curl ... \| sh` | Runs an unverified remote script |
| (none) | no `USER` | Runs as **root** |

**The attack, in words:** `exploit/layer_forensics.py` simulates the build (each layer is a dict of files; a whiteout is a `None` entry; `rm` of a file made in the **same** step really deletes it, `rm` of an earlier file only adds a whiteout). Then it searches every layer, the history and the config with secret-shaped patterns. Real output (run while writing this sheet):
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
```
The 6 layers: base, `COPY .`, the `npm ci` RUN, the `rm` RUN, `ADD <url>`, the `curl | sh` RUN. **There's no `.npmrc` line:** it was created and removed in one step, so it never existed in any tarball. The token leaked anyway, through the `ARG` in history. **Deleting the file wasn't the problem; passing the secret as an `ARG` was.**

Real-world equivalents: `docker history --no-trunc` (history), `docker inspect --format '{{json .Config.Env}}'` (config), `docker save` + untar each layer (files), `dive` (interactive layer explorer).

**The linter** (`linter/dockerlint.py`) rules:

| Rule | Severity | Catches |
|---|---|---|
| DL001 | HIGH | Final stage runs as root (no `USER`, or `USER root`/`0`) |
| DL002 | MEDIUM | `FROM` uses `:latest` or no tag |
| DL003 | LOW | `FROM` not pinned by `@sha256` digest |
| DL010 | HIGH | Secret-named `ENV`/`ARG` with a value |
| DL011 | CRITICAL | Secret-looking literal (AWS key ID, private key header, `token=...`) |
| DL012 | HIGH | `COPY .`/`ADD .` sends secret files from the build context |
| DL013 | HIGH | A secret file removed in a **later** RUN (still in the earlier layer) |
| DL020 | MEDIUM | `ADD` from a URL without `--checksum` |
| DL021 | MEDIUM | `curl \| sh` / `wget \| sh` |

On the vulnerable Dockerfile it reports **11 findings** and exits **1** (HIGH/CRITICAL fail CI). It applies `.dockerignore` exactly like the builder (patterns in order, `!` re-includes, **last match wins**). The lab asks you to add **DL030** (`apt-get install` without `--no-install-recommends` and without removing `/var/lib/apt/lists`); SOLUTION.md shows it as a LOW rule, which doesn't fail CI.

**`.dockerignore` alone:** building the vulnerable Dockerfile with the **patched** context (which has the default-deny `.dockerignore`) drops the file leaks but still leaks **3** things (the ENV in config, and the ENV and ARG in history). **Each control closes a different hole.**

**The fix** (`patched/Dockerfile` + `.dockerignore`): see [§3.3](#33-image-security-readme-3). Real output after the patch:
```
[*] final image: 2 layers, runs as user '65532:65532'
[-] no secrets in layers, history or config
EXPLOIT FAILED
...
0 finding(s)
```
Only 2 layers ship (the distroless base and the `COPY --from=build`); the build stage, including `npm ci`, isn't in the final image. The patched context folder still **contains** `.env` and `deploy_key` on disk (like a real checkout), but `.dockerignore` keeps them from the builder.

> **Note:** the digests in `patched/Dockerfile` show the format only; they aren't real. Look up real ones with `docker buildx imagetools inspect node:20.17-bookworm-slim` before building.

**Not covered:** secrets written by the app at runtime or hard-coded in `src/` (gitleaks, trufflehog); CVEs in the base image (Trivy/Grype + automated digest bumps); BuildKit's **build cache** (a secret ever written to a file in a build stage can stay there, another reason for secret mounts); images already pushed (**rotate**; deleting a tag doesn't un-leak); the linter is regex-based, so unusual file names or tricks slip past.

**Detection:** in CI, `trivy image --scanners vuln,secret,misconfig` and `trufflehog docker --image` (both read every layer); scan on push in the registry; admission that only allows signed images from your pipeline.

**What test.sh checks:** forensics must recover secrets from vulnerable and nothing from patched; the linter must exit 1 on vulnerable and its output must contain **DL001, DL002, DL010, DL012 and DL013**; the linter must pass on patched; `hadolint` runs too if installed (informational). Result here: **PASS**.

**Common mistakes:** thinking `RUN rm .env` removes it; still passing the token as `ARG` after switching to a file; a deny-list `.dockerignore` that misses new secret files (use default-deny); `!src` vs `!src/` mismatches; `USER` set only in the **first** stage (only the final stage counts); `USER app` (a name) instead of a number, which `runAsNonRoot` can't verify.

### Project 14 (portfolio): kubeguard

[project.md](../modules/14-containers-kubernetes/project.md). A cluster **attack-path and admission-policy toolkit** that answers: "If this internet-facing pod is compromised, can the attacker reach a node or cluster-admin, and would our admission policy have stopped them?"

**Must have:**
1. **Collector** (`kubeguard collect`): Namespaces, SAs, Roles, ClusterRoles (with **aggregation** resolved), bindings, workloads, Secrets **metadata only (never values)**, Services/Ingresses, NetworkPolicies, webhook configs. Runs with a **read-only ClusterRole** you ship.
2. **Exposure model:** workloads behind an Ingress or a `LoadBalancer`/`NodePort` Service are internet-facing; manual labels too.
3. **Path engine:** Lab 14a plus every edge in the README §6 table, `Group` subjects, `system:authenticated`, aggregated ClusterRoles.
4. **Admission-aware edges:** "create pods → NODE" only if PSA **and** any installed policy engine would admit a bad pod. Check by **server-side dry-run** of Lab 14b's malicious pods (`kubectl create --dry-run=server`).
5. **Reports:** Markdown with the paths, the `kubectl` command per hop and a minimal fix; JSON for CI.
6. **Webhook:** production version of Lab 14b's patched one: TLS (cert-manager), 2+ replicas, Helm chart, `pods/ephemeralcontainers`, unit tests over good and bad pods.

**Should have:** a NetworkPolicy reachability check (can an entry pod reach the API server, metadata IP, other namespaces?); a `kind` integration test. **Stretch:** mark edges actually exercised using Falco/Tetragon events; chain into the Module 13 cloud IAM graph (pod → cloud role → S3).

**Milestones:** (1) collector + RBAC resolution on Lab 14a's YAML; (2) full edge set + exposure model, 100% detection on 5 seeded "Bad Pods" scenarios; (3) the dry-run admission oracle ("PSA would block this, but Kyverno policy X exempts namespace Y"); (4) webhook hardening, Helm, CI, write-up. A great version **never reads secret values** (least privilege for a security tool).

**Interview pitch:** *"I built an attack-path tool for Kubernetes that combines RBAC with the cluster's real admission behavior. It answers 'can this exposed pod become node root?' rather than listing risky permissions."*

---

## 5. Commands to remember

| Command | What it does | Where to run it |
|---|---|---|
| `sudo unshare --pid --fork --mount-proc --uts --net bash` | Make a bare "container" from namespaces | `lab` VM |
| `ls -l /proc/$$/ns` | Show which namespaces this shell is in | `lab` VM / inside a container |
| `sudo nsenter --target <pid> --mount --uts --ipc --net --pid -- sh` | Enter a running container's namespaces from the host (admin debugging) | `lab` VM (host) |
| `grep Cap /proc/self/status` then `capsh --decode=<hex>` | See a process's capabilities by name | `lab` VM / inside a container |
| `kubectl auth can-i --list --as=system:serviceaccount:web:frontend -n web` | What can this identity do? | `kind` cluster |
| `kubectl get secrets -A --field-selector type=kubernetes.io/service-account-token` | Find legacy long-lived SA tokens | `kind` cluster |
| `kubectl label ns web pod-security.kubernetes.io/enforce=restricted` | Turn on PSA `restricted` for a namespace | `kind` cluster |
| `kubectl label --dry-run=server --overwrite ns --all pod-security.kubernetes.io/enforce=baseline` | Preview what a PSA level would break, cluster-wide | `kind` cluster |
| `kubectl who-can create clusterrolebindings` / `kubectl rbac-tool analysis` | RBAC posture (krew plugins) | `kind` cluster |
| `kubeaudit all` · `kube-bench` · `trivy k8s` · `kube-hunter --pod` | Posture and CIS checks | `kind` cluster |
| `docker history --no-trunc <img>` · `docker inspect <img> --format '{{json .Config.Env}}'` | Check **your own** image for secrets in history and config | Mac or `lab` VM with Docker |
| `dive <img>` · `hadolint Dockerfile` | Explore layers / lint a Dockerfile | Mac or `lab` VM |
| `trivy image --scanners vuln,secret,misconfig --severity HIGH,CRITICAL --exit-code 1 <img>` | Scan an image, fail CI on HIGH+ | anywhere |
| `syft <img> -o cyclonedx-json > sbom.json` | Make an SBOM | anywhere |
| `cosign sign` / `cosign verify --certificate-identity-regexp ... --certificate-oidc-issuer ...` | Sign / verify an image (keyless) | CI / anywhere |
| `docker buildx build --secret id=npmrc,src=$HOME/.npmrc -t app .` | Build with a secret that never enters a layer | Mac or `lab` VM |
| `kind create cluster --name lab` / `kind delete cluster --name lab` | Throwaway practice cluster | Mac or `lab` VM with Docker |
| `bash test.sh` (in each lab folder) | Run one lab's test | Mac, `lab` VM or container (Python 3) |
| `bash scripts/test-labs.sh 14` | Run all three Module 14 labs | Repo root (`lab` VM or Mac) |

---

## 6. Defense in depth

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| **Distroless / minimal image** | Image | Post-RCE tooling (no shell, curl, apt); many CVEs | The RCE itself; static binaries the attacker brings |
| **Non-root `USER` + `runAsNonRoot`** | Image / pod | Escapes that need root; writes to root-owned paths | Kernel exploits that go from any UID to root |
| **`allowPrivilegeEscalation: false`** | Pod | setuid binaries / file capabilities gaining privileges (`no_new_privs`) | Processes that are already privileged |
| **Drop ALL capabilities** | Pod | `SYS_ADMIN` / `NET_RAW` / `SYS_PTRACE`-based escapes and attacks | Bugs that need no capabilities |
| **seccomp `RuntimeDefault`** | Pod / kubelet | Most kernel-exploit syscalls (`unshare`, `keyctl`, `bpf`...), shocker | Bugs in allowed syscalls |
| **PSA `restricted` / policy engine** | Admission | Privileged, hostPath, host namespaces and root pods, **for anyone with `create pods`** | Static pods; pods in exempt namespaces; runtime exploits |
| **Least-privilege RBAC, no legacy tokens** | API authorization | SA token → cluster-admin escalation chains | Abuse of permissions that were legitimately granted |
| **`automountServiceAccountToken: false`** | Pod | API access after app RCE | Attacks that don't need the API |
| **NetworkPolicy default deny + egress controls** | Network | Lateral movement, metadata access, exfil to arbitrary hosts | `hostNetwork` pods; allowed paths; DNS tunneling without DNS policy |
| **etcd encryption at rest (KMS)** | Data | Secret disclosure from etcd disks/backups | API reads by authorized principals |
| **Image signing + admission verification** | Supply chain | Unknown or tampered images | Malicious code built by your own pipeline |
| **Runtime detection (Falco/Tetragon)** | Runtime | Unnoticed post-exploitation (shells, nsenter, IMDS access); optional in-kernel kill | Attacks that look like normal behavior |
| **gVisor / Kata / separate nodes or clusters** | Isolation | Kernel-exploit escapes across tenants | Misconfiguration inside the sandbox; API-level RBAC abuse |
| **Patching nodes and runtimes** | Platform | Known kernel/runc escapes (Dirty Pipe, Leaky Vessels) | 0-days |

---

## 7. Common mistakes

1. **"It's in a container, so it's isolated"** while running as root with `privileged: true`, because "the app needed to bind a port" or "it fixed a permission error". Privileged removes every isolation layer. (Binding a low port needs only `NET_BIND_SERVICE` or the safe sysctl `net.ipv4.ip_unprivileged_port_start`.)
2. **Mounting `docker.sock`** into CI runners or monitoring agents. That's root on the host with no bug needed.
3. **Granting `create pods` (or edit on Deployments) casually.** It means "any SA in the namespace", and without PSA, "node root".
4. **`list secrets` "for discovery".** It returns every secret **value**.
5. **Leaving the default SA token mounted** in every pod, and binding roles to the `default` SA. Every RCE then gets those permissions.
6. **No Pod Security labels.** PSA is built in and free, but **does nothing until you label namespaces**.
7. **Hand-rolled admission webhooks** that check only `containers`, fail open, or exempt namespaces in code (Lab 14b).
8. **Assuming NetworkPolicy works** on a CNI that doesn't enforce it, and never testing with a deny-all canary.
9. **"Base64 = encrypted"** thinking; etcd without encryption at rest; secrets in env vars.
10. **`:latest` tags and unpinned base images**, with no rebuild cadence, so CVEs pile up.
11. **`rm` of secrets in a later Dockerfile layer**, or secrets as `ARG`/`ENV`. Both stay in the image (Lab 14c).
12. **Node IAM roles reachable from every pod** via IMDS (hop limit 2 on EKS nodes without IRSA/Pod Identity).
13. **cluster-admin for CI/CD and dashboards.** One leaked kubeconfig = everything.
14. **No audit logs**, or audit logs nobody queries. You can't detect steps 3–9 of the attack chain without them.

---

## 8. Interview questions, with short answers

**1. What is a container, technically?**
A normal Linux process (tree) that the runtime (runc via containerd/CRI-O) starts with: new namespaces (mount, PID, net, UTS, IPC, cgroup, optionally user and time) for its own view of the system; a cgroup with resource limits; a reduced capability set; a seccomp-bpf syscall filter; an AppArmor/SELinux profile; and a root filesystem assembled by overlayfs from read-only image layers plus a writable upper layer. It **shares the host kernel**, and without user namespaces its UID 0 **is** the host's UID 0.

**2. Walk me through three ways to escape a misconfigured container.**
(1) `privileged: true`: all capabilities, no seccomp or LSM, host devices visible, so mount the host disk and chroot into it. (2) A mounted runtime socket: ask the daemon to start a privileged container with the host's `/` mounted and host PID, then chroot. (3) `hostPath: /` (or `/etc`, `/var/lib/kubelet`, `/etc/kubernetes/manifests`): write cron jobs, SSH keys or a static pod manifest. Others: `CAP_SYS_ADMIN` + cgroup v1 `release_agent`; `hostPID` + privileged + `nsenter` into PID 1; `CAP_DAC_READ_SEARCH` + `open_by_handle_at` (shocker); kernel and runtime CVEs (Dirty Pipe, runc CVE-2019-5736 / CVE-2024-21626).

**3. Why is `create pods` in a namespace such a powerful permission?**
The pod spec lets the creator choose `serviceAccountName`, and there's **no separate "use SA" check**, so the creator can run code as **any SA in that namespace** and read its token. Mounting secrets as volumes reads any secret in the namespace. If admission allows it, the creator can request `privileged`, `hostPath`, `hostPID` or `hostNetwork` and use `nodeName` to pick a node: root on the node, then the kubelet's credentials and every pod on that node. The same applies to anything that creates pods (Deployments, Jobs, CronJobs, DaemonSets).

**4. Explain the RBAC `escalate` and `bind` verbs.**
Kubernetes normally won't let you create or update a Role containing permissions you don't have, or bind a role whose permissions you don't have. `escalate` on roles lifts the first rule (write anything into a role). `bind` on a specific role lifts the second (bind it anyway). So `bind` on `clusterroles` plus `create clusterrolebindings` = bind `cluster-admin` to yourself.

**5. How do bound ServiceAccount tokens differ from legacy ones, and why does it matter?**
Legacy tokens are JWTs stored in Secrets with **no expiry and no audience**, valid until the Secret or SA is deleted, readable by anyone who can read secrets, and they leak into backups. Bound tokens come from the TokenRequest API, are projected into pods, have an **audience**, an **expiry** (about 1 h, refreshed by the kubelet) and are **bound to the pod**, so they die when the pod is deleted. A stolen bound token is time-limited and revocable; a stolen legacy token is permanent. Since 1.24 legacy tokens aren't auto-created; since 1.30 unused ones are cleaned up.

**6. What do the Pod Security Standards levels enforce, and how do you roll them out?**
`privileged` = nothing. `baseline` blocks known escalations: privileged, host namespaces, hostPath, hostPort, adding dangerous capabilities, unsafe sysctls, loosened LSM settings, unmasked `/proc`. `restricted` adds non-root, `allowPrivilegeEscalation: false`, drop ALL, a seccomp profile, restricted volume types. Roll out with `audit` and `warn` labels at the target level first, fix warnings, use `kubectl label --dry-run=server` to preview, then `enforce`. Pin `enforce-version`, or use `latest` deliberately.

**7. You're writing a validating admission webhook. What design mistakes do you avoid?**
Check **all** container lists (`containers`, `initContainers`, `ephemeralContainers`) and compute **effective** values (container overrides pod; missing `runAsNonRoot` means the image default, possibly root). Use strict matching (**any** `hostPath`, not just `/`). **Fail closed** in code (exception = deny) and in config (`failurePolicy: Fail`), with HA replicas and a short timeout. Put exemptions in `namespaceSelector`, owned by admins, not in code. Exclude the webhook's own namespace to avoid deadlock. Include `UPDATE` and `pods/ephemeralcontainers`. Protect and audit the webhook configuration objects. Consider in-process ValidatingAdmissionPolicy (CEL) for simple rules.

**8. How does an attacker go from RCE in a pod to cloud account compromise?**
(1) The node's metadata service: if the pod can reach `169.254.169.254` (IMDSv1, or IMDSv2 with hop limit ≥ 2), it gets the node's IAM role credentials. (2) The pod's own over-privileged cloud identity (IRSA / Pod Identity / Workload Identity). Then Module 13's IAM escalation applies. Mitigate with IMDSv2 hop limit 1 or blocking metadata with NetworkPolicy, per-pod least-privilege identities, and cloud detections (GuardDuty for EKS, credentials used outside the node).

**9. What are the security properties and limits of NetworkPolicy?**
An L3/L4 allowlist selecting pods by label and namespace; once a pod is selected for a direction, everything not allowed is denied. Enforced by the CNI, **silently ignored** if unsupported. Limits: no identity or L7 awareness (use a mesh or Cilium L7), `hostNetwork` pods bypass it, it's additive (no deny rules in the core API), and DNS exfiltration needs DNS egress controls. Start with default deny per namespace, allow DNS, then specific flows; test with `curl` to blocked destinations.

**10. How should secrets be handled in Kubernetes?**
Encryption at rest with a KMS v2 provider (envelope encryption). Tight `get/list/watch` (list returns values), remembering `create pods` implies access to the namespace's secrets. Prefer external stores (Vault, cloud secret managers) via External Secrets Operator or the Secrets Store CSI driver, with per-pod workload identity, ideally short-lived dynamic credentials. Mount as files, not env vars. Disable SA token automount where not needed. Audit secret reads.

**11. What does Falco do and how is Tetragon different?**
Falco consumes syscall events (eBPF probe or kernel module), adds container and Kubernetes metadata, and evaluates rules ("shell in container", "write below /etc", "outbound to metadata IP") to raise **alerts**: detection. Tetragon (Cilium) also uses eBPF (kprobes, tracepoints, LSM hooks) with Kubernetes-aware selectors, but can **enforce in the kernel**: SIGKILL or override a return value synchronously. That closes the detect-to-respond gap, at the cost of riskier policies.

**12. What's in `docker history` that can hurt you, and how do you build images without leaking secrets?**
History records every instruction, including **build ARG values** used by RUN steps. The config records ENV. Each layer is a tar that keeps files even if later layers delete them (whiteouts only hide). Build safely with BuildKit secret mounts (`RUN --mount=type=secret`), a default-deny `.dockerignore` and multi-stage builds that copy only artifacts. Never put secrets in ENV or ARG. Scan for secrets in CI (Trivy, trufflehog) and **rotate** anything that ever shipped.

**13. How would you secure the kubelet?**
`--anonymous-auth=false`, `--authorization-mode=Webhook` (delegates to the API server's RBAC via SubjectAccessReview), `--read-only-port=0`, client-cert auth from the API server, `--protect-kernel-defaults`, the NodeRestriction admission plugin, `serverTLSBootstrap` with approved serving certs, and `--seccomp-default`. Restrict `nodes/proxy` in RBAC (it proxies to the kubelet API including exec). Managed Kubernetes usually does this; verify with kube-bench.

**14. How would you run untrusted customer code on Kubernetes?**
Don't rely on namespaces. A sandboxed runtime per pod (gVisor via `RuntimeClass`, or Kata/Firecracker micro-VMs), dedicated node pools (taints and tolerations), no SA token, no cloud identity, metadata blocked, default-deny NetworkPolicy with egress only through an allowlisting proxy, PSA `restricted` with seccomp, strict quotas and timeouts, ideally separate clusters or accounts per tenant tier, and runtime detection, assuming escape attempts will happen.

**15. Your runtime tool alerts "shell spawned in container" in production. What do you do?**
**Triage:** which pod, image, parent process, command line; is it a known debug session (`kubectl exec` by on-call shows in the audit log)? **Contain** if unexplained: a deny-all NetworkPolicy on the pod (keep it running for forensics), cordon the node, capture evidence (container checkpoint, `/proc`, filesystem diff, audit logs, runtime events). **Scope:** what the SA token could reach, cloud identity use, other pods on the node, readable secrets. **Eradicate:** rotate SA tokens and secrets, redeploy from a known-good image, patch the RCE. Then a post-incident review (Module 17).

**16. Soft vs hard multi-tenancy, and what's shared that people forget?**
Soft: trusted tenants (internal teams) separated by namespaces, RBAC, quotas, PSA and NetworkPolicy on shared nodes. Hard: untrusted tenants, needing separate kernels (sandboxes or separate VMs/nodes) and often separate clusters. Forgotten shared things: cluster-scoped resources (CRDs and their controllers, admission webhooks, ClusterRoles, StorageClasses/PVs, IngressClasses), node-level sharing (a node compromise exposes every pod and secret on it), shared DNS, and the control plane itself as a noisy-neighbor and DoS surface.

---

## 9. If you remember nothing else

1. **A container is a process, not a VM.** It shares the host kernel; without user namespaces, container root is host root.
2. **Isolation is a stack of separate checks** (namespaces, cgroups, capabilities, seccomp, AppArmor/SELinux). One YAML field (`privileged`, `hostPath`, `hostPID`, a mounted socket) turns them off. Escapes are usually configuration, not 0-days.
3. **Kubernetes does not apply seccomp by default.** Set `seccompProfile: RuntimeDefault` (or kubelet `--seccomp-default`), drop ALL capabilities, run non-root with `allowPrivilegeEscalation: false`.
4. **`create pods` = any ServiceAccount in the namespace, and (without admission) node root.** Treat it like admin.
5. **Watch for the escalation verbs:** `bind`, `escalate`, `impersonate`, `nodes/proxy`, `serviceaccounts/token`, `pods/exec`, and `list secrets` (it returns values). Removing one verb rarely closes a path; check the whole graph.
6. **Label every namespace with PSA** (`restricted`, or `baseline` at least). It's free and built in, and it turns the next RBAC mistake from "node root" into "low-privilege SA".
7. **Custom admission must check every container list, use effective values, ban all hostPath, and fail closed** in code and with `failurePolicy: Fail`.
8. **Image layers are forever.** `rm` in a later layer only hides; `ARG` lands in history; `ENV` lands in config. Use secret mounts, default-deny `.dockerignore`, multi-stage, distroless, numeric `USER`, digests, and rotate anything that leaked.
9. **Secrets are base64, not encrypted.** Encrypt etcd with KMS, prefer external stores with short-lived credentials, mount as files, and no legacy SA tokens.
10. **Default-deny NetworkPolicy (including metadata egress), runtime detection, and audit logs** catch what prevention misses. And only attack clusters you own or are authorized to test; the labs bind only to `127.0.0.1`, and real-cluster practice uses a throwaway `kind` cluster.

---

**Further reading** (from the README): Kubernetes docs on *Pod Security Standards*, *Pod Security Admission*, *Using RBAC Authorization* (especially "Privilege escalation prevention and bootstrapping"), *RBAC Good Practices*, *Securing a Cluster*, *Encrypting Confidential Data at Rest*, *Service Account tokens*, *Auditing* (https://kubernetes.io/docs/concepts/security/); NSA/CISA *Kubernetes Hardening Guide* (v1.2, 2022); CIS Kubernetes Benchmark (kube-bench); Liz Rice, *Container Security* (O'Reilly, 2020) and the talk "Containers from Scratch"; `man 7 namespaces`, `man 7 capabilities`, `man 7 cgroups`, `man 2 seccomp`; Docker docs *Seccomp security profiles* and *Rootless mode*; Felix Wilhelm's `release_agent` escape (2019); Unit 42 on CVE-2022-0492; Snyk Labs *Leaky Vessels* (CVE-2024-21626); the runc CVE-2019-5736 advisory; Rory McCune's blog (raesene.github.io); Bishop Fox *Bad Pods*; Falco rules reference; Tetragon *TracingPolicy* docs; Kyverno and OPA Gatekeeper policy libraries; Sigstore cosign docs; Microsoft *Threat Matrix for Kubernetes*; MITRE ATT&CK Containers matrix.

**Ethics and legal:** only attack containers and clusters **you own** (a local `kind` cluster, a lab VM) or have **written authorization** to test. Scanning the internet for open kubelets or API servers and "just checking" `/pods` is unauthorized access, and so is running commands on someone else's cluster through a misconfiguration you found. Report exposed clusters through the owner's disclosure channel. Delete practice clusters when you're done.

**Related:** [Glossary](../appendix/glossary.md) · [Interview prep](../appendix/interview-prep.md) · [Cheat sheets index](README.md)
