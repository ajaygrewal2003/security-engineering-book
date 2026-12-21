# 00: Lab Environment Setup

> **On a Mac (Apple Silicon or Intel)?** Start with **[macos.md](macos.md)**. It sets up a Linux VM, an x86-64 lab
> container (`make lab-shell`) and an optional cloud VM so you learn every Linux skill here without losing anything.
> The rest of this page is the reference for tools and safety.

> Every module in this book has runnable labs, and many of them are deliberately vulnerable services and
> exploit code. You need a workstation where that's safe, reproducible and disposable. Spend an afternoon
> here and you'll save days of "works on my machine" later. You'll also learn the tools security engineers
> use daily: an intercepting proxy, a debugger with exploit-dev extensions, packet capture, scanners, a local
> Kubernetes cluster, a cloud sandbox with cost guardrails, and local LLMs.

## What you'll have at the end

```
 ┌──────────────────────────────────── Your host (Windows / macOS / Linux) ─────────────────────────────────┐
 │                                                                                                          │
 │   Browser profile "lab" ──proxy──► Burp/ZAP (127.0.0.1:8080)                                             │
 │                                                                                                          │
 │   ┌──────────────────────────── Lab VM: Ubuntu 24.04 LTS (snapshot before each Part) ─────────────────┐  │
 │   │  repo: security-engineering-book/       make test-labs                                          │  │
 │   │  Python 3.11+ venvs · gcc/gdb + pwndbg/GEF · pwntools · Docker · kind/kubectl                   │  │
 │   │  wireshark/tcpdump · nmap · semgrep · trivy · aws CLI (sandbox profile) · ollama                 │  │
 │   │  lab services bind 127.0.0.1 only; Docker lab networks are internal                              │  │
 │   └──────────────────────────────────────────────────────────────────────────────────────────────────┘  │
 └──────────────────────────────────────────────────────────────────────────────────────────────────────────┘
                 │ only outbound: package mirrors, your cloud SANDBOX account, LLM APIs (optional)
                 ▼
         never: third-party systems you don't own or aren't authorized to test
```

**Minimum hardware:** 4 cores, 16 GB RAM (8 GB works if you skip local LLMs and Kubernetes), 80 GB free disk.
**Comfortable:** 8 cores, 32 GB RAM, which lets you run a 7–8B local model alongside a kind cluster.

---

## 1. Choose your base

### Option A (recommended): a Linux VM

A VM gives you isolation (deliberately vulnerable code isn't running on your daily machine), **snapshots**
(break it, roll back), and a real x86-64 Linux kernel for the memory-corruption and OS labs.

| Host | Hypervisor | Notes |
|---|---|---|
| Windows | Hyper-V (Pro), VMware Workstation, VirtualBox | Hyper-V and VirtualBox can conflict; pick one. |
| macOS Intel | VMware Fusion, VirtualBox, UTM | Any of them works. |
| macOS Apple Silicon | UTM or VMware Fusion, using **Ubuntu ARM64** | Most labs work on ARM64. **Module 04 (memory corruption)** labs target x86-64. Either emulate x86-64 in UTM (slow but works) or use a small x86-64 cloud VM for that module. |
| Linux | KVM/libvirt (virt-manager), VirtualBox | You *can* run on bare metal, but a VM is still recommended. |

Install **Ubuntu 24.04 LTS** (Server plus a light desktop such as `xubuntu-desktop-minimal`, or Desktop).
Give it ≥ 4 vCPU, ≥ 8 GB RAM and a 60 GB disk. Then **take a snapshot named `clean-base`**.

### Option B: WSL2 (Windows)

WSL2 runs a real Linux kernel and works for nearly every lab.

```powershell
wsl --install -d Ubuntu-24.04
wsl --update
```

WSL2 notes:
- **Docker:** install Docker Engine inside WSL (§4) or use Docker Desktop with WSL integration. Not both.
- **Networking:** `127.0.0.1` services inside WSL are reachable from Windows via localhost forwarding.
  Lab services bind to 127.0.0.1 inside WSL, which is what you want.
- **Packet capture:** `tcpdump` works inside WSL on WSL's virtual interface. Wireshark on Windows sees Windows
  interfaces. For lab traffic, capture inside WSL and open the pcap in Windows Wireshark.
- **Memory labs:** `echo 0 | sudo tee /proc/sys/kernel/randomize_va_space` works in WSL2 (until reboot),
  but core dumps and some ptrace settings differ. If gdb attach fails, see Troubleshooting.
- **Snapshots:** use `wsl --export Ubuntu-24.04 clean-base.tar` as a poor man's snapshot.

### Option C: macOS natively (partial)

You can do Parts II, III, V and VI natively on macOS with Homebrew. **Don't** do Modules 03–04 natively:
macOS uses Mach-O, clang, lldb and different syscalls, so the labs (and most exploit-dev tutorials) assume Linux.
Use a VM for those.

```bash
brew install python@3.12 nmap wireshark semgrep trivy kind kubectl awscli ollama jq
brew install --cask burp-suite zap docker   # Docker Desktop; or use colima: brew install colima docker
```

---

## 2. Base packages (Ubuntu / Debian / WSL)

```bash
sudo apt update && sudo apt -y upgrade
sudo apt install -y \
  build-essential gcc gdb make cmake git curl wget unzip jq tmux vim \
  python3 python3-venv python3-pip python3-dev pipx \
  netcat-openbsd socat dnsutils iproute2 iputils-ping net-tools \
  tcpdump tshark wireshark nmap \
  libssl-dev libffi-dev file binutils strace ltrace patchelf \
  sqlite3 openssl ca-certificates gnupg lsb-release
pipx ensurepath   # then open a new shell
```

During the `wireshark` install, answer **Yes** to "Should non-superusers be able to capture packets?", then:
`sudo usermod -aG wireshark $USER` and log out and back in.

Clone the book:
```bash
git clone <your fork or copy of this repo> ~/security-engineering-book
cd ~/security-engineering-book
```

---

## 3. Python and virtual environments

Most labs use **only the Python standard library** (Python ≥ 3.10; 3.11+ recommended). Some need third-party
packages. Those labs ship a `requirements.txt`, and their `test.sh` creates a venv automatically.

```bash
python3 --version                      # 3.10+ required
python3 -m venv ~/.venvs/sec           # a general-purpose venv for your own scripts
source ~/.venvs/sec/bin/activate
pip install --upgrade pip
pip install requests pwntools pyyaml cryptography scapy ipython
```

Rules of thumb:
- **One venv per project** you build (capstones). Never `sudo pip install`.
- Use `pipx` for CLI tools (`pipx install semgrep`) so they get isolated environments.
- When a lab says `python3 -I script.py`, that's isolated mode: it ignores the user site-packages and the
  current directory on `sys.path`. That matters when running code next to untrusted files.

---

## 4. Docker

```bash
# Docker Engine from Docker's official repo (not the distro's docker.io, which lags)
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] \
  https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo $VERSION_CODENAME) stable" \
  | sudo tee /etc/apt/sources.list.d/docker.list
sudo apt update && sudo apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo usermod -aG docker $USER     # log out/in
docker run --rm hello-world
```

> **Pitfall:** Membership in the `docker` group is **equivalent to root** on the host (`docker run -v /:/host`
> gives you the whole filesystem). That's fine in a lab VM. Module 14 exploits exactly this. On a shared
> machine, use rootless Docker or Podman.

**Lab networking with Docker:** when a lab uses Compose, it binds published ports to `127.0.0.1` (for example,
`"127.0.0.1:23400:8000"`). Use `internal: true` networks for anything deliberately vulnerable that doesn't
need internet access:

```yaml
networks:
  labnet:
    internal: true    # containers on this network can't reach the internet
```

---

## 5. Exploit development: gcc, gdb, pwndbg or GEF, pwntools

```bash
gcc --version && gdb --version
```

Install **one** gdb extension (they conflict if both load from `~/.gdbinit`):

```bash
# pwndbg (recommended for heap work)
git clone https://github.com/pwndbg/pwndbg ~/tools/pwndbg
cd ~/tools/pwndbg && ./setup.sh
# OR GEF (single file, quick)
bash -c "$(curl -fsSL https://gef.blah.cat/sh)"
```

Check: `gdb -q -ex 'quit'` should print the pwndbg or GEF banner.

Useful extras:
```bash
pipx install pwntools        # provides checksec, cyclic, ROPgadget-style helpers via `pwn`
pwn checksec /bin/ls
sudo apt install -y gcc-multilib   # 32-bit builds (x86-64 hosts only)
```

**Lab-only kernel settings** (Module 04 explains each one; never change these on a real system):
```bash
# temporarily disable ASLR (reverts on reboot)
echo 0 | sudo tee /proc/sys/kernel/randomize_va_space
# allow gdb to attach to non-child processes
echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope
# enable core dumps in this shell
ulimit -c unlimited
```

The labs' own `test.sh` scripts don't depend on these settings. They use `setarch -R` or disable mitigations
per binary, so `make test-labs` works on a default system.

---

## 6. Web testing: Burp Suite Community and OWASP ZAP

- **Burp Suite Community:** download from PortSwigger (Linux installer `.sh`, or `brew install --cask burp-suite`).
  The Community edition is enough for this book. Its Repeater and Proxy are what you'll use 90% of the time.
- **OWASP ZAP:** `sudo snap install zaproxy --classic`, or the cross-platform package from the ZAP site.
  It's useful for scripted/automated scans (`zap-baseline.py` in Docker).

**Browser setup (do this carefully):**
1. Create a **separate browser profile** (Firefox: `about:profiles` → Create profile "lab"). Never proxy your
   daily-browsing profile.
2. Point the lab profile's proxy at `127.0.0.1:8080` (Burp) or `127.0.0.1:8081` (ZAP; change ZAP's default
   port to avoid a clash).
3. Install Burp's/ZAP's CA certificate **only in the lab profile** (`http://burpsuite` → CA Certificate →
   Firefox settings → Certificates → Import, trusted for websites).
4. In Firefox `about:config`, set `network.proxy.allow_hijacking_localhost = true` so traffic to
   `127.0.0.1` lab apps goes through the proxy.

> **Pitfall:** A proxy CA in your main browser lets anything with that CA's key intercept all your TLS
> traffic. Keep it in the lab profile only, and regenerate Burp's CA if you ever export it.

---

## 7. Network tools: Wireshark, tcpdump, nmap

```bash
wireshark &                                   # GUI; needs the wireshark group (see §2)
sudo tcpdump -i lo -nn -A 'tcp port 23001'    # watch a lab service on loopback
tshark -i lo -f 'tcp port 23001' -w /tmp/lab.pcap
nmap -sV -p 23000-23999 127.0.0.1             # scan ONLY your own machine/lab networks
```

To let tcpdump capture without sudo (lab VM only):
`sudo setcap cap_net_raw,cap_net_admin=eip $(which tcpdump)`.

For decrypting TLS in Wireshark during Module 02, export `SSLKEYLOGFILE=~/sslkeys.log` before starting the
client and point Wireshark at it (Preferences → Protocols → TLS → (Pre)-Master-Secret log filename).

---

## 8. Code and supply-chain tools: semgrep, trivy (and friends)

```bash
pipx install semgrep
semgrep --version
# trivy: official apt repo
sudo apt install -y wget gnupg
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" | sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt update && sudo apt install -y trivy
trivy --version
```

Optional but used in Module 12: `gitleaks` (secret scanning), `syft` (SBOM generation), `grype` (vulnerability
scanning), `cosign` (signing). Install them from their GitHub releases and **verify checksums**. That's
Module 12's lesson in miniature.

> **In production:** Pin tool versions in CI (`semgrep==X.Y.Z`, a trivy image digest). Scanner upgrades
> change results, and you want to know whether findings changed because of your code or because of the tool.

---

## 9. Cloud: AWS CLI and a sandbox account

Modules 13, 15, 17, 18 and Capstone C have optional real-cloud versions. Every `test.sh` uses a local
simulation, so this section is **optional** until you want the real thing.

### 9.1 Create a dedicated sandbox account

**Never use your employer's accounts, or your personal account that hosts anything real.**

1. Create a new AWS account (or, better, an AWS Organization with a "management" account that runs nothing,
   plus a member account called `sandbox`).
2. Secure the root user: a strong unique password, **hardware/passkey MFA**, and **no root access keys**. Don't
   use root again after setup.
3. Enable **IAM Identity Center** (SSO) and create a user for yourself with an admin permission set in `sandbox`.
   This gives you short-lived credentials instead of long-lived access keys.
4. (Organizations) Attach a **Service Control Policy** to the sandbox account that denies regions you don't use
   and expensive services you won't touch.

### 9.2 Billing alarms (do this before anything else)

```bash
# AWS CLI v2
curl "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o awscliv2.zip   # aarch64: awscli-exe-linux-aarch64.zip
unzip awscliv2.zip && sudo ./aws/install && aws --version

aws configure sso            # profile name: sandbox
aws sts get-caller-identity --profile sandbox

# A monthly cost budget with email alerts at 50%, 80% and 100% of $20 (forecasted and actual)
ACCOUNT=$(aws sts get-caller-identity --profile sandbox --query Account --output text)
cat > /tmp/budget.json <<'EOF'
{"BudgetName":"lab-monthly","BudgetLimit":{"Amount":"20","Unit":"USD"},"TimeUnit":"MONTHLY","BudgetType":"COST"}
EOF
cat > /tmp/notify.json <<'EOF'
[
 {"Notification":{"NotificationType":"FORECASTED","ComparisonOperator":"GREATER_THAN","Threshold":80},
  "Subscribers":[{"SubscriptionType":"EMAIL","Address":"you@example.com"}]},
 {"Notification":{"NotificationType":"ACTUAL","ComparisonOperator":"GREATER_THAN","Threshold":50},
  "Subscribers":[{"SubscriptionType":"EMAIL","Address":"you@example.com"}]},
 {"Notification":{"NotificationType":"ACTUAL","ComparisonOperator":"GREATER_THAN","Threshold":100},
  "Subscribers":[{"SubscriptionType":"EMAIL","Address":"you@example.com"}]}
]
EOF
aws budgets create-budget --profile sandbox --account-id "$ACCOUNT" \
  --budget file:///tmp/budget.json --notifications-with-subscribers file:///tmp/notify.json
```

Also enable **Cost Anomaly Detection** in the console, and in Billing preferences turn on free-tier usage
alerts. Budgets alert you; they don't stop spending. Your discipline is `terraform destroy`, and tagging
every resource (`ttl=delete-me`) so you can find leftovers.

> **Pitfall:** The most common surprise bills come from NAT gateways, forgotten EC2/EKS clusters,
> GuardDuty/Security Hub left on in all regions, and public S3 buckets serving traffic. Tear down at the end of
> every session, and check the Billing console weekly while you're studying.

### 9.3 Other clouds

GCP (`gcloud`, a separate project with billing budgets and alerts) and Azure (`az`, a separate subscription
with cost alerts) follow the same principles. The book's cloud modules focus on AWS, with notes for GCP/Azure.

---

## 10. Kubernetes: kind and kubectl

```bash
# kubectl
curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
sudo install -m 0755 kubectl /usr/local/bin/kubectl   # arm64: replace amd64 in the URL
# kind (Kubernetes in Docker)
go install sigs.k8s.io/kind@latest 2>/dev/null || {
  curl -Lo ./kind https://kind.sigs.k8s.io/dl/latest/kind-linux-amd64 && sudo install -m 0755 kind /usr/local/bin/kind; }
kind create cluster --name lab
kubectl get nodes
kind delete cluster --name lab     # when done
```

kind's API server listens on 127.0.0.1 by default, so keep it that way. Module 14 labs that need a cluster
also ship a local simulation for `test.sh`. Optional extras: `helm`, `k9s`, `kube-bench`, `kubeaudit`.

---

## 11. AI labs: Ollama, local models and API keys

AI labs use [`shared/llm.py`](../shared/llm.py). By default it runs `MockLLM`, a deterministic and deliberately
gullible model, so **every `test.sh` works offline, for free and reproducibly**. Real models are for
exploring how attacks and defenses behave in practice.

```bash
# Ollama (local models)
curl -fsSL https://ollama.com/install.sh | sh      # macOS: brew install ollama
ollama serve &                                     # listens on 127.0.0.1:11434
ollama pull llama3.1:8b                            # ~5 GB; smaller options: qwen2.5:3b, phi3:mini
LLM_PROVIDER=ollama LLM_MODEL=llama3.1:8b python3 your_script.py
```

Optional hosted APIs (for comparing model robustness):
```bash
export LLM_PROVIDER=anthropic   # or openai
export ANTHROPIC_API_KEY=...    # or OPENAI_API_KEY=...
export LLM_MODEL=...            # a current model name from the provider's docs
```

Key hygiene:
- Put keys in a file outside the repo (`~/.config/lab/llm.env`, `chmod 600`) and `source` it. Never commit
  them. Install `gitleaks` as a pre-commit hook.
- Set a **monthly spend limit** in the provider console. Agent loops can burn tokens quickly, which is the
  "denial of wallet" you'll study in Module 25.
- Treat any key you've pasted into a notebook, a shell history or an AI tool as exposed, and rotate it.

---

## 12. How `make test-labs` works

```bash
make test-labs            # every lab in every module
make test-labs M=07       # one module (glob prefix: modules/07*)
bash scripts/test-labs.sh 26   # same thing, called directly
```

What happens (see `scripts/test-labs.sh`):

```
for each modules/<M>*/labs/*/test.sh:
    cd into the lab directory
    timeout 300 bash test.sh  (stdout+stderr captured)
    exit 0 -> PASS      anything else -> FAIL, print the last 15 lines of output
print totals; exit non-zero if any lab failed
```

Each lab's `test.sh` follows one contract:

```
start vulnerable/ server on 127.0.0.1:<port>     (background, wait until the port is open)
start patched/ server on 127.0.0.1:<port+1>
run exploit vs vulnerable  -> MUST print "EXPLOIT SUCCEEDED" and exit 0
run exploit vs patched     -> MUST print "EXPLOIT FAILED"    and exit 1
kill the servers (trap on EXIT)
exit 0 only if both expectations held
```

So a green run proves two things at once: the vulnerability is real, and the patch fixes it. When **you**
patch a lab, edit `patched/` (or your own copy) and re-run `bash test.sh` in that lab until it's green.

**Ports.** Every module has its own range so labs never collide (for example, Module 26 uses 23000–23999). Labs
bind to `127.0.0.1` only. If a port is in use, see Troubleshooting.

---

## 13. Safety rules (read these twice)

1. **Only test what you own or are explicitly authorized to test.** That includes "just a quick nmap" of
   your ISP, your employer, a friend's site, or a "public" IP. Unauthorized scanning and exploitation is
   illegal in most jurisdictions (CFAA, Computer Misuse Act, and equivalents) and can get you fired or
   prosecuted. For real-world practice, use bug bounty programs (within scope) and CTF platforms.
2. **Never point lab tools at third parties.** Exploits, scanners, brute-forcers and Stratus Red Team target
   127.0.0.1, your lab VM, your internal Docker networks or *your* sandbox cloud account. Double-check every
   target URL, and treat a typo in an IP address as a real risk.
3. **Isolate deliberately vulnerable services.** They bind to 127.0.0.1. Docker networks for vulnerable apps are
   `internal: true`. Never port-forward them or expose them through tunnels (ngrok and the like).
4. **Snapshot before each Part,** and revert if something feels off. Malware samples aren't used in this book,
   but exploit payloads and vulnerable binaries are.
5. **Keep lab and personal data separate.** Don't use real passwords in labs. Don't put real credentials in
   your lab VM except the sandbox cloud profile.
6. **Cloud:** sandbox account only, billing alarms set, destroy after each session.
7. **AI APIs:** don't send real personal or company data to model APIs during experiments. Synthetic data only.

---

## 14. Verify your setup

Copy this into your terminal. Every line should print a version or `OK`.

```bash
for c in python3 gcc gdb docker nmap tcpdump tshark semgrep trivy kubectl kind aws ollama jq; do
  printf "%-10s " "$c"; command -v "$c" >/dev/null && echo OK || echo "MISSING"
done
python3 -c 'import sys; assert sys.version_info >= (3,10); print("python version OK")'
docker run --rm hello-world >/dev/null && echo "docker OK"
gdb -q -batch -ex 'python print("gdb python OK")'
cd ~/security-engineering-book && make test-labs M=26
```

Missing optional tools (aws, ollama, kind) only matter for the modules that use them.

---

## 15. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `test.sh` says "server did not start" / "port did not come up" | Port in use from a previous run | `ss -ltnp \| grep 23001`, then `kill <pid>`; or `pkill -f vulnerable/app.py` |
| `Address already in use` right after a run | Socket in TIME_WAIT, or an orphaned server | Wait a few seconds, or kill the orphan; labs use `trap ... EXIT` to clean up, but Ctrl-C mid-run can orphan processes |
| `EXPLOIT FAILED` against vulnerable | You edited `vulnerable/`, or an env var changes behaviour (e.g. `LLM_PROVIDER`) | `git diff`/restore the file; `unset LLM_PROVIDER` (tests must use MockLLM) |
| `ModuleNotFoundError` in a lab | That lab needs a requirements file and you ran the script directly | Run `bash test.sh` (it builds the venv), or `pip install -r requirements.txt` in a venv |
| `permission denied while trying to connect to the Docker daemon socket` | Not in the `docker` group yet | `sudo usermod -aG docker $USER`, then log out and in (or `newgrp docker`) |
| Docker Desktop and WSL Docker fighting | Two daemons | Use one: either Docker Desktop's WSL integration or Engine inside WSL |
| gdb: `ptrace: Operation not permitted` | Yama ptrace_scope = 1 | `echo 0 \| sudo tee /proc/sys/kernel/yama/ptrace_scope` (lab VM only), or start the binary under gdb |
| pwndbg/GEF banner doesn't appear | `~/.gdbinit` not sourcing it, or both sourced | Check `~/.gdbinit`; keep only one `source` line |
| Exploit offsets differ from the LAB.md | Different compiler version or flags, ASLR on | Use the lab's Makefile flags; `setarch -R`; recompute offsets with `cyclic` |
| Apple Silicon: x86 binaries won't run | Architecture mismatch | Use an x86-64 VM (UTM emulation) or a cloud VM for Module 04 |
| Wireshark shows no interfaces | Not in the `wireshark` group | `sudo usermod -aG wireshark $USER`, then log out and in |
| Burp shows nothing for `http://127.0.0.1` | Firefox bypasses the proxy for localhost | `network.proxy.allow_hijacking_localhost = true` |
| Burp: TLS errors in the browser | CA not installed in the lab profile | Install it from `http://burpsuite` in the lab profile only |
| `trivy` very slow on the first run | Downloading the vulnerability DB | Expected; it's cached afterwards. In CI, cache `~/.cache/trivy` |
| `semgrep: command not found` after pipx install | PATH not updated | `pipx ensurepath`, then open a new shell |
| kind: `failed to create cluster` | Docker not running, or low memory | Start Docker; give the VM ≥ 8 GB; `kind delete cluster --name lab` and retry |
| kubectl talks to the wrong cluster | Context from another environment | `kubectl config get-contexts`; `kubectl config use-context kind-lab` |
| `aws: Unable to locate credentials` | SSO session expired | `aws sso login --profile sandbox` |
| `AccessDenied` from AWS in a lab | An SCP or permission set blocks it (often on purpose) | Read the error's `Action`; adjust the sandbox permission set, never use root |
| Ollama: `connection refused 127.0.0.1:11434` | Server not running | `ollama serve &`; check with `curl 127.0.0.1:11434/api/tags` |
| Ollama very slow | Model too big for RAM, so it swaps | Use a smaller model (`qwen2.5:3b`), close other workloads |
| Real-model results don't match LAB.md | Real models are non-deterministic and differ from MockLLM | Expected. `test.sh` always uses MockLLM. Real models are for exploration |
| Corporate laptop: proxies/TLS interception break pip/docker | Corporate MITM proxy | Use a personal machine for labs; or configure `pip --cert` / Docker's CA per IT policy (and ask whether labs are allowed at all) |
| Antivirus deletes exploit files on Windows | AV flags payloads | Do labs inside the VM/WSL; don't disable AV on the host |
