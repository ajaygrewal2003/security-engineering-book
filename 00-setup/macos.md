# Working Through This Book on a Mac (Apple Silicon)

> **The rule: your Mac is the host. All lab work happens in real Linux.**
> Production servers, cloud workloads, containers and almost every exploit-dev resource are
> Linux. You'll learn every Linux skill this book teaches, at full strength, from your Mac.
> As a bonus, you'll also pick up macOS security ([appendix/macos-security.md](../appendix/macos-security.md))
> and some ARM, which a Linux-laptop user wouldn't.

```
┌──────────────────────────── Your Mac (Apple Silicon) ─────────────────────────────┐
│  Native apps:  VS Code · Burp Suite · Wireshark · Ollama (local LLMs, GPU-fast)   │
│                                                                                   │
│  ┌──────────────────────────┐   ┌──────────────────────────┐                      │
│  │ A. Linux VM  (main)      │   │ B. x86-64 lab container  │   ssh   ┌──────────┐ │
│  │ OrbStack Ubuntu (ARM64)  │   │ make lab-shell           │ ──────► │ C. Cloud │ │
│  │ Modules 01–03, 05–27     │   │ Rosetta → amd64          │         │ x86 VM   │ │
│  │ real users, real kernel, │   │ Module 04 exploits,      │         │ optional │ │
│  │ nftables, kind, tcpdump  │   │ CI-identical test runs   │         │ ~$5/mo   │ │
│  └──────────────────────────┘   └──────────────────────────┘         └──────────┘ │
└───────────────────────────────────────────────────────────────────────────────────┘
```

| Environment | What it is | Use it for | Cost |
|---|---|---|---|
| **A. Linux VM** | An Ubuntu machine in [OrbStack](https://orbstack.dev) (or UTM) with its own kernel and users | Almost everything: daily Linux practice, Modules 01–03 and 05–27 | Free for personal use |
| **B. x86-64 lab container** | `Dockerfile.lab`: Ubuntu amd64 with every lab tool, run through Rosetta | Module 04's x86-64 exploits, and a CI-identical `make test-labs-docker` | Free |
| **C. Cloud x86 VM** (optional) | A small Ubuntu x86-64 server you SSH into | gdb step-through debugging for Module 04, the real-AWS versions of the Module 13 labs, remote-server practice | About $5/month, or free tier. Delete it when you're done. |

---

## 1. One-time setup (about an hour)

### 1.1 Install the Mac-side tools
```bash
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
```
```bash
brew install --cask orbstack visual-studio-code burp-suite wireshark
```
```bash
brew install git ollama
```
Open OrbStack once so it can finish its setup. It runs both Docker containers and full Linux machines. Docker Desktop works too, if you prefer it.

### 1.2 Turn on Rosetta for x86-64
- **OrbStack:** Settings → System → "Use Rosetta to run Intel code" (on by default).
- **Docker Desktop:** Settings → General → "Use Rosetta for x86_64/amd64 emulation on Apple Silicon".

You also need Rosetta itself installed on macOS:
```bash
softwareupdate --install-rosetta --agree-to-license
```

### 1.3 Environment A: create your Linux VM
```bash
orb create ubuntu lab
```
```bash
ssh lab@orb
```
You're now in a real Ubuntu machine with its own kernel. Inside it, install the toolchain (the same list as [00-setup/README.md](README.md)):
```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip gcc gdb make git curl strace ltrace \
  openssl nmap tcpdump iproute2 nftables nodejs libcap2-bin python3-yaml python3-cryptography
```

**Clone the repo inside the VM's own filesystem** (e.g. `~/security-engineering-book`), not under `/Users/...`. OrbStack shares your Mac folders with the VM, but those shared folders don't behave like a native Linux filesystem for permissions, setuid and symlinks. Module 03 depends on exactly those details.
```bash
git clone https://github.com/ajaygrewal2003/security-engineering-book ~/security-engineering-book
```
```bash
cd ~/security-engineering-book && make test-labs
```
Expect everything except possibly Module 04 to pass. The VM is ARM64, and Module 04 targets x86-64, which is what environment B is for.

**Work as a normal user.** OrbStack logs you in as a regular user with sudo. Keep it that way: privilege escalation (Module 03) only means something when you aren't root. Use `sudo` deliberately, only when a lab tells you to.

**Edit from VS Code on the Mac.** Install the "Remote - SSH" extension and connect to `lab@orb`. You edit files in the VM with your Mac editor, and the terminal is Linux.

### 1.4 Environment B: the x86-64 lab container
From the repo folder on your Mac (OrbStack provides `docker` there; the `lab` VM doesn't have it unless you install it):
```bash
make lab-image
```
```bash
make lab-shell
```
`make lab-shell` drops you into x86-64 Ubuntu as a non-root `student` user, with the repo mounted at `/book`:
```bash
uname -m
```
That prints `x86_64` even on an M-series Mac. Run Module 04 there:
```bash
make test-labs M=04
```
To check the whole book exactly as CI does, run every lab in a scratch copy as a non-root user. This target starts its own container, so run it from your Mac (type `exit` to leave the lab shell first), not inside `make lab-shell`:
```bash
make test-labs-docker
```

> **Alternative:** OrbStack can also create an x86-64 *machine* (not just a container) that runs through Rosetta: `orb create --arch amd64 ubuntu lab-x86`. Use whichever you prefer.

> **Debugging caveat:** the Module 04 exploits run correctly under Rosetta. But stepping through x86 binaries with **gdb** (breakpoints, ptrace) doesn't work reliably under Rosetta or QEMU emulation. For gdb sessions, the walkthroughs in Module 04 and pwn.college-style practice, use environment C or pwn.college's in-browser x86 workspace. Learning to debug is part of the skill, so don't skip it.

### 1.5 Environment C (optional): a cloud x86 VM
Any x86-64 Ubuntu VM works: AWS EC2 (`t3.micro` is free-tier eligible), DigitalOcean, Hetzner, GCP or Azure.
1. Create it with **SSH-key login only**, and set the firewall or security group to allow SSH (22) from **your IP only**.
2. Install the toolchain from step 1.3, plus [pwndbg](https://github.com/pwndbg/pwndbg) for gdb.
3. Reach lab servers through an SSH tunnel, **never** by exposing them. Labs bind `127.0.0.1` on purpose:
   ```bash
   ssh -L 19061:127.0.0.1:19061 ubuntu@<vm-ip>
   ```
4. Set a **billing alarm**, and stop or delete the VM when you're done with Module 04 and 13.

### 1.6 Local LLMs (Part V)
Ollama runs natively on the Mac and uses the Apple GPU, which is much faster than running it inside Linux:
```bash
ollama pull llama3.1
```
From the lab container, `OLLAMA_HOST` is already set to `http://host.docker.internal:11434`. From the OrbStack VM, try:
```bash
export OLLAMA_HOST=http://host.orb.internal:11434
```
Then run a lab with `LLM_PROVIDER=ollama`. If the VM can't connect, Ollama is only listening on the Mac's loopback. Run Ollama inside the VM instead (`curl -fsSL https://ollama.com/install.sh | sh`, slower). Don't bind it to `0.0.0.0`: that exposes an unauthenticated model API to your whole Wi-Fi network, which is exactly the kind of misconfiguration this book teaches you to find.

---

## 2. Which environment for which module

| Module | Environment | Notes |
|---|---|---|
| 01 Threat modeling | Any | Pen-and-paper friendly |
| 02 Networking | **A** | Real interfaces: `tcpdump`, `nftables`, `ip`. Wireshark on the Mac for PCAP analysis |
| 03 Linux internals | **A** (as a normal user) | Namespaces, cgroups, seccomp, setuid and capabilities need a real kernel and a non-root user |
| 04 Memory corruption | **B** for labs, **C** for gdb | Optional bonus: redo one lab on ARM64 in A (see the macOS appendix) |
| 05 Crypto | A | |
| 06–12 AppSec | A, plus Burp on the Mac | Point Burp at lab servers through an SSH tunnel or OrbStack's port forwarding |
| 13 Cloud | A, plus a real AWS sandbox account | Billing alarm first. CloudGoat/Pacu run from A |
| 14 Containers & K8s | A | `kind` inside the VM, or OrbStack's built-in Kubernetes |
| 15 Identity | A | |
| 16–18 Detection, IR, red team | A | Plus the macOS persistence lab in Module 17 |
| 19–25 AI security | A, plus Ollama on the Mac or an API key | Labs run on the deterministic mock by default |
| 26–27 Architecture, capstones | A, and C or real cloud for capstone (c) | |

---

## 3. Don't become Mac-dependent: habits that keep your skills portable

1. **Labs live in Linux.** Run every lab, tool and command in environment A or B, never in the Mac terminal. macOS ships BSD versions of `sed`, `grep`, `ps`, `netstat`, `date` and `find`, with different flags. Interviews and jobs assume GNU/Linux behaviour.
2. **Terminal-only week.** After Module 03, spend a week doing everything in the VM over SSH: `vim` or `nano`, `tmux`, `grep`/`awk`/`sed`, `journalctl`, `systemctl`, `ss`, `ip`. No GUI.
3. **Remote-server fluency.** SSH into environment C (or any cloud box) regularly: key management, `~/.ssh/config`, port forwarding, `scp`/`rsync`, hardening `sshd`. Managing remote Linux is a core job skill.
4. **Outside practice that covers what a Mac can't:**
   - [OverTheWire Bandit](https://overthewire.org/wargames/bandit/): Linux fundamentals over SSH
   - [pwn.college](https://pwn.college): x86-64 exploitation in an in-browser Linux workspace, with gdb
   - [HackTheBox](https://www.hackthebox.com) / [TryHackMe](https://tryhackme.com): Windows and Active Directory boxes, so Windows isn't a gap either
5. **Bonus skills your Mac gives you:**
   - macOS security for fleet, detection and IR work ([appendix](../appendix/macos-security.md))
   - ARM64 assembly and exploitation: phones, Macs, AWS Graviton

---

## 4. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `exec format error` running a Module 04 binary | You're in ARM64 Linux (A) | Use `make lab-shell` (B) or an amd64 machine |
| `make lab-image` very slow, or x86 programs crawl | Rosetta is off, so QEMU is emulating | Turn on Rosetta (§1.2) and rebuild |
| `setarch: failed to set personality` | Container seccomp profile blocks `personality()` | Use the Makefile targets, which pass `--security-opt seccomp=unconfined` |
| gdb hangs or can't set breakpoints on x86 binaries | ptrace under Rosetta/QEMU isn't reliable | Use environment C or pwn.college for gdb work |
| Module 03 setuid/permission labs behave oddly | Repo is on a shared `/Users/...` folder | Clone inside the VM's home directory |
| `pip install failed` in a lab | No network from the VM or container, or a corporate proxy | Check the network. Many labs fall back to the image's preinstalled packages |
| `Address already in use` | A previous lab server is still running | `pkill -f server.py`, or `ss -ltnp` to find it |
| Can't reach a lab server from Burp on the Mac | Labs bind `127.0.0.1` inside Linux | `ssh -L <port>:127.0.0.1:<port> lab@orb` |
| VM can't reach Ollama on the Mac | Ollama only listens on the Mac's loopback | Use `host.orb.internal`, or run Ollama in the VM (§1.6) |
