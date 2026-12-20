# Project 03 — Host & Container Hardening Auditor with Runtime Telemetry

## Problem statement

Teams ship Linux hosts and container images with the same handful of misconfigurations: services running as root, broad sudo rules, extra capabilities, missing seccomp, world-writable paths in PATH, secrets in environment variables. Build a tool that **audits** hosts and images against a hardening baseline, **explains** each finding with its escalation path and fix, and **watches** at runtime for the behaviors those misconfigurations enable.

## Requirements

### Must have
1. **Static audit** (extend lab 03.3's `privesc_audit.py`), runnable against a live host (read-only) or a mounted image root (`--root`):
   - accounts, `/etc/passwd`/`shadow`/`sudoers` permissions, sudo rules (shell-capable binaries, wildcards, `env_keep`)
   - cron, systemd units and timers, and the writability of everything they execute
   - setuid/setgid binaries vs an allowlist; file capabilities
   - PATH directories in all privileged contexts
   - sysctl baseline (section 12 of the chapter)
   - systemd unit hardening score (parse unit files; compare to `systemd-analyze security`)
2. **Container image audit:** given an OCI image (export with `docker save` or `skopeo`), unpack layers safely (watch for path traversal and symlinks in tar entries!), then audit the root fs plus the image config: `User`, `ExposedPorts`, env vars that look like secrets, presence of shells/package managers.
3. **Kubernetes manifest audit:** `securityContext` (runAsNonRoot, allowPrivilegeEscalation, capabilities, seccompProfile, readOnlyRootFilesystem), hostPath/hostPID/hostNetwork, privileged.
4. **Reports:** severity, evidence, why it matters (the escalation path), and the fix, as text, JSON and SARIF.

### Should have
5. **Runtime telemetry** with eBPF (bpftrace scripts or libbpf/BCC):
   - a privileged process `execve`s a binary from a world-writable directory
   - setuid/setgid bit or file-capability changes
   - writes to `/etc/passwd`, `/etc/shadow`, `/etc/sudoers*`, cron directories
   - `open()` that follows a symlink in a sticky world-writable directory, by a root process
6. **Detection tests:** reproduce each behavior in a disposable VM (like the labs) and assert that exactly one alert fires.

### Nice to have
7. Auto-generate a seccomp profile from a recorded strace/eBPF trace of a test run, and a minimal systemd unit hardening block.
8. Fleet mode: an osquery pack with the same checks.

## Architecture sketch

```
  host / image root / k8s yaml
        │
   collectors ──▶ facts (JSON) ──▶ rules (python, unit-tested) ──▶ findings ──▶ text/JSON/SARIF
                                                                       │
  eBPF probes ──▶ events ──▶ runtime rules ──▶ alerts ─────────────────┘
```

## Milestones

| # | Milestone | Done when |
|---|---|---|
| 1 | Port the lab auditor into a package with rule modules and tests | Lab fake trees produce the same findings |
| 2 | Safe OCI image unpacking + image config audit | A test image with a malicious tar entry (`../../etc/x`) is unpacked safely and flagged |
| 3 | systemd + sysctl + K8s manifest checks | Scores match `systemd-analyze security` within reason |
| 4 | SARIF output + CI integration | Findings appear in GitHub code scanning for a Dockerfile repo |
| 5 | eBPF runtime rules + reproducible detection tests | Each runtime rule has a test in a VM |
| 6 | Seccomp profile generator | Generated profile runs the test suite of a sample app |

## What a great version looks like

- Every finding explains the mechanism in one sentence and gives a copy-pasteable fix.
- Near-zero false positives on a stock Ubuntu/Debian server and a distroless image.
- The image unpacker is itself hardened (you threat-modeled it: tar bombs, symlink and hard-link entries, device files, absurd sizes).
- Runtime detections are tested, not just written.

## How to talk about it in an interview

- "I turned the classic privesc checklist into tested rules that run in CI against images and manifests, and paired each misconfiguration with a runtime detection for the behavior it enables."
- Go deep on one mechanism: why `openat` + `fstat` fixes TOCTOU, why the docker group is root, why `no_new_privs` neutralizes setuid binaries.
- Discuss trade-offs: static vs runtime, allowlists for setuid binaries per distro, eBPF overhead, and what containers can't protect against (shared kernel).
