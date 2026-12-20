# Project 23: Model Supply-Chain Gate ("Sigstore + scanner + policy for models")

## Problem statement

Teams pull models from public hubs as casually as they once pulled `latest` Docker images. Security
teams can't answer basic questions: which models are we running, where did they come from, are
any of them pickles that execute code, were they modified after we evaluated them? Build a
**model supply-chain gate**: an intake service that fetches, converts, scans, evaluates and signs
models into an internal registry, plus a deploy-time verifier that refuses anything that didn't
come through the gate.

## Requirements

### Must have
1. **Intake CLI/service:** `gate intake hf://org/model@<sha>` downloads into a sandbox (container
   with no egress except the hub, read-only rootfs), records source, commit, license and file hashes.
2. **Format policy:** accept safetensors/GGUF/ONNX (without custom ops); convert pickle-based
   checkpoints to safetensors inside the sandbox using an allowlisting unpickler (extend Lab 23.1),
   or reject with a reason.
3. **Static analysis:** pickle opcode analysis (globals, REDUCE targets, fail closed on parse
   errors), `trust_remote_code` detection, chat-template review (flag anything beyond formatting:
   imports, attribute access patterns, unusual filters), suspicious file types, size anomalies.
4. **Signing:** produce an OpenSSF model-signing compatible manifest and signature (Sigstore
   keyless via the CI identity, or a KMS key for offline mode).
5. **Deploy-time verifier:** a library and a Kubernetes admission webhook (or init container) that
   verifies signature + identity policy + file set + version floor before a model is loaded.
6. **Inventory:** every intaken model with ML-BOM (CycloneDX) output.

### Should have
7. **Behavioural eval stage:** pluggable evals (capability smoke tests, safety refusals, simple
   trigger-probing for backdoors: run prompts with rare-token insertions and look for
   divergence).
8. **Data provenance mode:** snapshot + hash datasets and record them in training attestations
   (in-toto/SLSA provenance format).
9. **Re-scan on rule updates** and alert on previously accepted models that now match.

### Nice to have
10. Hub monitoring: alert when a pinned upstream repo is deleted/re-registered (namespace reuse)
    or force-pushed.
11. A VS Code / notebook extension that warns on `torch.load`, `trust_remote_code`,
    `allow_pickle=True` and unpinned `from_pretrained`.

## Architecture sketch
```
 request ─► intake worker (sandbox) ─► fetch@sha ─► convert ─► scan ─► eval ─► sign ─► registry
                │                                                         │            │
                └── evidence: hashes, scan report, eval results ──► ML-BOM + attestation store
 deploy ─► admission webhook / loader hook ─► verify(sig, identity, files, version) ─► allow/deny
```

## Milestones
1. **Week 1:** intake + hashing + format policy + pickle analyzer (with a corpus of benign and
   malicious test pickles, including Lab 23.1's evasions).
2. **Week 2:** conversion in sandbox, chat-template and remote-code checks, ML-BOM output.
3. **Week 3:** signing + verifier library + admission webhook; anti-rollback.
4. **Week 4:** eval stage, data provenance attestations, docs, threat model of the gate.

## What a great version looks like
- Fails closed everywhere (unparseable = rejected), with clear human-readable reasons.
- A test corpus of real-world-style malicious samples (built safely, benign payloads) and a
  report of detection results, including known limitations.
- Deploy-time verification that adds < 1 s for multi-GB models (stream hashing, caching by digest).
- Clear story for keys/identities and for emergency revocation of a model version.

## How to talk about it in an interview
"I treated models like container images: nothing runs unless it came through a gate that
records provenance, removes executable formats, and signs the result with our pipeline's
identity. The scanner is defense in depth; the real control is converting to a code-free format
in a sandbox and verifying signatures at load time." Be ready to discuss why denylist scanners
fail, the limits of backdoor detection, and how you'd handle a vendor that only ships pickles.
