# Lab 23.3: Model artifact signing: from checksums to pinned-key signed manifests

**Difficulty:** Intermediate · **Time:** 60 min · **Needs:** `cryptography` (test.sh creates a venv if missing; falls back to HMAC offline)

## Goal
A model bundle (`model.safetensors`, `config.json`) is downloaded from a mirror. The vulnerable
verifier checks a `checksums.sha256` file **shipped inside the same bundle**. The attacker
controls the mirror, so they get to write both the weights and the checksums. You'll get four
bad bundles accepted, then build a verifier that accepts only the genuine, current,
untampered model:

| Attack | Vulnerable | Patched control |
|---|---|---|
| A1 tamper weights, recompute digests | accepted | manifest signature (Ed25519) |
| A2 re-sign with attacker key, ship attacker's `publisher.pub` | accepted | **pinned** publisher keys, never from the bundle |
| A3 rollback to a genuinely signed old version | accepted | monotonic version state (anti-rollback, as in TUF) |
| A4 add `modeling_acme.py` (runs under `trust_remote_code`) | accepted | exact file-set match |

## Steps
1. `bash test.sh` once (it handles the venv), then `python3 exploit/exploit.py vulnerable`.
2. In `patched/verify.py`, `publish()` writes a canonical-JSON manifest of
   `{name, version, files: {path: sha256}}` and an Ed25519 signature over its exact bytes.
3. `verify_bundle()` must, **in this order**: verify the signature under a pinned key, check the
   name, check the exact file set, check every digest, then enforce `version ≥ last_seen`.
4. `bash test.sh`.

<details><summary>Hint: why verify the signature before parsing the manifest?</summary>

Parsing attacker-controlled input before authenticating it expands your attack surface
(parser bugs, ambiguity such as duplicate JSON keys). Verify the bytes, then parse exactly those
bytes. Never re-serialize and verify the re-serialization.
</details>

<details><summary>Solution</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

See `patched/verify.py`. The core:
```python
if not any(_verify_sig(k, data, sig) for k in trusted_keys):   # pinned keys only
    raise ValueError(...)
m = json.loads(data)
...
if set(on_disk) != set(m["files"]): raise ...
if m["version"] < state.get(name, 0): raise ...                 # anti-rollback
```
</details>

## Why the patch works
Integrity comes from a key the attacker doesn't have, and trust in that key comes from
configuration, not from the artifact. The manifest covers *every* file, so additions are
caught. Version state stops replay of genuinely signed but vulnerable releases.

**Doesn't cover:** a compromised **publisher** (their CI or signing key): signing proves who
published, not that it's safe. Pair it with provenance (SLSA build attestations: which source,
which pipeline, which dataset) and scanning (Lab 23.1). Freeze attacks (the mirror serves
nothing new) need expiry timestamps (TUF's `timestamp` role). Key management is the hard
part: prefer Sigstore keyless signing, where the "key" is a short-lived certificate bound to an
OIDC identity (e.g. `https://github.com/acme/models/.github/workflows/release.yml@refs/tags/v2`)
and recorded in the Rekor transparency log. That's what OpenSSF `model_signing` (v1.0, 2025)
and NVIDIA/Google's NGC/Kaggle model signing do.

> **Offline fallback:** if `cryptography` can't be installed, the lab uses HMAC-SHA256. That
> demonstrates the workflow, but it's **symmetric**: anyone who can verify can also sign. The
> test output prints which backend ran.

## Detection idea
Log every verification failure with the reason and the mirror. `signature not valid` from a
mirror that usually serves valid bundles means the mirror is compromised. Alert on `rollback`
too: it's almost never accidental.

## Running against a real model
No LLM is involved. Try the real tool: `pip install model-signing`, then
`model_signing sign <dir>` / `model_signing verify <dir> --identity ... --identity_provider ...`
on a small Hugging Face model directory, and tamper a file to see it fail.

## Stretch goals
- Add an `expires` field and reject stale manifests (freeze attack).
- Add an in-toto/SLSA provenance statement (dataset digest + training commit) to the manifest
  and verify it against a policy.
- Implement threshold signing (2 of 3 release keys) as TUF does for root metadata.
