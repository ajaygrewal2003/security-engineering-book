# Project 05 — A Misuse-Resistant "Secure Envelope" Library + a Crypto Misuse Linter

## Problem statement

Engineers reach for crypto and reliably misuse it: ECB, reused nonces, `H(secret‖msg)` MACs, `==` on tags, `random` tokens, keys in code. Build two things that attack this at the source: (1) a small, opinionated **secure-envelope library** with APIs that are hard to misuse and encode good key management, and (2) a **crypto-misuse linter** that flags the dangerous patterns in a codebase. Together they are "paved road + guardrail", the pattern you'll use throughout Part VI.

## Requirements

### Must have — the library
1. **One obvious way** to do each task, built on a vetted backend (`cryptography`/libsodium/Tink), never raw primitives in user code:
   - `seal(plaintext, context) -> token` / `open(token, context) -> plaintext`: AEAD (XChaCha20-Poly1305 or AES-GCM-SIV, or AES-GCM with safe nonce handling), with the `context` bound as associated data and a version + key id in the header.
   - `mac(msg) / verify(msg, tag)`: HMAC-SHA256 with constant-time verify.
   - `hash_password / verify_password`: Argon2id with sane, tunable parameters and the standard encoded format; optional pepper from a KMS.
   - `random_token(nbytes)`: CSPRNG only.
   - `derive_keys(master, labels)`: HKDF with per-label separation.
2. **Nonce safety by construction:** the API never takes a nonce from the caller; it generates one (random XChaCha/SIV, or a counter it manages), so reuse is impossible by design.
3. **Key management built in:** keys come from a pluggable provider (`env` for dev, `KMS` for prod), with **envelope encryption** (per-message DEK wrapped by a KEK) and a **key id** in every token so rotation works. Rotating the KEK re-wraps DEKs without re-encrypting data.
4. **Versioned token format:** `vN.kid.<aead-ct>`; `open` validates the version and selects the key by `kid`; unknown versions/alg are rejected (no downgrade).
5. **Tests** include the five attacks from this module's labs, each asserting the library resists them (no ECB, nonce reuse impossible, length-extension N/A, constant-time verify, CSPRNG tokens).

### Must have — the linter
6. Rules (Semgrep and/or an AST pass) that flag: `modes.ECB`, unauthenticated CBC/CTR, hard-coded or caller-supplied nonces/IVs, `hashlib.*(secret + msg)` style MACs, fast-hash password storage, `random`/`Math.random`/`rand()` for secrets, `==`/`memcmp` on secrets/tags, `verify=False`/`CERT_NONE` (ties to Module 02), textbook/PKCS1v15 RSA, and keys that look hard-coded. Each finding: file:line, why it's dangerous, the fix (point at the library API).
7. Runnable on this book's own `vulnerable/` lab code as a test corpus (it should light up), and clean on the `patched/` code.

### Should have
8. SARIF output for GitHub code scanning; a pre-commit hook.
9. A "key rotation drill": encrypt data under KEK v1, rotate to v2, prove old data still opens and new data uses v2.
10. Benchmarks for the Argon2 parameters on your hardware with a recommendation.

### Nice to have
11. A **hybrid post-quantum** mode for `seal` (X25519 + ML-KEM) if your library supports it, behind the same API and version header.
12. A fuzzing harness that feeds `open` malformed/tampered tokens and asserts it always fails closed.

## Architecture sketch

```
   app code ──▶ secure_envelope API (seal/open/mac/verify/hash_password/random_token/derive_keys)
                     │ never exposes nonces or raw primitives
                     ├─ AEAD backend (libsodium/cryptography/Tink)
                     └─ key provider: env (dev) | KMS (prod) + envelope encryption (KEK→DEK), kid in header

   CI: crypto-misuse linter (Semgrep/AST) ──▶ SARIF ──▶ code scanning  (corpus: this repo's vulnerable/ vs patched/)
```

## Milestones

| # | Milestone | Done when |
|---|---|---|
| 1 | `seal/open` with versioned header + env key provider | Round-trips; tamper fails; context mismatch fails |
| 2 | `mac/verify`, `hash_password`, `random_token`, `derive_keys` | Each has tests mirroring labs 05.3-05.5 |
| 3 | KMS provider + envelope encryption + `kid` rotation | Rotation drill passes; old data still opens |
| 4 | Linter rules + run on the book's lab corpus | Flags all `vulnerable/`, clean on `patched/` |
| 5 | SARIF + pre-commit + CI | Findings show in code scanning |
| 6 | (stretch) hybrid PQC seal + fuzzing | Same API; fuzzer never gets a forged token to open |

## What a great version looks like

- The library makes the insecure thing *impossible to express* (no nonce parameter, no ECB option, no raw compare), not just discouraged.
- Every token/ciphertext is self-describing (version, kid) so rotation and migration are routine.
- The linter has near-zero false positives on the patched corpus and catches every lab vulnerability.
- A short "why each API is shaped this way" doc mapping each design choice to a misuse from this module.
- You threat-modeled the library (Module 01): what happens on key-provider outage (fail closed), partial rotation, malformed tokens, and a compromised KEK.

## How to talk about it in an interview

- "Most crypto bugs are misuse, so I built a misuse-resistant API plus a linter, the paved-road-and-guardrail pattern. The API has no way to reuse a nonce or pick ECB."
- Walk through envelope encryption and how `kid` makes rotation a non-event.
- Pick one lab attack and show the library's test that proves it can't happen.
- Discuss the agility/downgrade tension and how the versioned header plus a strict allowlist resolves it, including the hybrid PQC path.
