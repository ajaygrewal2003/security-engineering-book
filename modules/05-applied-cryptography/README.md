# Module 05 — Applied Cryptography

> Almost nobody breaks modern crypto by breaking the math. AES, SHA-256 and X25519 are not the weak point. People break crypto by **misusing** it: ECB where they needed an AEAD, a nonce reused, a MAC built by concatenating a secret with a hash, `==` to compare a tag, `random` to make a token, a key hard-coded in the repo. As a software engineer you will reach for crypto to protect tokens, cookies, passwords, files and messages, and the difference between a secure design and a catastrophic one is usually a single API choice. This module teaches cryptography the way attackers see it: the primitives and their contracts, the misuse patterns that break those contracts, and the construction and key-management choices that hold up. You will exploit ECB, a CBC padding oracle, SHA-256 length extension, a timing-unsafe comparison and a predictable token, and patch each one.

## Learning objectives

- **Choose** the right primitive for a goal (confidentiality, integrity, authenticity) and explain its security contract.
- **Explain and exploit** AES mode misuse: ECB patterns and cut-and-paste, CBC padding oracles and malleability, CTR/GCM nonce reuse.
- **Explain and exploit** SHA-256 length extension, and know why HMAC fixes it.
- **Explain** password hashing (bcrypt/scrypt/Argon2, salts, pepper) and KDFs, and why fast hashes are wrong for passwords.
- **Explain and exploit** a timing side channel in comparison, and fix it with constant-time code.
- **Explain and exploit** predictable randomness, and use a CSPRNG correctly.
- **Explain** RSA, ECDH, signatures and PKI at an engineering level, and their common pitfalls.
- **Design** key management: generation, storage (KMS/HSM), envelope encryption, rotation, and crypto agility including the post-quantum transition (ML-KEM/ML-DSA).

## Prerequisites

- Modules 01, 02 (TLS gave you a working example of these primitives composed correctly).
- Python 3. The ECB and CBC labs use the `cryptography` package via a venv (pypi reachable); the rest are stdlib.
- No heavy math. We treat primitives as black boxes with contracts.

---

## 1. Mental model: primitives are contracts; misuse breaks the contract

Think of each primitive as an API with a **security contract** and **preconditions**. Use it within its contract and it's secure; violate a precondition (reuse a nonce, use a key for two purposes, compare in variable time) and it fails, often completely and silently.

```
  Goal                         Primitive                      Precondition you must not break
  ──────────────────────────   ────────────────────────────   ─────────────────────────────────────
  Confidentiality + integrity  AEAD (AES-GCM, ChaCha20-        unique nonce per key; verify tag before use
   of a message                 Poly1305)
  Integrity/authenticity        HMAC, Poly1305, signatures     constant-time verify; right key per purpose
   (symmetric)
  Authenticity to 3rd parties   digital signature (Ed25519,    verify the whole structure; bind context
                                 ECDSA, RSA-PSS)
  Key agreement                 ECDH (X25519)                  authenticate the peer's key (else MITM)
  Password storage              Argon2id / scrypt / bcrypt     per-user salt; high cost; never a fast hash
  Derive keys from a secret     HKDF (from high-entropy),      distinct info/labels per derived key
                                 Argon2/PBKDF2 (from passwords)
  Random tokens/keys/nonces     CSPRNG (secrets, urandom)      never a PRNG seeded with time/pid/counter
```

Two rules underlie almost everything:

1. **Don't roll your own.** Not the algorithms, and not the *constructions*. Use `libsodium`/`cryptography`/`tink`/the platform KMS, and use misuse-resistant high-level APIs (`SecretBox`, `AESGCM`, `Fernet`, signed tokens) rather than wiring ciphers and MACs together yourself.
2. **Encrypt-then-MAC, or just use an AEAD.** Unauthenticated encryption is almost always a bug (lab 05.2 shows why). Authenticate before you act on data.

> **Interview tip:** When asked "how would you encrypt X?", the strong answer names an AEAD, states how nonces are generated and never reused, where the key lives (a KMS, not the code), and how it's rotated. The weak answer names a cipher and a mode and stops there.

---

## 2. Symmetric encryption and AES modes

AES is a 128-bit **block cipher**: it maps a 16-byte block to a 16-byte block under a 128/192/256-bit key. A *mode of operation* turns that into something that encrypts arbitrary-length messages. The mode is where the security lives.

### 2.1 ECB — never use it

ECB encrypts each 16-byte block independently: `C_i = E_k(P_i)`.

```
 plaintext blocks:  [P0][P1][P0][P2]
 ECB ciphertext:    [X ][Y ][X ][Z ]     identical plaintext blocks → identical ciphertext
```

Consequences: it leaks equality and structure (the famous ECB-encrypted penguin image is still recognizable), and blocks can be cut and pasted between ciphertexts because nothing binds them together.

**Exploit (lab 05.1):** a token is `AES-ECB("name=<u>&id=1000&role=user")`. The attacker uses the issuing function to (1) produce a ciphertext block that decrypts to `admin`+padding and (2) align a token so `user` + padding sits alone in the final block (`role=` ends the block before it), then splices the admin block in. The server decrypts `...&role=admin`.

**Patch:** AES-256-GCM (an AEAD). The tag binds the whole message; a spliced ciphertext fails verification.

### 2.2 CBC — malleable, and padding oracles

CBC chains blocks: `C_i = E_k(P_i XOR C_{i-1})`, `C_{-1}=IV`. Decryption: `P_i = D_k(C_i) XOR C_{i-1}`.

Two problems with *unauthenticated* CBC:
- **Malleability:** flipping a bit in `C_{i-1}` flips the same bit in `P_i` (while corrupting `P_{i-1}`). An attacker can flip chosen plaintext bits without the key.
- **Padding oracle:** CBC needs padding (PKCS7) to reach a block boundary. If the receiver reveals whether padding was valid (via an error, a timing difference, or any observable behavior), the attacker decrypts the whole message without the key.

**Exploit (lab 05.2):** using only a `valid/invalid-padding` bit, recover `D_k(C_i)` one byte at a time by forging the previous block to produce padding `0x01`, then `0x02 0x02`, and so on, then XOR with the real previous block to get plaintext. Real oracles were HTTP status codes (padding-oracle attacks on ASP.NET, JSF), SSL (POODLE), and timing (Lucky13).

```
 P_i[15] recovered when forged C'[15] makes decrypted last byte = 0x01:
    D_k(C_i)[15] = C'[15] XOR 0x01 ;  P_i[15] = D_k(C_i)[15] XOR C_{i-1}[15]
 then force 0x02, solve byte 14, ... up the block. ~256 tries/byte, no key.
```

**Patch:** AES-GCM. Integrity is checked first; there is no padding to probe; tampered input fails with one uninformative error.

### 2.3 CTR, GCM, and the nonce rule

**CTR** turns AES into a stream cipher: `C_i = P_i XOR E_k(nonce || counter)`. **GCM** = CTR for confidentiality + GHASH for a fast authentication tag = an AEAD. ChaCha20-Poly1305 is the equivalent built from a stream cipher and Poly1305 (preferred where AES has no hardware acceleration, and constant-time by construction).

The **non-negotiable precondition** for CTR/GCM is a **unique nonce per key**:
- **Two messages, same (key, nonce):** the keystream repeats, so `C1 XOR C2 = P1 XOR P2`. XOR away the keystream and you get the plaintext relationship (two-time pad). Confidentiality is gone.
- **GCM specifically:** nonce reuse also leaks the **authentication key** `H`, letting the attacker forge *arbitrary* messages (the "forbidden attack"; demonstrated against real HTTPS servers with faulty nonces).

```
 nonce reuse in CTR/GCM:
   C1 = P1 XOR KS ;  C2 = P2 XOR KS   →   C1 XOR C2 = P1 XOR P2   (keystream cancels)
```

Generating nonces: a random 96-bit nonce is safe up to ~2^32 messages per key (NIST SP 800-38D's limit, which keeps the chance of any repeat below about 2^-32; the birthday point, where a repeat becomes likely, is ~2^48); beyond that, use a counter or a KDF-derived nonce, or use a misuse-resistant mode (**AES-GCM-SIV**, XChaCha20-Poly1305's 192-bit random nonce). Never let the nonce come from the message content or a low-entropy source.

**Worked nonce-reuse recovery (CTR/GCM):** suppose a buggy service encrypts two messages with the same key and nonce and you capture both ciphertexts. The keystream `KS = E_k(nonce‖ctr)` is identical, so:

```
 C1 = P1 XOR KS
 C2 = P2 XOR KS
 ───────────────  XOR the two ciphertexts:
 C1 XOR C2 = P1 XOR P2      (the key and keystream vanish)
```

Now you have the XOR of two plaintexts. If you know (or can guess) part of one, you immediately get the same bytes of the other: `P2[i] = (C1 XOR C2)[i] XOR P1[i]`. With two English messages, classic "crib-dragging" (sliding a probable word like `" the "` along and keeping positions that produce sensible text in both) recovers both without the key. If one message is known entirely (a fixed header, a template response), the other falls out completely. For **GCM** specifically, nonce reuse additionally exposes the polynomial authentication key `H`, after which the attacker forges valid tags for *arbitrary* ciphertexts. This is why the nonce precondition is not a nicety; one reused nonce can unravel confidentiality *and* integrity for every message under that key.

### 2.4 Choosing a mode

| Mode | Confidentiality | Integrity | Nonce sensitivity | Use it? |
|---|---|---|---|---|
| ECB | poor (leaks patterns) | none | n/a | Never |
| CBC | yes (if IV random) | **none** (needs separate MAC) | IV must be unpredictable | Only encrypt-then-MAC, legacy |
| CTR | yes | none | catastrophic reuse | Only as part of an AEAD |
| **GCM** | yes | yes (AEAD) | catastrophic reuse | Yes, with nonce discipline |
| **ChaCha20-Poly1305** | yes | yes (AEAD) | catastrophic reuse | Yes (great without AES-NI) |
| **XChaCha20-Poly1305** | yes | yes | 192-bit random nonce, safe | Yes (random nonces) |
| AES-GCM-SIV | yes | yes | nonce-misuse resistant | Yes (if available) |

Default for "encrypt this": a vetted AEAD via a high-level library. Pass context as **associated data** (AD) so ciphertext can't be replayed in a different context (e.g. AD = user id + purpose + version).

---

## 3. Hashing, MACs and length extension

### 3.1 Cryptographic hashes

A hash `H` maps arbitrary input to a fixed digest with: **preimage resistance** (given `h`, can't find `m`), **second-preimage resistance**, and **collision resistance** (can't find `m1≠m2` with `H(m1)=H(m2)`). Collision resistance has a birthday bound of `2^(n/2)`, so 256-bit hashes give 128-bit collision security.

| Hash | Status |
|---|---|
| MD5 | Broken (collisions trivial; used in real attacks like Flame). Never for security. |
| SHA-1 | Broken (SHAttered, 2017; chosen-prefix 2020). Retire. |
| SHA-256 / SHA-512 | Secure; SHA-256 is the workhorse. Merkle-Damgard (length-extendable). |
| SHA-512/256, SHA-3 (Keccak) | Secure; **not** length-extendable. SHA-3 is a sponge. |
| BLAKE2 / BLAKE3 | Secure, fast, keyed modes; BLAKE3 is parallel. Not length-extendable. |

Hashes give integrity only against *accidental* change, not against an attacker (who can recompute the hash). For attacker-resistant integrity you need a **key**: a MAC or a signature.

### 3.2 MACs and the length-extension trap

A **MAC** proves a message came from someone holding the key and wasn't modified. The wrong way is the "secret-prefix MAC" `H(secret || msg)`.

**Exploit (lab 05.3):** SHA-256 is Merkle-Damgard, so the digest *is* the internal state after absorbing `secret||msg||padding`. Given one `(msg, tag)`, an attacker loads a SHA-256 engine to that state and appends glue padding plus a chosen suffix, producing a valid tag for `secret || msg || glue || suffix` **without the key**. Real victims: Flickr's API signature (2009, which used MD5, also Merkle-Damgard), several others.

**Patch:** **HMAC** = `H((K⊕opad) || H((K⊕ipad) || m))`. The outer hash defeats extension. Also use a non-length-extendable hash (SHA-3, BLAKE2/3) if you must build something custom, but HMAC is the interoperable standard. For symmetric message authentication inside an AEAD, you already get a MAC (GCM's tag, Poly1305).

MAC vs signature: a MAC is symmetric (verifier can also forge, so it can't prove origin to a third party); a **signature** is asymmetric (only the private-key holder can sign; anyone can verify), which gives non-repudiation.

---

## 4. Password hashing and KDFs

Passwords are low-entropy secrets that humans reuse. Storing them requires a hash that is **slow and salted**, the opposite of a general-purpose hash.

```
 WRONG: store sha256(password)            → GPUs try tens of billions/sec; rainbow tables
 WRONG: store sha256(salt || password)    → salt stops rainbow tables but it's still too fast
 RIGHT: store argon2id(password, salt, m, t, p)   → tunably slow + memory-hard
```

| Function | Type | Notes |
|---|---|---|
| **Argon2id** | memory-hard | Current first choice (PHC winner). Tune memory (e.g. 19-64 MiB+), iterations, parallelism. |
| **scrypt** | memory-hard | Good; tune N, r, p. |
| **bcrypt** | CPU-hard | Fine; cost factor ≥ 12; 72-byte input cap (pre-hash long inputs carefully). |
| **PBKDF2** | iteration-based | Only where required (FIPS); high iteration count; not memory-hard, so GPU-friendly. |

Essentials:
- **Per-user random salt** (stored with the hash) so identical passwords hash differently and rainbow tables don't apply. The standard encodings (`$argon2id$...`, `$2b$...`) embed salt and parameters.
- **Pepper** (optional): a secret added to all passwords, stored separately from the database (in a KMS/HSM or app config), so a DB-only leak isn't crackable. Implement as HMAC(pepper, password) before the slow hash, or as encryption of the hash.
- **Tune cost** to your hardware (e.g. ~250 ms per hash) and raise it over time.
- **Constant-time verify** the comparison of the derived hash (the libraries do this).
- Consider moving auth to **passkeys/WebAuthn** (Module 09) so you store public keys, not password hashes at all.

**KDFs for keys:** derive multiple keys from one secret with **HKDF** (extract-then-expand) using a distinct `info`/label per key, so a single key compromise doesn't spread and keys for different purposes are independent. Derive keys *from passwords* with Argon2/scrypt/PBKDF2 (never HKDF, which assumes high-entropy input).

---

## 5. Randomness

Cryptography needs unpredictable randomness for keys, nonces, IVs, salts, tokens, session IDs and OTPs.

- **CSPRNG:** `secrets`/`os.urandom`/`random.SystemRandom` (Python; plain `random.getrandbits` is the Mersenne Twister), `crypto.randomBytes` (Node), `SecureRandom` (Java), `/dev/urandom`/`getrandom(2)`. Unpredictable; no recoverable state.
- **NOT random enough:** `random`/`mt19937` (Mersenne Twister), `rand()`, `Math.random()`. These are statistical PRNGs: deterministic, and their state is recoverable from outputs (624 MT outputs reconstruct the whole state).

**Exploit (lab 05.5):** a reset token is `random.Random(int(time.time())).getrandbits(128)`. Knowing the approximate issue time, the attacker regenerates it by trying each second in a window. Even without the time, leaked MT outputs let you predict all future ones (`randcrack`).

**Patch:** `secrets.token_hex(16)`. No guessable seed, no recoverable state, 2^128 to guess.

> **In production:** `getrandom(2)` blocks until the kernel pool is seeded (early boot / VMs / containers can be a concern); use the blocking interface for key generation. Never "stir in" `time`/`pid` thinking it helps. Seed is a non-concept for a properly used OS CSPRNG.

---

## 6. Timing and other side channels

Cryptographic code must run in time (and with memory/cache behavior) independent of secrets. Otherwise an attacker measures the leak.

**Exploit (lab 05.4):** comparing a submitted tag to the real one with `==` exits at the first mismatch, so the time grows with the number of correct leading bytes. The attacker recovers the secret byte by byte (256*n instead of 256^n). Remote timing attacks are practical (Brumley-Boneh extracted RSA keys over a network; Lucky13 against TLS CBC).

**Patch:** `hmac.compare_digest` (or `crypto_verify`, `subtle.ConstantTimeCompare`, `MessageDigest.isEqual`): compare all bytes, accumulate differences, no data-dependent branch.

Other side channels to know: non-constant-time big-integer math (RSA/ECDSA without blinding), cache-timing on table-based AES (use AES-NI), branch prediction, power/EM (hardware), and padding/error-message differences (section 2.2). The defense is constant-time, data-oblivious code and vetted libraries that implement it.

---

## 7. Public-key cryptography

Asymmetric crypto solves two problems symmetric crypto can't: agreeing on a key with someone you've never shared a secret with, and proving authorship to third parties.

### 7.1 RSA

Security rests on the hardness of factoring `n = p·q`. Uses:
- **Encryption:** only with **OAEP** padding. **PKCS#1 v1.5 encryption** is a padding-oracle minefield (Bleichenbacher 1998, ROBOT 2017) — avoid. In practice, don't RSA-encrypt data; use hybrid encryption (RSA/ECIES to wrap a symmetric key).
- **Signatures:** use **RSA-PSS**, not PKCS#1 v1.5 signatures where avoidable.
- Keys ≥ 2048 bits (3072 for longer-term). Never reuse a key for both encryption and signing. Textbook (unpadded) RSA is deterministic and malleable — never use it.

### 7.2 Elliptic curves

Same security as RSA with far smaller keys (256-bit ECC ≈ 3072-bit RSA), because the elliptic-curve discrete-log problem is harder per bit.
- **ECDH / X25519:** key agreement. Both sides derive a shared secret from their private key and the peer's public key, then run it through a KDF. **You must authenticate the peer's public key** (certificate, pinned key, known identity) or you're agreeing a key with the MITM (Module 02).
- **Signatures:** **Ed25519** (fast, deterministic, misuse-resistant, no nonce pitfalls) is the modern default; **ECDSA** (P-256) is widely used but needs a unique random nonce per signature — nonce reuse or bias leaks the private key (the PlayStation 3 / Sony ECDSA fail used a constant nonce; biased nonces broke many implementations).

### 7.3 Signatures in practice

A signature binds a message to a key: sign `H(message)` with the private key; anyone verifies with the public key. Pitfalls: verify the *entire* structure and the right fields (JWT `alg:none` and algorithm-confusion attacks, Module 09); bind context/domain separation so a signature from one protocol can't be replayed in another; and watch canonicalization (sign exactly the bytes you verify).

### 7.4 PKI

Public keys are only useful if you know whose they are. **PKI** binds keys to identities with certificates signed by CAs, validated up to a trust anchor (Module 02 covered X.509 validation, Certificate Transparency and CAA in depth). For internal services, a private CA / service mesh issues short-lived certs (Module 15). The hard part of PKI is always revocation and key rotation, not the signatures.

---

## 8. Key management

The algorithms are the easy part. **Key management is where real systems fail**: keys in git, in environment variables, in images, never rotated, shared across environments.

### 8.1 Lifecycle

```
 generate (CSPRNG/HSM) → distribute → store (KMS/HSM, never in code) → use → rotate → revoke → destroy
```

### 8.2 Where keys live

| Option | What it is | Use |
|---|---|---|
| **KMS** (AWS KMS, GCP KMS, Azure Key Vault) | Managed service; keys never leave; you call encrypt/decrypt/sign | Default for cloud; envelope encryption |
| **HSM** (CloudHSM, on-prem) | Hardware key store, FIPS 140-2/3 | Root CAs, highest-assurance keys |
| **Secrets manager** (Vault, Secrets Manager) | Stores and leases secrets/creds | App secrets, dynamic DB creds |
| Env vars / files | Plaintext on the host | Last resort; at least scope and rotate |
| In code / git | — | Never. Scan for it (Module 12). |

### 8.3 Envelope encryption

Don't ship bulk data to the KMS. Instead: the KMS holds a **key-encryption key (KEK)**; you generate a random **data-encryption key (DEK)** locally, encrypt your data with the DEK (AES-GCM), ask the KMS to encrypt the DEK with the KEK, and store the wrapped DEK next to the ciphertext.

```
 data ──AES-GCM(DEK)──▶ ciphertext
 DEK  ──KMS.Encrypt(KEK)──▶ wrapped DEK   (stored alongside ciphertext)
 decrypt: KMS.Decrypt(wrapped DEK)→DEK, then AES-GCM-decrypt the data
```

Benefits: the KEK never leaves the KMS, you can rotate the KEK without re-encrypting data (re-wrap DEKs), per-object DEKs limit blast radius, and audit logs record every KEK use.

### 8.4 Rotation and revocation

Rotate on a schedule and on suspicion of compromise. Design so rotation is cheap: key **versions/ids** in your ciphertext/token headers (so you can decrypt old, encrypt new), overlapping validity, and the ability to re-wrap DEKs. "Crypto-shredding" (deleting a key to make data unrecoverable) is a useful deletion primitive for per-tenant keys.

---

## 9. Crypto agility and post-quantum

**Crypto agility** is the ability to change algorithms without re-architecting: version/algorithm identifiers in every ciphertext, token and protocol message; abstractions that let you swap primitives; and an inventory of where crypto is used. TLS has it (cipher suite negotiation); your token format should too (a `kid` and `alg`, validated against an allowlist, never trusting the token's own claim blindly — Module 09).

There's a tension: agility enables downgrade attacks and misconfiguration (export-grade suites, `alg:none`). WireGuard chose *no* agility deliberately (Module 02). The resolution: be agile at the *deployment* layer (you can roll forward) but pin a single strong choice at runtime and never negotiate down.

**Post-quantum:** a large quantum computer would break RSA and ECC (Shor's algorithm) and halve symmetric security (Grover, so use AES-256, SHA-384+). The response, now standardized by NIST (2024):
- **ML-KEM** (FIPS 203, from CRYSTALS-Kyber): key encapsulation, replaces/augments ECDH.
- **ML-DSA** (FIPS 204, from CRYSTALS-Dilithium) and **SLH-DSA** (FIPS 205, SPHINCS+, hash-based): signatures.

The near-term worry is **"harvest now, decrypt later"**: adversaries record encrypted traffic today to decrypt once quantum computers arrive. The mitigation is **hybrid** key exchange (classical X25519 **and** ML-KEM together, so you're safe if either holds), already shipping in TLS (X25519MLKEM768) and SSH. Signatures are less urgent (you can't retroactively forge). For an engineer now: use AES-256 and SHA-384+ for long-lived secrets, keep crypto agile, and adopt hybrid KEMs as your libraries offer them.

---

## 10. Putting it together: designing a secure channel/token

Most real tasks are a composition: "store this blob encrypted", "give the client a tamper-proof token", "protect messages between two services". Walk the decisions in order and you'll avoid every lab's bug:

1. **What property do I need?** Confidentiality, integrity, authenticity, or a combination. If you only need integrity/authenticity, don't encrypt, use a MAC or signature. If you need both, use an AEAD. If third parties must verify, use a signature, not a MAC.
2. **Symmetric or asymmetric?** If both ends share (or can be given) a key, symmetric (AEAD/HMAC) is simpler and faster. If you must agree a key with a stranger, do authenticated key agreement (ECDH + certificate/pinned key), then switch to symmetric, exactly what TLS does (Module 02).
3. **Pick the AEAD and nonce strategy.** XChaCha20-Poly1305 or AES-GCM-SIV if you want random nonces with no counter bookkeeping; AES-GCM if you can guarantee unique nonces (a counter, or random with a message budget). The API should generate the nonce, never the caller.
4. **Bind the context.** Put purpose, version, key id, audience and (for tokens) expiry into associated data or the signed payload, so a value can't be replayed in another context or downgraded.
5. **Where do keys live and how do they rotate?** A KMS/HSM with envelope encryption; a `kid` in every ciphertext/token so you can decrypt old and issue new during rotation; a strict `alg`/version allowlist so nothing can be downgraded.
6. **Verify before you act, in constant time.** Check the tag/signature first; compare with `compare_digest`; reject unknown versions/algorithms.

A concrete "encrypt a record at rest" recipe: generate a per-record DEK from the CSPRNG, `AESGCM(DEK).encrypt(nonce, plaintext, aad=purpose‖tenant‖version)`, wrap the DEK with the KMS KEK, store `version‖kid‖nonce‖wrapped_dek‖ciphertext`. To read: unwrap the DEK via KMS, verify+decrypt. To rotate the KEK: re-wrap DEKs (no data re-encryption). To delete a tenant irreversibly: destroy their KEK (crypto-shredding). This single pattern, built on a vetted library, sidesteps ECB, nonce reuse, padding oracles, length extension, timing bugs and weak randomness all at once, which is the whole point of the module project.

## Defense-in-depth summary

| Control | Layer | Stops what | Does NOT stop what |
|---|---|---|---|
| Use an AEAD (GCM/ChaCha20-Poly1305) | Primitive | Tampering, padding oracles, ECB splicing, malleability | Nonce reuse; key compromise; replay without AD binding |
| Unique nonce per key (or SIV/XChaCha) | Usage | Keystream reuse, GCM key recovery | Weak key; bad randomness |
| Associated data = context | Usage | Replaying ciphertext in another context | Attacks within the same context |
| HMAC / signatures (not `H(secret‖m)`) | Construction | Length-extension forgery; tampering | Key leakage; wrong-key-for-purpose |
| Argon2id/scrypt/bcrypt + salt (+pepper) | Storage | Offline cracking, rainbow tables | Online guessing (needs rate limiting/MFA); phishing |
| CSPRNG for all secrets | Usage | Predicted tokens/keys/nonces | Leaked secrets; reuse |
| Constant-time compare/crypto | Implementation | Timing recovery of tags/keys | Logic bugs; other side channels (power/EM) |
| Authenticate peer keys (certs/pinning) | Protocol | MITM on ECDH | Compromised endpoint; mis-issued cert |
| KMS/HSM + envelope encryption | Key mgmt | Key theft from app/host; enables rotation/audit | App-level misuse; over-broad KMS grants |
| Key rotation + versioned ciphertext | Key mgmt | Long-term exposure of one key | Immediate compromise before rotation |
| Crypto agility + hybrid PQC | Design | Future algorithm breaks; harvest-now-decrypt-later | Present-day misuse; downgrade if negotiated |
| Vetted high-level libraries | All | Whole classes of construction bugs | Using them wrong (nonces, key reuse) |

---

## Common mistakes engineers make

1. **ECB** (the default in some libraries/Java's `"AES"` alias) — leaks patterns, enables splicing.
2. **Unauthenticated encryption** (CBC/CTR without a verified MAC) — padding oracles, malleability. Use an AEAD.
3. **Nonce/IV reuse** with GCM/CTR — keystream reuse and, for GCM, key recovery and universal forgery.
4. **`H(secret || message)` as a MAC** — length extension. Use HMAC.
5. **Fast hashes for passwords** (`sha256(pw)`), or no salt, or a shared salt. Use Argon2id.
6. **`random`/`Math.random`/`rand()`** for tokens, keys, nonces, salts, session IDs, OTPs. Use a CSPRNG.
7. **`==`/`memcmp` on secrets, tags, signatures** — timing side channel. Use constant-time compare.
8. **Textbook/PKCS#1v1.5 RSA, static-nonce ECDSA, reusing a keypair for sign+encrypt.**
9. **Not authenticating the peer's key** in ECDH (MITM), or not verifying the full signed structure (JWT `alg` confusion).
10. **Keys in code, git, images or env vars**, shared across environments, never rotated.
11. **Rolling your own** protocol/construction instead of libsodium/Tink/platform primitives.
12. **No algorithm/version/key id** in ciphertexts and tokens, so you can't rotate keys or migrate algorithms.
13. **Encrypting when you should sign** (or vice versa), or encrypting without binding context (replay).
14. **Assuming AES-256 vs AES-128 is the important decision.** The mode, nonce discipline and key management matter far more.

---

## Labs

| Lab | What you do | Difficulty | Time |
|---|---|---|---|
| [05.1 ECB cut-and-paste](labs/ecb-cut-paste/LAB.md) | Forge an admin token by splicing ECB blocks; patch with AES-GCM | Medium | 1-2 h |
| [05.2 CBC padding oracle](labs/cbc-padding-oracle/LAB.md) | Decrypt a secret from a padding-validity bit; patch with AEAD | Medium-Hard | 2-3 h |
| [05.3 SHA-256 length extension](labs/length-extension/LAB.md) | Forge a MAC against `H(secret‖msg)` (pure-Python SHA-256); patch with HMAC | Medium-Hard | 2-3 h |
| [05.4 Timing-unsafe compare](labs/timing-compare/LAB.md) | Recover a secret byte by byte via a comparison side channel; patch with `compare_digest` | Easy-Medium | 1 h |
| [05.5 Predictable token](labs/weak-token/LAB.md) | Predict a time-seeded reset token; patch with `secrets` | Easy-Medium | 1 h |

The ECB and CBC labs use the `cryptography` package via a venv (pypi reachable). The rest are stdlib. Run all: `make test-labs M=05`.

---

## Interview questions

<details>
<summary><b>1. When would you use AES-GCM vs AES-CBC vs ChaCha20-Poly1305?</b></summary>

Default to an AEAD: AES-GCM (with hardware AES-NI) or ChaCha20-Poly1305 (no AES-NI, e.g. mobile/embedded; also constant-time by construction). Both give confidentiality and integrity; both require a unique nonce per key (use XChaCha20-Poly1305 or AES-GCM-SIV if you want random-nonce safety). Use CBC only for legacy interop, and only encrypt-then-MAC; never unauthenticated CBC (padding oracles, malleability). Never ECB. Pass context as associated data.
</details>

<details>
<summary><b>2. Why is ECB insecure, and how would you demonstrate it?</b></summary>

It encrypts each block independently, so identical plaintext blocks map to identical ciphertext blocks (leaking structure, like the recognizable encrypted penguin) and blocks can be cut and pasted between ciphertexts since nothing binds them. Demonstrate by encrypting input with repeated 16-byte blocks and showing repeated ciphertext blocks, or (lab 05.1) by splicing a block that decrypts to `role=admin` into a token. Fix with an AEAD.
</details>

<details>
<summary><b>3. What is a padding oracle and how does it let you decrypt without the key?</b></summary>

An unauthenticated CBC receiver that reveals whether decrypted padding is valid (via error, timing, or behavior) is an oracle. Since `P_i = D_k(C_i) XOR C_{i-1}` and the attacker controls `C_{i-1}`, they forge previous blocks to make the decrypted last byte equal 0x01 (valid 1-byte pad), learning one intermediate byte, then 0x02 0x02 for the next, and so on, recovering each block (~256 queries/byte) and XORing to get plaintext. Fix: authenticate first (AEAD / encrypt-then-MAC) so tampered ciphertexts are rejected before padding is examined.
</details>

<details>
<summary><b>4. Why must you never reuse a nonce with AES-GCM?</b></summary>

GCM is CTR plus a GHASH tag. Reusing (key, nonce) repeats the keystream, so `C1 XOR C2 = P1 XOR P2` (confidentiality lost), and worse, it lets an attacker recover the GHASH authentication subkey H and then forge arbitrary messages ("forbidden attack"). Random 96-bit nonces are safe to ~2^32 messages per key (NIST's conservative limit, well below the ~2^48 birthday point); beyond that use a counter or a nonce-misuse-resistant mode (AES-GCM-SIV, XChaCha20-Poly1305).
</details>

<details>
<summary><b>5. Explain SHA-256 length extension. Why does HMAC prevent it?</b></summary>

SHA-256 is Merkle-Damgard; its output is its full internal state after absorbing the message plus padding. Given `tag = H(secret‖msg)`, an attacker sets a hash engine to that state and continues hashing the glue padding plus a chosen suffix, forging a valid tag for `secret‖msg‖glue‖suffix` without the secret. HMAC nests two hashes (`H((K⊕opad)‖H((K⊕ipad)‖m))`); the attacker can only extend the inner digest, but the tag is the outer hash of it, whose state they don't have, so extension gets no traction.
</details>

<details>
<summary><b>6. How should passwords be stored, and why not SHA-256?</b></summary>

With a slow, salted, ideally memory-hard function: Argon2id (first choice), scrypt, or bcrypt, each with a per-user random salt, tuned so one hash takes ~100-250 ms, optionally with a pepper stored outside the DB. SHA-256 is far too fast (GPUs do tens of billions/sec), so leaked hashes are cracked quickly; without a salt, identical passwords share a hash and rainbow tables apply. Also rate-limit online guessing and prefer passkeys/WebAuthn where possible.
</details>

<details>
<summary><b>7. What's the difference between a hash, a MAC, and a signature?</b></summary>

A hash gives integrity against accidental change only (an attacker can recompute it). A MAC uses a shared secret key: it proves integrity and authenticity to anyone holding the key, but since both parties can compute it, it can't prove origin to a third party. A signature uses a private key to sign and a public key to verify: only the key holder can produce it, anyone can verify, giving authenticity and non-repudiation. Use HMAC for internal symmetric auth; signatures when third parties must verify or you need non-repudiation.
</details>

<details>
<summary><b>8. How do timing attacks on comparison work, and how do you prevent them?</b></summary>

Byte-by-byte comparison with early exit takes longer the more leading bytes match, so measuring the time (statistically, over many samples) reveals each byte, reducing 256^n guesses to 256*n. Prevent it with constant-time comparison (`hmac.compare_digest`, `crypto_verify`, `subtle.ConstantTimeCompare`) that examines all bytes with no data-dependent branch, and more generally constant-time crypto (blinded RSA/ECDSA, AES-NI, no secret-dependent branches/table lookups).
</details>

<details>
<summary><b>9. Why can't you use `random`/`Math.random()` for security tokens?</b></summary>

They're statistical PRNGs (Mersenne Twister, etc.): deterministic functions of a seed, with state recoverable from outputs (624 MT outputs reconstruct the whole state, predicting all future outputs). If seeded from time/pid, the seed is guessable. Use a CSPRNG (`secrets`, `os.urandom`, `getrandom`, `crypto.randomBytes`, `SecureRandom`) which has no guessable seed and no recoverable state.
</details>

<details>
<summary><b>10. Explain envelope encryption and why it's used.</b></summary>

A KMS/HSM holds a key-encryption key (KEK) that never leaves it. To encrypt data, generate a random data-encryption key (DEK) locally, encrypt the data with the DEK (AES-GCM), ask the KMS to wrap the DEK with the KEK, and store the wrapped DEK with the ciphertext. Benefits: you don't send bulk data to the KMS, the KEK stays protected and audited, you can rotate the KEK by re-wrapping DEKs without re-encrypting data, and per-object DEKs limit blast radius (and enable crypto-shredding by deleting a key).
</details>

<details>
<summary><b>11. ECDH gives you a shared secret with anyone. What's the catch?</b></summary>

You've agreed a key with whoever sent the public key you used, which, without authentication, can be a man-in-the-middle who ran ECDH with each side separately. You must authenticate the peer's public key (via a certificate chain, a pinned key, or a known identity) and run the raw shared secret through a KDF before use. This is exactly why TLS pairs ECDHE with certificate validation (Module 02).
</details>

<details>
<summary><b>12. Why avoid PKCS#1 v1.5 and textbook RSA?</b></summary>

Textbook (unpadded) RSA is deterministic and malleable (multiplicative), so it leaks equality and allows chosen-ciphertext manipulation. PKCS#1 v1.5 *encryption* padding is vulnerable to Bleichenbacher padding-oracle attacks (ROBOT showed it still live in 2017). Use OAEP for RSA encryption (better: hybrid-encrypt a symmetric key and don't RSA-encrypt data) and PSS for signatures. For ECDSA, use a unique random (or deterministic RFC 6979) nonce; reuse or bias leaks the private key.
</details>

<details>
<summary><b>13. What is crypto agility, and what's the downside?</b></summary>

The ability to change algorithms/keys without re-architecting: version/algorithm/key identifiers in ciphertexts, tokens and protocols, plus abstractions to swap primitives and an inventory of usage. Downside: negotiation enables downgrade attacks and misconfiguration (export suites, `alg:none`). Resolve by being agile at the deployment layer (roll forward) while pinning one strong choice at runtime and never negotiating down. It's essential for the post-quantum migration.
</details>

<details>
<summary><b>14. What should an engineer do today about quantum computers?</b></summary>

Guard against "harvest now, decrypt later" for long-lived secrets: use AES-256 and SHA-384+ (quantum halves symmetric security), keep crypto agile (algorithm identifiers everywhere), and adopt hybrid key exchange (X25519 + ML-KEM, e.g. TLS X25519MLKEM768) as libraries ship it, so you're safe if either component holds. Plan migration to the NIST PQC standards (ML-KEM/FIPS 203 for KEM, ML-DSA/FIPS 204 and SLH-DSA/FIPS 205 for signatures). Signatures are less time-urgent than confidentiality.
</details>

<details>
<summary><b>15. You're designing tokens that carry a user id and role, stored client-side. Walk me through it.</b></summary>

Prefer a server-side session id (opaque random, CSPRNG) stored in a store, so the client holds no sensitive claims; that sidesteps most crypto pitfalls. If the token must be self-contained, use a vetted format: a signed JWT (EdDSA/ES256) or PASETO, with a strict `alg` allowlist (never trust the token's `alg`, never `none`), a `kid` for rotation, an audience, an expiry, and constant-time verification. If it must be confidential too, use an AEAD (encrypt-then-sign/authenticated) with associated data binding the purpose and a `kid`. Never ECB, never unauthenticated, keys in a KMS, rotation planned via `kid`. See Modules 01 and 09.
</details>

---

## Further reading

- Dan Boneh & Victor Shoup, [*A Graduate Course in Applied Cryptography*](https://toc.cryptobook.us/) (free).
- Aumasson, *Serious Cryptography* (No Starch, 2nd ed.) — the best practitioner book.
- Cryptopals Crypto Challenges: <https://cryptopals.com/> (sets 1-2 cover ECB, CBC padding oracle, CTR; the labs here mirror them).
- NIST: SP 800-38A/D (modes, GCM), SP 800-108 (KDFs), SP 800-132 (PBKDF2), FIPS 180-4 (SHA-2), FIPS 202 (SHA-3), FIPS 203/204/205 (ML-KEM/ML-DSA/SLH-DSA), SP 800-131A (key lengths).
- RFC 2104 (HMAC), RFC 5869 (HKDF), RFC 8017 (PKCS#1/OAEP/PSS), RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 9106 (Argon2), RFC 6979 (deterministic ECDSA), RFC 8452 (AES-GCM-SIV).
- Vaudenay, "Security Flaws Induced by CBC Padding" (EUROCRYPT 2002); Bleichenbacher (CRYPTO 1998); Böck, Zauner et al., "Nonce-Disrespecting Adversaries" (GCM nonce reuse).
- OWASP Cryptographic Storage, Password Storage, and Key Management cheat sheets.
- libsodium docs; Google Tink; the `cryptography` (pyca) docs.

---

## Ethics & legal note

These labs attack toy services on your own machine that deliberately hand you the oracle (padding validity, byte counts) or the seed space. That is how you learn the mechanism safely. Attacking real cryptographic systems, intercepting or decrypting other people's traffic, or cracking password databases you don't own is illegal (CFAA, wiretap/interception laws, and more) regardless of how "academic" it feels. Practice on Cryptopals, CryptoHack, CTFs, and your own systems. If you find a crypto vulnerability in real software, disclose it responsibly. And when in doubt in real work, the most ethical and effective move is the same: don't roll your own, use a vetted library, and have a cryptographer review novel designs.
