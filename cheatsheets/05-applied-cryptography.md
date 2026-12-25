# Module 05 cheat sheet: Applied cryptography

> Plain-English notes for [Module 05](../modules/05-applied-cryptography/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every important idea, number and lab answer is here, explained simply.
>
> **Spoiler note:** the lab answers (part 4) are written out: the bug, the attack idea, the fix and what the test checks. The attack *code* is not copied here. If you want it, each lab section links to the lab's own `exploit/` folder and `SOLUTION.md`.

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [Mental model: primitives are contracts (README §1)](#31-mental-model-primitives-are-contracts-readme-1)
   - [Symmetric encryption and AES modes (§2)](#32-symmetric-encryption-and-aes-modes-readme-2)
   - [Hashing, MACs and length extension (§3)](#33-hashing-macs-and-length-extension-readme-3)
   - [Password hashing and KDFs (§4)](#34-password-hashing-and-kdfs-readme-4)
   - [Randomness (§5)](#35-randomness-readme-5)
   - [Timing and other side channels (§6)](#36-timing-and-other-side-channels-readme-6)
   - [Public-key cryptography (§7)](#37-public-key-cryptography-readme-7)
   - [Key management (§8)](#38-key-management-readme-8)
   - [Crypto agility and post-quantum (§9)](#39-crypto-agility-and-post-quantum-readme-9)
   - [Putting it together: a secure channel or token (§10)](#310-putting-it-together-a-secure-channel-or-token-readme-10)
   - [Further reading and ethics](#311-further-reading-and-ethics)
4. [Labs, with answers](#4-labs-with-answers)
5. [Commands to remember](#5-commands-to-remember)
6. [Defense in depth](#6-defense-in-depth)
7. [Common mistakes](#7-common-mistakes)
8. [Interview questions, with short answers](#8-interview-questions-with-short-answers)
9. [If you remember nothing else](#9-if-you-remember-nothing-else)

---

## 1. What this module is about

Almost nobody breaks modern crypto by breaking the math. AES, SHA-256 and X25519 are not the weak point. People break crypto by **using it wrong**:

- ECB mode where they needed an AEAD
- a nonce used twice
- a MAC built by gluing a secret onto a hash
- `==` to compare a secret tag
- `random` to make a token
- a key hard-coded in the repo

As a software engineer you will use crypto to protect tokens, cookies, passwords, files and messages. The difference between a safe design and a disaster is usually **one API choice**. This module treats each primitive as a black box with a contract (no heavy math), shows how each common misuse breaks the contract, and shows the fix.

> **The one big idea:** every crypto primitive is a contract with preconditions (unique nonce, verify before use, constant-time compare, real randomness, key kept secret). Keep the preconditions and it's secure. Break one and it fails, often completely and silently. So don't build your own: use a vetted, high-level library whose API makes the mistakes hard to make.

**Before this module:** Modules 01 (threat modeling) and 02 (networking). TLS in Module 02 is a working example of these primitives put together correctly. You need Python 3. The ECB and CBC labs need the `cryptography` package (installed in a throwaway venv, or already present in the lab container). The other three labs use only the standard library.

**After this module you should be able to:**
- Pick the right primitive for a goal (confidentiality, integrity, authenticity) and state its contract.
- Explain and exploit AES mode misuse: ECB cut-and-paste, CBC padding oracles and bit-flipping, CTR/GCM nonce reuse.
- Explain and exploit SHA-256 length extension, and say why HMAC fixes it.
- Explain password hashing (bcrypt, scrypt, Argon2, salts, pepper) and KDFs, and why fast hashes are wrong for passwords.
- Explain and exploit a timing leak in a comparison, and fix it with constant-time code.
- Explain and exploit predictable randomness, and use a CSPRNG correctly.
- Explain RSA, ECDH, signatures and PKI at an engineering level, with their common pitfalls.
- Design key management: generation, storage (KMS/HSM), envelope encryption, rotation, crypto agility and the post-quantum move (ML-KEM, ML-DSA).

> **Four facts that are easy to get wrong:**
> 1. **`random.getrandbits` is not a safe source.** Python's `random.getrandbits` is the Mersenne Twister, the very generator lab 05.5 breaks. Use `secrets`, `os.urandom` or `random.SystemRandom()`. See [§3.5](#35-randomness-readme-5).
> 2. **Random 96-bit GCM nonces.** The ~2^32 messages-per-key limit is not the birthday bound. ~2^32 is NIST SP 800-38D's **conservative limit** (keeps the chance of any repeat below about 1 in 4 billion). The **birthday point**, where a repeat becomes *likely*, is ~2^48. See [§3.2](#ctr-gcm-and-the-nonce-rule-23).
> 3. **Flickr's API signature bug** (2009) was length extension on **MD5**, not SHA-256. The attack is the same idea on any Merkle-Damgard hash. See [§3.3](#macs-and-the-length-extension-trap-32).
> 4. **ECB cut-and-paste layout.** Only **`user` + padding** is in the final block; `role=` ends the block before it. See [lab 05.1](#lab-051-ecb-cut-and-paste-forge-an-admin-token).

---

## 2. Key terms

| Term | Plain meaning |
|---|---|
| **Primitive** | One basic crypto building block: a cipher, a hash, a MAC, a signature scheme. |
| **Construction** | How primitives are wired together (e.g. "encrypt, then MAC the ciphertext"). Most real bugs are here. |
| **Plaintext / ciphertext** | Readable data / encrypted data. |
| **Key** | The secret value that controls encryption or signing. AES keys are 128, 192 or 256 bits (16, 24 or 32 bytes). |
| **Symmetric** | Both sides use the **same** secret key (AES, HMAC). Fast. |
| **Asymmetric / public-key** | A key **pair**: a private key you keep and a public key you share (RSA, X25519, Ed25519). |
| **Block cipher** | Encrypts one fixed-size block. AES: 16 bytes in, 16 bytes out. |
| **Block** | A 16-byte chunk for AES. A 64-byte chunk inside SHA-256. |
| **Mode of operation** | The rule that turns a block cipher into something that encrypts any length: ECB, CBC, CTR, GCM. The security lives in the mode. |
| **Padding (PKCS7)** | Filler bytes that make a message a whole number of blocks. Each pad byte equals the pad length: 1 byte = `01`, 2 bytes = `02 02`, up to sixteen `10`s. |
| **IV** (initialization vector) | A per-message starting value for CBC. Must be **random and unpredictable**. |
| **Nonce** | "Number used once": a per-message value for CTR/GCM. Must **never repeat** under the same key. Need not be secret. |
| **Keystream** | The stream of pseudo-random bytes a stream cipher XORs with the plaintext. Same key + same nonce = same keystream. |
| **XOR (⊕)** | Bit-wise "one or the other but not both". Its key property: `A ⊕ B ⊕ B = A`, so XORing twice with the same thing cancels it. |
| **AEAD** | **Authenticated Encryption with Associated Data.** One operation that both encrypts (confidentiality) and attaches a **tag** that proves nothing was changed (integrity). On decrypt it checks the tag first and refuses tampered input. Examples: AES-GCM, ChaCha20-Poly1305. Like a sealed tamper-evident envelope. |
| **Associated data (AD / AAD)** | Extra context (user id, purpose, version) that the AEAD authenticates but does not encrypt. If the context differs at decrypt time, decryption fails. Stops a ciphertext being reused somewhere else. |
| **Tag** | The short check value an AEAD or MAC produces. GCM and Poly1305 tags are 16 bytes. |
| **Hash** | A function that turns any input into a fixed-size fingerprint (SHA-256: 32 bytes). No key. |
| **MAC** | Message Authentication Code: a keyed checksum. Proves the message came from someone with the key and wasn't changed. |
| **HMAC** | The standard way to build a MAC from a hash: two nested hashes with the key mixed in. HMAC-SHA256 is the common one. |
| **Signature** | Asymmetric proof of authorship: sign with the private key, anyone verifies with the public key. |
| **Merkle-Damgard** | The internal design of MD5, SHA-1, SHA-256 and SHA-512: chew the input block by block, and output the final internal state. The reason length extension works. |
| **Oracle** | Anything that answers an attacker's questions and leaks one useful bit, e.g. "padding valid: yes/no", or "this took longer". |
| **Side channel** | Leaking secrets through *how* code runs (time, cache, power, error messages) instead of *what* it outputs. |
| **Constant-time** | Code whose running time doesn't depend on secret values. |
| **PRNG** | Pseudo-random number generator. Statistical, fast, **predictable** (e.g. Python's `random`, the Mersenne Twister). Fine for simulations and games, never for secrets. |
| **CSPRNG** | **Cryptographically Secure** PRNG: output that can't be predicted even by someone who has seen lots of earlier output. Fed by the operating system's entropy. Python: `secrets`, `os.urandom`, `random.SystemRandom`. |
| **Seed** | The starting value of a PRNG. Same seed = same output forever. |
| **Entropy** | How much an attacker must guess. 128 bits of entropy = 2^128 possibilities. A 128-bit token made from a guessable seed may have only ~9 bits. |
| **Salt** | A random, non-secret value stored next to each password hash, unique per user. Makes identical passwords hash differently and kills precomputed tables. |
| **Pepper** | A secret value mixed into **every** password hash, stored **outside** the database (KMS/HSM or app config). If only the database leaks, the hashes can't be cracked without it. |
| **Rainbow table** | A big precomputed list of hash → password. Salts make them useless. |
| **KDF** | Key derivation function: turns one secret into one or more keys. |
| **HKDF** | **HMAC-based KDF** (RFC 5869). Two steps: *extract* (squeeze a high-entropy secret into a clean fixed key) then *expand* (stretch it into as many independent keys as you need, one per `info` label). Only for secrets that are already high-entropy (a DH output, a random master key), **never** for passwords. |
| **Password hash** | A deliberately slow (and ideally memory-hungry) KDF for passwords: Argon2id, scrypt, bcrypt, PBKDF2. |
| **Work factor / cost** | The tuning knob that makes a password hash slower: iterations, memory, parallelism. |
| **Memory-hard** | Needs a lot of RAM per guess, which makes GPU and custom-chip cracking expensive (Argon2, scrypt). |
| **Birthday bound** | Among random values from a space of size N, a repeat becomes likely after about √N picks. For n-bit values that's ~2^(n/2). |
| **KMS / HSM** | Key Management Service (cloud) / Hardware Security Module (tamper-resistant box). Keys stay inside; you send data to be encrypted, decrypted or signed. |
| **KEK / DEK** | Key-encryption key (held by the KMS) / data-encryption key (random, per object, used for the bulk data). |
| **Envelope encryption** | Encrypt data with a DEK, then encrypt ("wrap") the DEK with a KEK, and store the wrapped DEK next to the data. |
| **`kid`** | Key id: a label in a token or ciphertext saying which key made it, so rotation works. |
| **PKI / CA** | Public Key Infrastructure / Certificate Authority: the system that vouches whose public key is whose (Module 02). |
| **Crypto agility** | Being able to swap algorithms or keys without redesigning the system. |
| **PQC** | Post-quantum cryptography: algorithms believed safe even against large quantum computers (ML-KEM, ML-DSA, SLH-DSA). |

For words used across the whole book see the [glossary](../appendix/glossary.md).

---

## 3. Topic by topic

### 3.1 Mental model: primitives are contracts (README §1)

Treat each primitive like an API with a **security contract** and **preconditions**. Inside the contract, it's secure. Break a precondition (reuse a nonce, use one key for two jobs, compare in variable time) and it fails, often completely and **silently**: everything still "works", it's just no longer secure.

| Goal | Primitive to use | Precondition you must not break |
|---|---|---|
| Keep a message secret **and** detect tampering | AEAD: AES-GCM, ChaCha20-Poly1305 | Unique nonce per key; check the tag before using the data |
| Integrity / authenticity between parties sharing a key | HMAC, Poly1305, or a signature | Constant-time verify; the right key for each purpose |
| Authenticity that **third parties** can check | Digital signature: Ed25519, ECDSA, RSA-PSS | Verify the whole structure; bind the context |
| Agree a key with someone new | ECDH (X25519) | Authenticate the other side's public key, or you've agreed a key with a MITM |
| Store passwords | Argon2id, scrypt, bcrypt | Per-user salt; high cost; never a fast hash |
| Make keys from a secret | HKDF (from high-entropy secrets); Argon2 or PBKDF2 (from passwords) | A different `info` label per derived key |
| Make random tokens, keys, nonces | CSPRNG (`secrets`, `os.urandom`) | Never a PRNG seeded with time, PID or a counter |

**Two rules cover almost everything:**

1. **Don't roll your own.** Not the algorithms, and not the *constructions*. Use `libsodium`, `cryptography` (pyca), Google `tink`, or the platform KMS, and prefer their high-level, misuse-resistant APIs (`SecretBox`, `AESGCM`, `Fernet`, signed-token libraries) over wiring a cipher and a MAC together yourself.
2. **Encrypt-then-MAC, or just use an AEAD.** Encryption without authentication is almost always a bug (lab 05.2 shows why). Check authenticity **before** you act on the data.

> **Interview tip: "How would you encrypt X?"** The strong answer names an AEAD, says how nonces are made and never reused, where the key lives (a KMS, not the code) and how it's rotated. The weak answer names a cipher and a mode and stops.

---

### 3.2 Symmetric encryption and AES modes (README §2)

**AES** is a **block cipher**: it turns one 16-byte block into another 16-byte block using a 128, 192 or 256-bit key. On its own it can only encrypt exactly 16 bytes. A **mode of operation** turns it into something that encrypts any length. Think of AES as a very good padlock, and the mode as how you use padlocks to secure a whole warehouse. **The mode is where the security lives.**

#### ECB: never use it (§2.1)

**How it works:** ECB (Electronic Codebook) encrypts every 16-byte block **on its own** with the same key: `C_i = E_k(P_i)`. No IV, no chaining.

```
 plaintext blocks:  [P0][P1][P0][P2]
 ECB ciphertext:    [X ][Y ][X ][Z ]    same plaintext block -> same ciphertext block
```

Like a codebook where every word always translates to the same code word.

**How it breaks:**
- **It leaks patterns.** Identical blocks look identical when encrypted. The famous "ECB penguin" image is still recognizable after encryption.
- **Blocks can be cut and pasted.** Each block decrypts on its own, and nothing ties blocks to each other or to the message they came from. An attacker can swap, reorder or splice blocks between ciphertexts and the server can't tell.

**Exploit (lab 05.1):** a token is `AES-ECB("name=<u>&id=1000&role=user")`. The attacker picks usernames that line up block boundaries so that (1) the server encrypts a block that is exactly `admin` + padding, and (2) a second token ends with a block that is exactly `user` + padding (`role=` finishes the block before). Swap the last block for the `admin` block and the server reads `role=admin`. Full answer in [part 4](#lab-051-ecb-cut-and-paste-forge-an-admin-token).

**The fix:** AES-256-GCM (an AEAD). Its tag covers the whole message, so a spliced ciphertext fails the check before anything is parsed.

**Detect it:** in code, search for `modes.ECB`, `AES/ECB`, or Java's bare `"AES"` cipher name (which defaults to ECB in many providers), or any cipher created without an IV or nonce. From the outside, send a long run of one repeated byte (3+ blocks' worth) and look for repeated 16-byte blocks in the ciphertext.

#### CBC: malleable, and padding oracles (§2.2)

**How it works:** CBC (Cipher Block Chaining) XORs each plaintext block with the previous ciphertext block before encrypting: `C_i = E_k(P_i ⊕ C_{i-1})`. The first block uses the IV as its "previous block". Decrypting reverses it: `P_i = D_k(C_i) ⊕ C_{i-1}`. Same block now encrypts differently each time, so ECB's pattern leak is gone. But plain CBC has **no integrity**, which causes two problems:

1. **Malleability (bit-flipping).** Flip a bit in `C_{i-1}` and the **same bit** flips in `P_i` (the block `P_{i-1}` turns to garbage). An attacker can change chosen plaintext bits without the key. Imagine a letter where scribbling on one line predictably changes a word on the next line.
2. **Padding oracle.** CBC needs PKCS7 padding. If the receiver reveals **in any way** whether the padding was valid (a different error, a 500 vs a 200, a timing difference, a later step that does or doesn't run), the attacker can decrypt the whole message without the key.

**How the padding oracle works, in words:** the attacker keeps a ciphertext block they want to read, and puts a fake "previous block" they made up in front of it. The server decrypts and computes `P' = D_k(C_i) ⊕ fake`. The attacker doesn't know `D_k(C_i)` (call it the **intermediate**), but they change the last byte of `fake` through all 256 values until the server says "padding valid". At that point the last byte of `P'` must be `01`, so the intermediate's last byte = that guess ⊕ `01`. XOR that with the **real** previous block's last byte and you have the real plaintext byte. Then set the last byte to give `02` and search the second-to-last byte until the padding is `02 02`, and so on up the block.

```
 P_i[15] recovered when forged C'[15] makes the decrypted last byte = 0x01:
    D_k(C_i)[15] = C'[15] XOR 0x01 ;  P_i[15] = D_k(C_i)[15] XOR C_{i-1}[15]
 then force 0x02, solve byte 14, ... up the block. At most 256 tries per byte, no key.
```

**The numbers:** at most 256 tries per byte, about 128 on average, so roughly **128 × N queries** for N bytes instead of 256^N. At 10 ms per web request, a 48-byte secret falls in about a minute.

**Real oracles:** HTTP status codes in ASP.NET (2010) and JavaServer Faces; SSL 3.0 (**POODLE**, 2014); timing in TLS's CBC mode (**Lucky13**, 2013).

**The fix:** AES-GCM (or encrypt-then-MAC). The tag is checked **first**; GCM has no padding to probe; any tampered input gets the same single, uninformative error.

> **Why not MAC-then-encrypt?** If you MAC the plaintext and then encrypt, the receiver must decrypt and strip padding *before* it can check the MAC, so a padding error and a MAC error can still be told apart, by message or by timing. That is exactly POODLE and Lucky13. The safe order is **encrypt, then MAC the ciphertext** (verify the MAC before decrypting), or an AEAD that does it for you.

#### CTR, GCM, and the nonce rule (§2.3)

**CTR** (counter mode) turns AES into a **stream cipher**: encrypt `nonce || counter` to make a keystream, and XOR it with the plaintext: `C_i = P_i ⊕ E_k(nonce || counter_i)`. No padding needed.

**GCM** (Galois/Counter Mode) = CTR for secrecy **+ GHASH** for a fast 16-byte authentication tag = an **AEAD**. Standard sizes: **12-byte (96-bit) nonce, 16-byte tag**, 128 or 256-bit key.

**ChaCha20-Poly1305** is the same idea built from the ChaCha20 stream cipher and the Poly1305 MAC (12-byte nonce, 16-byte tag, 256-bit key). Prefer it where the CPU has no AES hardware (AES-NI), e.g. some phones and embedded devices. It's constant-time by design.

**The non-negotiable rule for CTR and GCM: a unique nonce per key.** Never encrypt two messages with the same (key, nonce).

What goes wrong if you do:
- **Confidentiality is gone.** Same (key, nonce) → same keystream `KS`. Then:

```
 C1 = P1 XOR KS
 C2 = P2 XOR KS
 ───────────────  XOR the two ciphertexts:
 C1 XOR C2 = P1 XOR P2      (the key and keystream cancel out)
```

  This is a "two-time pad". Know (or guess) part of one message and you get the same bytes of the other: `P2[i] = (C1 ⊕ C2)[i] ⊕ P1[i]`. If one message is fully known (a fixed header, a template reply), the other falls out completely. With two English texts, **crib-dragging** (sliding a likely word like `" the "` along and keeping positions where both sides look like text) recovers both.
- **GCM integrity is gone too.** Nonce reuse also leaks GCM's internal authentication key `H`. With `H` the attacker can forge valid tags for **any** message they like. This is the "forbidden attack" (Joux, 2006), and Böck et al. ("Nonce-Disrespecting Adversaries", 2016) found real HTTPS servers repeating GCM nonces.

One reused nonce can wreck both secrecy and integrity for every message under that key.

**How to make nonces safely:**

| Strategy | Safe for | Notes |
|---|---|---|
| **Random 96-bit nonce** (AES-GCM) | Up to **~2^32 messages per key** | That's NIST SP 800-38D's conservative limit: it keeps the chance of *any* repeat below ~2^-32. The birthday point, where a repeat becomes *likely*, is ~2^48. Stay under 2^32 and rotate the key. |
| **Counter** (0, 1, 2, …) | 2^96 messages | Must never reset or be shared across processes/machines without coordination. |
| **Random 192-bit nonce** (XChaCha20-Poly1305) | Effectively unlimited | Nonce is 24 bytes, so random collisions are not a practical worry. The easiest choice for random nonces. |
| **AES-GCM-SIV** (RFC 8452) | Nonce-**misuse resistant** | A repeated nonce only reveals that two messages were identical; it doesn't leak keystream or the auth key. |

> **Analogy for 2^32 vs 2^48:** think of the birthday problem. With 23 people, two likely share a birthday out of 365. With 96-bit nonces, the "23 people" point is about 2^48 messages. NIST asks you to stop at 2^32, long before that, so the chance of even one clash stays tiny.

Never take the nonce from the message content, a timestamp, or any low-entropy source, and **never let the caller pass the nonce in**; the library should make it.

#### Choosing a mode (§2.4)

| Mode | Secrecy | Integrity | Nonce/IV rule | Use it? |
|---|---|---|---|---|
| ECB | Poor (leaks patterns) | None | n/a | **Never** |
| CBC | Yes (random IV) | **None** (needs a separate MAC) | IV must be unpredictable | Only encrypt-then-MAC, legacy only |
| CTR | Yes | None | Reuse is catastrophic | Only inside an AEAD |
| **GCM** | Yes | Yes (AEAD) | Reuse is catastrophic | Yes, with nonce discipline |
| **ChaCha20-Poly1305** | Yes | Yes (AEAD) | Reuse is catastrophic | Yes (great without AES-NI) |
| **XChaCha20-Poly1305** | Yes | Yes | 192-bit random nonce, safe | Yes (random nonces) |
| **AES-GCM-SIV** | Yes | Yes | Misuse-resistant | Yes, if available |

**Default for "encrypt this":** a vetted AEAD through a high-level library. Pass context as **associated data** (e.g. AD = user id + purpose + version) so a ciphertext can't be replayed in a different context.

---

### 3.3 Hashing, MACs and length extension (README §3)

#### Cryptographic hashes (§3.1)

A hash `H` maps any input to a fixed-size **digest**. A good one has:

| Property | Meaning | Analogy |
|---|---|---|
| **Preimage resistance** | Given a digest `h`, you can't find any `m` with `H(m) = h` | Can't rebuild the person from the fingerprint |
| **Second-preimage resistance** | Given `m1`, you can't find a different `m2` with the same digest | Can't find someone who matches *this* fingerprint |
| **Collision resistance** | You can't find **any** two different inputs with the same digest | Can't find *any* two people with the same fingerprint |

Collision resistance has a **birthday bound of 2^(n/2)**: a 256-bit hash gives 128-bit collision security.

| Hash | Status |
|---|---|
| **MD5** | Broken: collisions are trivial. Used in real attacks (the **Flame** malware, 2012, forged a Microsoft code-signing certificate with an MD5 collision). Never for security. |
| **SHA-1** | Broken: **SHAttered** collision (2017), chosen-prefix collision (2020). Retire it. |
| **SHA-256 / SHA-512** | Secure; SHA-256 is the workhorse. Merkle-Damgard, so **length-extendable**. |
| **SHA-512/256, SHA-3** (Keccak) | Secure and **not** length-extendable. SHA-3 is a "sponge" with hidden internal state. |
| **BLAKE2 / BLAKE3** | Secure, fast, have keyed modes; BLAKE3 is parallel. Not length-extendable. |

**A plain hash only catches accidental change** (a corrupted download). An attacker who changes the data just recomputes the hash. For integrity against an attacker you need a **key**: a MAC or a signature.

#### MACs and the length-extension trap (§3.2)

A **MAC** proves a message came from someone holding the key and wasn't changed. The tempting wrong way is the "secret-prefix MAC": `tag = H(secret || msg)`.

**Why it breaks (length extension):** SHA-256 chews input in 64-byte blocks and keeps an internal state of eight 32-bit words. When it finishes, it adds padding and prints the final state. **The 32-byte digest *is* the whole internal state.** So anyone with `H(secret || msg)` can load that state into their own SHA-256 engine and **keep going**, as if they were the server halfway through a longer message.

The padding SHA-256 adds (the **glue**) is: a `0x80` byte, then zero bytes, then the message length in **bits** as an 8-byte number, so the total is a multiple of 64 bytes. The glue depends only on the *length* of `secret || msg`, never on its content. So the attacker needs only to guess the secret's **length**, which is a tiny search.

Result: the attacker computes a valid tag for `secret || msg || glue || suffix` with a suffix of their choosing, without the secret.

Analogy: a notary stamps the last page of a document, and the stamp is a photo of the notary's desk exactly as it was when they finished. Anyone with the photo can recreate the desk, keep writing new pages, and stamp them as if the notary never stopped.

**Real victims:** Flickr's API signature scheme (2009, Duong and Rizzo), which was `MD5(secret || params)`. MD5 is also Merkle-Damgard, so the same attack applies.

**The fix: HMAC.** `HMAC(K, m) = H((K ⊕ opad) || H((K ⊕ ipad) || m))`, where `ipad` and `opad` are fixed byte patterns (`0x36…` and `0x5c…`). The attacker could extend the **inner** hash, but the tag they see is the **outer** hash of it, and they can't recompute the outer hash without `K`. Extension gets no traction.

Also fine if you're building something custom: a hash that isn't length-extendable (SHA-3, BLAKE2/3 keyed modes, KMAC). But HMAC is the interoperable standard. Inside an AEAD you already have a MAC (GCM's tag, Poly1305).

> **What about `H(msg || secret)`?** It blocks direct extension, but now any collision in `H` gives a forgery (`H(m1) = H(m2)` internally means `H(m1 || secret) = H(m2 || secret)`). Practical for MD5 and SHA-1. Just use HMAC.

**MAC vs signature:** a MAC is symmetric. Whoever can verify can also forge, so it can't prove to a third party who made it. A **signature** is asymmetric: only the private-key holder can sign, anyone can verify. That gives **non-repudiation** (the signer can't deny it).

**Detect it:** flag `sha256(secret + msg)`, `md5(key + data)`, `hashlib.*(key || ...)` used as a MAC. Require HMAC or an AEAD.

---

### 3.4 Password hashing and KDFs (README §4)

Passwords are **low-entropy** (people pick guessable ones) and **reused** across sites. Storing them needs a hash that is **slow and salted**, the opposite of a general-purpose hash, which is designed to be fast.

```
 WRONG: store sha256(password)              -> GPUs try tens of billions per second; rainbow tables work
 WRONG: store sha256(salt || password)      -> salt stops rainbow tables, but it's still far too fast
 RIGHT: store argon2id(password, salt, m, t, p)   -> tunably slow AND memory-hard
```

Why speed matters: if one guess costs 1 nanosecond, an attacker with a leaked database tries billions per second. If one guess costs 250 milliseconds and lots of memory, the same attacker manages a handful per second per core, and a GPU can't run thousands in parallel because each needs its own memory. You (one login at a time) barely notice; the attacker (billions of guesses) is crushed.

| Function | Type | Parameters and notes |
|---|---|---|
| **Argon2id** | Memory-hard | Current first choice (Password Hashing Competition winner, RFC 9106). Three knobs: **m** = memory (README: 19-64 MiB or more), **t** = iterations (passes over memory), **p** = parallelism (threads). OWASP's minimum: m = 19 MiB, t = 2, p = 1. |
| **scrypt** | Memory-hard | Good. Knobs **N** (CPU/memory cost, a power of 2), **r** (block size), **p** (parallelism). OWASP's minimum: N = 2^17, r = 8, p = 1 (about 128 MiB). |
| **bcrypt** | CPU-hard | Fine. **Cost ≥ 12** (cost 12 = 2^12 rounds; each +1 doubles the time). Only uses the first **72 bytes** of input; if you pre-hash long passwords, encode the pre-hash (e.g. base64 of an HMAC) so a zero byte can't cut it short. |
| **PBKDF2** | Iteration-based | Only where required (FIPS). Needs a very high iteration count (OWASP: 600,000 for PBKDF2-HMAC-SHA256). Not memory-hard, so GPU-friendly. |

**The essentials:**
- **Per-user random salt** (from a CSPRNG, e.g. 16 bytes), stored with the hash. Identical passwords then hash differently and rainbow tables don't apply. The standard encodings (`$argon2id$v=19$m=…,t=…,p=…$salt$hash`, `$2b$12$…`) store the algorithm, parameters and salt **inside the string**, so you can raise the cost later and still verify old hashes.
- **Pepper** (optional): one secret for all passwords, stored **outside** the database (KMS/HSM or app config). A database-only leak is then uncrackable. Do it as `HMAC(pepper, password)` before the slow hash, or by encrypting the stored hash. (Encrypting the hash is easier to rotate.)
- **Tune the cost** to your hardware, e.g. ~100-250 ms per hash, and raise it over time. Re-hash a user's password with the new parameters when they next log in.
- **Constant-time verify** the final comparison (the libraries do this for you).
- **Rate-limit and add MFA** for online guessing; slow hashing only protects a *stolen* database.
- Consider **passkeys/WebAuthn** ([Module 09](../modules/09-authn-authz/README.md)): you store public keys, not password hashes, so there's nothing to crack.

**KDFs for keys (not passwords):** to make several keys from one high-entropy secret, use **HKDF** (extract-then-expand) with a **different `info` label per key** (e.g. `"enc-v1"`, `"mac-v1"`). Keys for different purposes are then independent, and one leaking doesn't expose the others. To make a key **from a password**, use Argon2, scrypt or PBKDF2, **never HKDF**: HKDF assumes the input is already strong and does nothing to slow guessing.

---

### 3.5 Randomness (README §5)

Crypto needs **unpredictable** randomness for keys, nonces, IVs, salts, tokens, session IDs and one-time codes. "Looks random" is not enough; it must be impossible to predict.

| Safe (CSPRNG) | Not safe (statistical PRNG) |
|---|---|
| Python: `secrets`, `os.urandom`, `random.SystemRandom()` | Python: `random` module, **including `random.getrandbits`**, `numpy.random` |
| Node: `crypto.randomBytes`, `crypto.randomUUID` | JS: `Math.random()` |
| Java: `java.security.SecureRandom` | Java: `java.util.Random` |
| Linux/macOS: `/dev/urandom`, `getrandom(2)`, `getentropy` | C: `rand()`, C++: `std::mt19937` |

> **Note:** `getrandbits` is not a CSPRNG call. `random.getrandbits` belongs to the Mersenne Twister, the exact generator the lab's vulnerable code uses. The only safe `getrandbits` is the method on a `random.SystemRandom()` object, which reads `os.urandom`. Simplest rule: **for anything secret, use `secrets`.**

**Why statistical PRNGs fail:** they're deterministic. Same seed, same output, forever. Python's `random` is the **Mersenne Twister (MT19937)**: its state is 624 numbers of 32 bits, and each output is a reversible scramble of one of them. Watch **624 consecutive 32-bit outputs** (that's just 156 leaked 128-bit tokens) and you can rebuild the whole state and predict every future output. Tools: `randcrack`, `mersenne-twister-predictor`.

**Exploit (lab 05.5):** a reset token is `random.Random(int(time.time())).getrandbits(128)`. Two mistakes: a predictable generator, and a seed that is the current second. If the attacker knows roughly when the token was made (±5 minutes = 600 possible seeds), they regenerate each candidate and try them. The token is 128 bits long but has only about **9 bits** of real unpredictability (log2 600 ≈ 9.2). Even with an unguessable seed, leaked MT outputs predict the rest.

**The fix:** `secrets.token_hex(16)`: 128 bits from the OS CSPRNG. No seed to guess, no state to rebuild, 2^128 possibilities.

> **In production:** `getrandom(2)` blocks until the kernel's pool is seeded at boot (early boot, fresh VMs and containers can be a concern); Python's `secrets` uses it. Use the blocking interface for key generation. Never "stir in" `time` or PID thinking it helps. With a properly used OS CSPRNG, "the seed" is not something you ever touch.

**Detect it:** flag `random`, `Math.random`, `rand()`, `mt19937`, `seed(time…)` near words like token, nonce, salt, otp, reset, session, key.

---

### 3.6 Timing and other side channels (README §6)

Crypto code must take the **same time** (and touch memory and cache the same way) whatever the secret values are. Otherwise an attacker measures the difference.

**Exploit (lab 05.4):** comparing a submitted tag with the real one using `==` (or a loop that returns at the first mismatch) **stops at the first wrong byte**. The more leading bytes are right, the longer it takes. So the attacker solves one byte at a time: try all 256 values for byte 0, keep the one that takes longest, move to byte 1.

Analogy: a combination lock that clicks when each digit is right. You don't need to try every combination, just each digit in turn.

**The numbers:** guessing a 20-byte secret all at once is 256^20 ≈ 1.5 × 10^48 tries (impossible). One byte at a time it's at most **256 × 20 = 5,120** tries.

Real timing differences are tiny (a few nanoseconds per byte), so real attacks repeat each guess many times and compare medians or low percentiles. They have worked over networks: **Brumley and Boneh** (2003) extracted RSA keys from OpenSSL across a network; **Lucky13** (2013) used timing in TLS's CBC padding handling.

**The fix:** a constant-time compare that looks at every byte and combines the differences with no early exit and no secret-dependent branch:

| Language | Constant-time compare |
|---|---|
| Python | `hmac.compare_digest(a, b)` |
| libsodium | `crypto_verify_16/32/64`, `sodium_memcmp` |
| Go | `subtle.ConstantTimeCompare` |
| Java | `MessageDigest.isEqual` |
| Node | `crypto.timingSafeEqual` |

**Length caveat:** `compare_digest` can return early if the two inputs have different lengths, which leaks the length. Compare fixed-length values (tags, hashes). For variable-length secrets, HMAC both sides with a random key and compare the two fixed-length digests.

**Other side channels to know:**
- Non-constant-time big-number math (RSA or ECDSA without **blinding**)
- Cache-timing on table-based AES software (use AES-NI hardware instructions)
- Branch prediction and speculative execution
- Power and electromagnetic leaks (hardware attackers)
- Different error messages or codes for padding vs MAC failures (§2.2)

The defense is constant-time, data-oblivious code and vetted libraries that already do it.

**Detect it:** flag `==`, `!=`, `memcmp`, `strcmp` on secrets, tokens, MACs and signatures. Review any auth check that returns as soon as it finds a mismatch.

---

### 3.7 Public-key cryptography (README §7)

Asymmetric crypto solves two things symmetric crypto can't: **agreeing a key** with someone you've never shared a secret with, and **proving authorship** to third parties.

#### RSA (§7.1)

Security rests on how hard it is to factor `n = p × q` (two huge primes).

| Use | Do | Don't |
|---|---|---|
| Encryption | **OAEP** padding. Better: don't RSA-encrypt data at all; use **hybrid** encryption (RSA or ECIES wraps a random symmetric key, the AEAD encrypts the data). | **PKCS#1 v1.5 encryption**: a padding-oracle minefield (**Bleichenbacher** 1998; **ROBOT**, 2017, found it still live in big sites) |
| Signatures | **RSA-PSS** | PKCS#1 v1.5 signatures where you can avoid them |
| Key size | **≥ 2048 bits**; **3072** for long-term | One key pair for both encryption and signing |
| Textbook RSA | Never | Unpadded RSA is deterministic (same input → same output) and malleable (multiplying ciphertexts multiplies plaintexts) |

#### Elliptic curves (§7.2)

Same security as RSA with much smaller keys: **256-bit ECC ≈ 3072-bit RSA**, because the elliptic-curve discrete-log problem is harder per bit.

- **ECDH / X25519 (key agreement):** each side combines its private key with the other's public key and both get the same shared secret. Run that secret through a KDF before using it. **You must authenticate the other side's public key** (a certificate, a pinned key, a known identity). Otherwise you might be agreeing a key with a man-in-the-middle who ran ECDH with each of you separately ([Module 02](../modules/02-networking/README.md)).
- **Signatures:**
  - **Ed25519**: fast, deterministic (no per-signature random nonce), misuse-resistant. The modern default.
  - **ECDSA (P-256)**: widely used but needs a **unique, unbiased random nonce for every signature**. Reuse a nonce, or let it be slightly predictable, and the private key can be computed. Sony's PlayStation 3 used a **constant** nonce (2010), leaking its signing key. RFC 6979 fixes this with deterministic nonces.

#### Signatures in practice (§7.3)

A signature binds a message to a key: sign (a hash of) the message with the private key; anyone verifies with the public key. The pitfalls are almost all around verification:

- **Verify the whole structure and the right fields.** JWT `alg: none` and algorithm-confusion attacks (an RSA public key used as an HMAC secret) come from trusting the token's own claim about how to verify it ([Module 09](../modules/09-authn-authz/README.md)). Use a fixed allowlist.
- **Bind the context** (domain separation): a signature made for one protocol or purpose must not be accepted in another. Include a purpose label in what's signed.
- **Canonicalization:** sign exactly the bytes you verify. If two serializations of "the same" data exist, an attacker can exploit the difference.

#### PKI (§7.4)

A public key is only useful if you know **whose** it is. **PKI** binds keys to identities with **certificates** signed by **CAs**, checked up to a trusted root. Module 02 covered X.509 validation, Certificate Transparency and CAA ([cheat sheet](02-networking.md#certificates-and-pki-78)). For internal services, a private CA or service mesh issues **short-lived** certificates ([Module 15](../modules/15-identity-at-scale/README.md)). The hard part of PKI is always **revocation and key rotation**, not the signatures.

---

### 3.8 Key management (README §8)

The algorithms are the easy part. **Key management is where real systems fail**: keys in git, in environment variables, baked into images, never rotated, shared between dev and prod.

#### Lifecycle (§8.1)

```
 generate (CSPRNG/HSM) -> distribute -> store (KMS/HSM, never in code) -> use -> rotate -> revoke -> destroy
```

Each step is a place to get it wrong: weak generation (bad RNG), distribution over email or chat, storage in code, no rotation, no way to revoke, and backups that keep "destroyed" keys alive.

#### Where keys live (§8.2)

| Option | What it is | Use it for |
|---|---|---|
| **KMS** (AWS KMS, GCP KMS, Azure Key Vault) | Managed service; keys never leave it; you call encrypt, decrypt, sign | The default in the cloud; envelope encryption |
| **HSM** (CloudHSM, on-prem) | Tamper-resistant hardware key store, FIPS 140-2/140-3 certified | Root CAs, the highest-value keys |
| **Secrets manager** (Vault, AWS Secrets Manager) | Stores and leases secrets and credentials | App secrets, short-lived database credentials |
| Env vars / files | Plaintext on the host | Last resort; at least scope and rotate them |
| In code / git | (nothing) | **Never.** Scan for it ([Module 12](../modules/12-secure-sdlc-supply-chain/README.md)). |

#### Envelope encryption (§8.3)

Don't send bulk data to the KMS (slow, size limits, cost). Instead:

1. The KMS holds a **KEK** (key-encryption key) that never leaves it.
2. You generate a random **DEK** (data-encryption key) locally, from a CSPRNG.
3. Encrypt the data with the DEK (AES-GCM).
4. Ask the KMS to encrypt ("wrap") the DEK with the KEK.
5. Store the **wrapped DEK next to the ciphertext**; throw away the plain DEK.

```
 data ──AES-GCM(DEK)──▶ ciphertext
 DEK  ──KMS.Encrypt(KEK)──▶ wrapped DEK   (stored alongside the ciphertext)
 decrypt: KMS.Decrypt(wrapped DEK) -> DEK, then AES-GCM-decrypt the data
```

Analogy: each document is in its own locked box (DEK). The box keys are kept in a bank vault (KMS) that only hands out a key when you prove who you are, and logs every visit.

**Benefits:** the KEK never leaves the KMS; you can rotate the KEK by **re-wrapping** the small DEKs without re-encrypting the data; one DEK per object limits the blast radius; every KEK use is in an audit log.

#### Rotation and revocation (§8.4)

Rotate on a schedule **and** whenever you suspect compromise. Make rotation cheap:
- Put a key **version / `kid`** in every ciphertext and token header, so you can decrypt old data and encrypt new data with the new key.
- Allow overlapping validity (old and new keys both accepted for a while).
- Be able to re-wrap DEKs.

**Crypto-shredding:** deleting a key makes everything encrypted under it unrecoverable. With a key per tenant, deleting the tenant's key is a fast, reliable way to delete all their data, including in backups.

---

### 3.9 Crypto agility and post-quantum (README §9)

**Crypto agility** = being able to change algorithms without re-architecting:
- An algorithm/version identifier in every ciphertext, token and protocol message
- Code that hides primitives behind an abstraction so they can be swapped
- An inventory of where crypto is used

TLS has it (cipher-suite negotiation). Your token format should too: a `kid` and an `alg`, **checked against an allowlist**, never trusted blindly from the token itself (Module 09).

**The tension:** agility enables **downgrade attacks** and misconfiguration (export-grade TLS suites, JWT `alg: none`). WireGuard chose **no** agility on purpose (Module 02). The resolution: be agile at the **deployment** layer (you can roll forward to a new version), but at **runtime** pin one strong choice and never negotiate down.

**Post-quantum:** a large quantum computer would:
- **break RSA and elliptic curves** completely (Shor's algorithm), and
- **halve symmetric security** (Grover's algorithm): AES-128 behaves like 64-bit, AES-256 like 128-bit. So use **AES-256** and **SHA-384 or larger** for long-lived secrets.

NIST's response (standardized **2024**):

| Standard | Based on | Job |
|---|---|---|
| **ML-KEM** (FIPS 203) | CRYSTALS-Kyber | Key encapsulation: replaces or sits alongside ECDH |
| **ML-DSA** (FIPS 204) | CRYSTALS-Dilithium | Signatures |
| **SLH-DSA** (FIPS 205) | SPHINCS+ (hash-based) | Signatures (conservative backup) |

**The near-term worry is "harvest now, decrypt later":** adversaries record encrypted traffic today and decrypt it once a quantum computer exists. The fix is **hybrid key exchange**: classical X25519 **and** ML-KEM together, so you're safe if either one holds. Already shipping in TLS (**X25519MLKEM768**) and SSH. Signatures are less urgent: nobody can go back in time and forge a signature that was checked yesterday.

**What to do now:** AES-256 and SHA-384+ for long-lived secrets; keep crypto agile (identifiers everywhere); adopt hybrid KEMs as your libraries offer them.

---

### 3.10 Putting it together: a secure channel or token (README §10)

Most real tasks are compositions: "store this blob encrypted", "give the client a tamper-proof token", "protect messages between two services". Walk these six decisions in order and you avoid every lab's bug:

| # | Question | Answer |
|---|---|---|
| 1 | **What property do I need?** | Only integrity/authenticity → MAC or signature, don't encrypt. Both secrecy and integrity → AEAD. Third parties must verify → signature, not a MAC. |
| 2 | **Symmetric or asymmetric?** | Both ends can share a key → symmetric (AEAD/HMAC), simpler and faster. Talking to a stranger → authenticated key agreement (ECDH + certificate or pinned key), then switch to symmetric. That's exactly TLS. |
| 3 | **Which AEAD and nonce strategy?** | XChaCha20-Poly1305 or AES-GCM-SIV for random nonces without bookkeeping; AES-GCM if you can guarantee unique nonces (counter, or random within the 2^32 budget). **The API makes the nonce, never the caller.** |
| 4 | **Bind the context** | Purpose, version, key id, audience and (for tokens) expiry go into the associated data or the signed payload, so a value can't be replayed elsewhere or downgraded. |
| 5 | **Where do keys live, how do they rotate?** | KMS/HSM with envelope encryption; a `kid` in every ciphertext/token; a strict `alg`/version allowlist. |
| 6 | **Verify before you act, in constant time** | Check the tag or signature first; compare with `compare_digest`; reject unknown versions and algorithms. |

**A concrete "encrypt a record at rest" recipe:**
- **Write:** make a per-record DEK from the CSPRNG → `AESGCM(DEK).encrypt(nonce, plaintext, aad = purpose ‖ tenant ‖ version)` → wrap the DEK with the KMS KEK → store `version ‖ kid ‖ nonce ‖ wrapped_dek ‖ ciphertext`.
- **Read:** unwrap the DEK through the KMS, then verify-and-decrypt.
- **Rotate the KEK:** re-wrap the DEKs; no data re-encryption.
- **Delete a tenant for good:** destroy their KEK (crypto-shredding).

Built on a vetted library, this one pattern sidesteps ECB, nonce reuse, padding oracles, length extension, timing bugs and weak randomness all at once. That's the point of the module project ([part 4](#project-05-portfolio-secure-envelope-library-and-crypto-misuse-linter)).

---

### 3.11 Further reading and ethics

**Reading** (from the README):
- Boneh & Shoup, [*A Graduate Course in Applied Cryptography*](https://toc.cryptobook.us/) (free)
- Aumasson, *Serious Cryptography* (2nd ed.): the best practitioner book
- [Cryptopals](https://cryptopals.com/) sets 1-2 (ECB, CBC padding oracle, CTR); the labs mirror them
- NIST SP 800-38A/D (modes, GCM), SP 800-108 (KDFs), SP 800-132 (PBKDF2), FIPS 180-4 (SHA-2), FIPS 202 (SHA-3), FIPS 203/204/205 (PQC), SP 800-131A (key lengths)
- RFC 2104 (HMAC), 5869 (HKDF), 8017 (PKCS#1, OAEP, PSS), 7748 (X25519), 8032 (Ed25519), 9106 (Argon2), 6979 (deterministic ECDSA), 8452 (AES-GCM-SIV)
- Vaudenay 2002 (CBC padding oracles); Bleichenbacher 1998; Böck et al., "Nonce-Disrespecting Adversaries" (GCM nonce reuse)
- OWASP Cryptographic Storage, Password Storage and Key Management cheat sheets; libsodium, Tink and pyca `cryptography` docs

**Ethics and law:** the labs attack toy services on your own machine that deliberately hand you the oracle. Attacking real crypto systems, decrypting other people's traffic, or cracking password databases you don't own is illegal (CFAA, wiretap and interception laws, and more), however "academic" it feels. Practice on Cryptopals, CryptoHack, CTFs and your own systems; disclose real findings responsibly. And in real work, the ethical and effective move is the same: don't roll your own, use a vetted library, and get a cryptographer to review anything novel.

---

## 4. Labs, with answers

Run all five: `make test-labs M=05` from the repo root. Each lab follows the same pattern: a `vulnerable/` service, a `patched/` service with the **same interface**, one `exploit/attack.py` that runs unchanged against both, and a `test.sh` that passes only if the exploit **succeeds against `vulnerable/` and prints `EXPLOIT FAILED` against `patched/`**. All five passed when this sheet was written (on macOS).

The labs run anywhere with Python 3 (Mac, the `lab` VM, or the lab container via `make lab-shell`). Labs 05.1 and 05.2 need the `cryptography` package; their `test.sh` uses the system `python3` if it already has it, otherwise builds a throwaway venv and installs it from PyPI.

| Lab | Bug | Fix | Result |
|---|---|---|---|
| 05.1 ECB cut-and-paste | AES-ECB token | AES-256-GCM | Forged admin token; patched: `InvalidTag` |
| 05.2 CBC padding oracle | Unauthenticated CBC + padding-valid bit | AES-256-GCM | Secret decrypted in ~5,000-6,300 queries; patched gives up after 256 |
| 05.3 Length extension | `SHA256(secret ‖ msg)` | HMAC-SHA256 + `compare_digest` | Forged at secret length 16; patched: none up to 32 |
| 05.4 Timing compare | Early-exit byte loop | `hmac.compare_digest` | 20-byte secret recovered; patched recovers only zeros |
| 05.5 Weak token | `random.Random(time)` | `secrets.token_hex(16)` | Token predicted; patched: no match in 600 s |

### Lab 05.1: ECB cut-and-paste, forge an admin token

[LAB.md](../modules/05-applied-cryptography/labs/ecb-cut-paste/LAB.md) · [SOLUTION.md](../modules/05-applied-cryptography/labs/ecb-cut-paste/SOLUTION.md) · [exploit/](../modules/05-applied-cryptography/labs/ecb-cut-paste/exploit/) · Medium · 1-2 h · folder `modules/05-applied-cryptography/labs/ecb-cut-paste`

**Goal:** forge an "admin" token using only the server's own token-issuing function, by splicing ECB blocks. Then switch to AES-GCM and watch the spliced token get rejected.

**The bug** ([vulnerable/token_service.py](../modules/05-applied-cryptography/labs/ecb-cut-paste/vulnerable/token_service.py)): the server builds `name=<username>&id=1000&role=user`, pads it with PKCS7 and encrypts it with `modes.ECB()` under a random 16-byte key. `authorize()` decrypts any token and trusts the `role` field. It strips `&` and `=` from usernames, so the obvious "type `x&role=admin` as your name" fails (you get `name=xroleadmin`, role still `user`). Developers often stop there and think they're safe. But ECB lets the attacker inject at the **ciphertext** level, where input filtering doesn't matter.

**First, see ECB's tell:** a username of 43 `A`s makes ciphertext blocks 1 and 2 identical. Why 43: `name=` is 5 bytes, so 11 A's finish block 0, and the next 32 fill blocks 1 and 2 with nothing but A's. (32 A's would give only one full block of A's, so no repeat.) That repetition is how you spot ECB from outside.

**The attack idea, in plain words:** the attacker controls the username, so they control **where block boundaries fall**. They ask the server for two tokens:

1. A **donor** token whose second block is exactly `admin` + eleven `0x0b` bytes (valid PKCS7 padding for a 5-byte last block). Username: 11 filler bytes to finish block 0, then `admin` + padding. The server encrypts that block for them; they never touch the key.
2. A **victim** token where `user` + padding sits **alone** in the last block. Username: 13 bytes, because `5 + 13 + 14 ("&id=1000&role=") = 32`, exactly two blocks.
3. Replace the victim's last block with the donor's admin block and submit it.

Plaintext blocks (16 bytes each):

| | Block 0 | Block 1 | Block 2 | Block 3 |
|---|---|---|---|---|
| Donor | `name=AAAAAAAAAAA` | **`admin` + `0b`×11** | `&id=1000&role=us` | `er` + `0e`×14 |
| Victim | `name=BBBBBBBBBBB` | `BB&id=1000&role=` | `user` + `0c`×12 | |
| Forged | victim block 0 | victim block 1 | **donor block 1** | |

Note: `role=` ends block 1; only `user` + padding is in the final block.

Each block decrypts fine under the key, the final block has valid padding, and the parser reads `role=admin`. The server can't tell the last block came from a different token.

**Result:** against `vulnerable/`, the forged profile is `{'name': 'BBBBBBBBBBBBB', 'id': '1000', 'role': 'admin'}` → `EXPLOIT SUCCEEDED`. Against `patched/`, the same splice raises `InvalidTag` → `EXPLOIT FAILED`. (`InvalidTag` has an empty message; that's normal.) Code: [exploit/attack.py](../modules/05-applied-cryptography/labs/ecb-cut-paste/exploit/attack.py).

**The fix** ([patched/token_service.py](../modules/05-applied-cryptography/labs/ecb-cut-paste/patched/token_service.py)):

```python
_KEY = AESGCM.generate_key(bit_length=256)
_AEAD = AESGCM(_KEY)
# make_token:
nonce = os.urandom(12)
return nonce + _AEAD.encrypt(nonce, profile, None)   # ct includes the 16-byte tag
# authorize:
pt = _AEAD.decrypt(token[:12], token[12:], None)      # raises InvalidTag if tampered
```

| Change | Why it closes the hole |
|---|---|
| ECB → **AES-256-GCM** | The 16-byte tag covers every ciphertext byte. Splice, reorder or flip anything and `decrypt` raises **before** the parser runs. |
| Random 12-byte nonce per token | Same profile encrypts differently every time; no repeated blocks; pieces of two tokens can't be combined. |
| No padding | GCM is a stream mode; there is no `user` + padding block to target. |
| Parser unchanged | The parser was never the bug. Integrity was. |

A patched token is 12 (nonce) + 36 (ciphertext, same length as the 36-byte profile, no padding) + 16 (tag) = **64 bytes**. Flipping one bit anywhere gives `InvalidTag`.

**Not covered:** a stolen *valid* token still works (add expiry, bind to session/device, support revocation); nonce reuse would break GCM (random 96-bit nonces are fine up to ~2^32 tokens per key); no associated data, so a token could be replayed to another service using the same key; no `kid` or rotation. For real user tokens prefer a vetted format (PASETO, a well-configured JWT, or opaque server-side session IDs, Module 09).

**Detection:** SAST for `modes.ECB`, `AES/ECB`, `ECB` anywhere; black-box ECB detector (repeated 16-byte blocks for repeated input); runtime spikes in token-parse or `InvalidTag` errors.

**What test.sh checks:** finds or builds a Python with `cryptography`; runs the exploit against `vulnerable/` (must exit 0) and `patched/` (output must contain `EXPLOIT FAILED`). Prints `PASS`.

**Common mistakes:** admin block without exactly eleven `0x0b` bytes (`bad padding`); victim username not 13 bytes, so `user` isn't alone; splicing the donor's other blocks instead of keeping the victim's; trying `&role=admin` in the username.

### Lab 05.2: CBC padding oracle, decrypt without the key

[LAB.md](../modules/05-applied-cryptography/labs/cbc-padding-oracle/LAB.md) · [SOLUTION.md](../modules/05-applied-cryptography/labs/cbc-padding-oracle/SOLUTION.md) · [exploit/](../modules/05-applied-cryptography/labs/cbc-padding-oracle/exploit/) · Medium-Hard · 2-3 h · folder `modules/05-applied-cryptography/labs/cbc-padding-oracle`

**Goal:** decrypt a secret encrypted with AES-CBC using only a function that says whether a submitted ciphertext has valid padding. No key. Then switch to AES-GCM and watch the oracle vanish.

**The bug** ([vulnerable/oracle.py](../modules/05-applied-cryptography/labs/cbc-padding-oracle/vulnerable/oracle.py)): `get_message()` returns `IV ‖ AES-CBC(secret)`. `padding_ok(blob)` decrypts **any** blob the attacker sends and returns `_valid_pkcs7(pt)` (marked `# BUG: leaks padding validity to the client`). Nothing checks that the ciphertext is one the server made.

**The setup in numbers:** the secret is 46 bytes, so PKCS7 adds `02 02` → 48 bytes = 3 ciphertext blocks, plus a 16-byte IV = **64-byte blob**. Flip one bit in the last byte of the second-to-last block and the oracle flips from `True` to `False`, because the last plaintext byte changed from `02` to `03`. That's malleability turning into a leak.

**The attack idea, in plain words** (see [§3.2](#cbc-malleable-and-padding-oracles-22)):

1. Take the block you want to read, `C_i`. Put a made-up 16-byte block in front of it and send the pair to the oracle, so the server uses your block as "the previous block".
2. Vary the **last byte** of your made-up block through 0-255. Exactly when the oracle says "valid", the decrypted last byte is `01`. That tells you the last byte of the intermediate `D_k(C_i)` (= your guess ⊕ `01`).
3. **False positive check:** sometimes a guess gives valid `02 02` instead of `01`. Change the byte just before and ask again; if it's still valid, it really was a 1-byte pad.
4. Set the known byte so it decrypts to `02`, search the next byte until the padding is `02 02`. Repeat with `03 03 03`, up to sixteen `10`s. Now you have the whole intermediate block.
5. XOR the intermediate with the **real** previous block (the IV for the first block) to get the plaintext. Do every block, then strip the padding.

The made-up blocks are only used to learn `D_k(C_i)`, which doesn't depend on the previous block. The real previous block turns it into plaintext.

**Result:** against `vulnerable/`: `recovered in N oracle queries: b'the launch code is 0000-1234-ACED; tell no one'` → `EXPLOIT SUCCEEDED`. N varies with the random key and IV: about **5,040** on one run on this Mac, and about 4,500 to 7,300 over 100 runs. That's about 128 queries per byte on average, under a tenth of a second locally. Against `patched/`: `attack aborted on block 1 after 256 oracle queries: no valid padding byte found` → `EXPLOIT FAILED`. Code: [exploit/attack.py](../modules/05-applied-cryptography/labs/cbc-padding-oracle/exploit/attack.py).

**The fix** ([patched/oracle.py](../modules/05-applied-cryptography/labs/cbc-padding-oracle/patched/oracle.py)):

```python
def padding_ok(blob: bytes) -> bool:
    nonce, ct = blob[:12], blob[12:]
    try:
        _AEAD.decrypt(nonce, ct, None)     # integrity checked first; no padding to probe
        return True
    except Exception:
        return False                        # single, uninformative failure
```

| Change | Effect |
|---|---|
| CBC → **AES-256-GCM** | The tag is verified **before** any plaintext is released. A forged previous block changes the ciphertext, so the tag fails. |
| No padding at all | GCM is a stream mode: nothing to be "valid" about. |
| One `except` → `False` | Every forgery gets the same answer. The only question left is "is this exactly the server's ciphertext?", which the attacker already knows. |

The patched blob is 74 bytes = 12 nonce + 46 ciphertext + 16 tag. The same exploit slices it into 16-byte "blocks", tries all 256 values on the first byte, every one fails the tag, and it gives up. Nothing in the exploit special-cases the patched target.

**Not covered:** GCM nonce reuse (catastrophic); no associated data (a ciphertext could be replayed in another context); a new oracle if the server behaves differently *after* successful decryption (e.g. parse errors); a hand-rolled `==` tag check would leak by timing (lab 05.4; `cryptography` checks in constant time); the key is a module global, not in a KMS.

**Detection:** SAST for `modes.CBC` without a separate verified MAC, and any "decrypt then check padding" code; at runtime, many decrypt failures from one client, or the same ciphertext sent repeatedly with one byte of the previous block counting up. Rate-limit and alert.

**What test.sh checks:** same as 05.1: exploit exits 0 against `vulnerable/`, prints `EXPLOIT FAILED` against `patched/`, then `PASS`.

**Common mistakes:** accepting the `02 02` false positive (last block decrypts to garbage); forgetting the first block's "previous block" is the IV; not recomputing known bytes as `intermediate ⊕ pad` for each new pad value; forgetting to strip padding at the end.

### Lab 05.3: SHA-256 length extension, forge a MAC without the key

[LAB.md](../modules/05-applied-cryptography/labs/length-extension/LAB.md) · [SOLUTION.md](../modules/05-applied-cryptography/labs/length-extension/SOLUTION.md) · [exploit/](../modules/05-applied-cryptography/labs/length-extension/exploit/) · Medium-Hard · 2-3 h · folder `modules/05-applied-cryptography/labs/length-extension`

**Goal:** forge a valid tag for a message you didn't write, against a server using `tag = SHA256(secret ‖ msg)`, knowing only one legitimate `(msg, tag)` pair. Then switch to HMAC.

**The pieces:** [common/sha256.py](../modules/05-applied-cryptography/labs/length-extension/common/sha256.py) is a normal pure-Python SHA-256 with two extra knobs an attacker needs: start from a given state instead of the standard one, and pretend some number of bytes were already hashed. Python's `hashlib` doesn't expose these, but the SHA-256 algorithm is public, so an attacker can always reimplement it.

**The bug** ([vulnerable/mac_service.py](../modules/05-applied-cryptography/labs/length-extension/vulnerable/mac_service.py)): `sign(msg) = sha256(_SECRET + msg)` (marked `# BUG: secret-prefix construction`), and `verify` recomputes it and compares with `==`. `is_admin(msg)` grants admin to any authenticated message containing `&admin=true`.

**The attack idea, in plain words** (see [§3.3](#macs-and-the-length-extension-trap-32)):

1. The attacker has one legit pair: `msg = "user=guest&admin=false"` (22 bytes) and its tag.
2. Guess the secret's length `L` (try 0, 1, 2, …). For each guess, work out the glue padding SHA-256 would have added to `secret ‖ msg`. With the real `L = 16`: 16 + 22 = 38 bytes, so glue = `0x80` + 17 zero bytes + the length `0x130` (304 bits = 38 bytes) as an 8-byte number = 26 bytes, landing exactly on 64.
3. Load the tag as SHA-256's internal state (the 32-byte tag is just eight 4-byte state words) and continue hashing the suffix `&admin=true`, telling the engine 64 bytes were already processed.
4. Submit `msg ‖ glue ‖ "&admin=true"` with the new tag. The server hashes `secret ‖ that`, which is exactly what the attacker extended, so it verifies. Only the correct `L` gives a match.

The forged message has binary junk (the glue) in the middle and still contains `&admin=false`. That doesn't matter here because `is_admin` only looks for the substring `&admin=true`. Real parsers that take the last value of a repeated key, or ignore junk, are just as exploitable; parsers that take the first value or reject binary bytes are not. Never rely on parser strictness: fix the MAC.

**Result:** against `vulnerable/`: `forged at secret_len=16` → `EXPLOIT SUCCEEDED: forged a valid tag granting admin (no secret)`, after 17 `verify` calls (L = 0…16), in about 20 ms. Against `patched/`: `no forgery up to secret_len=32` (33 guesses) → `EXPLOIT FAILED`. Code: [exploit/attack.py](../modules/05-applied-cryptography/labs/length-extension/exploit/attack.py).

**The fix** ([patched/mac_service.py](../modules/05-applied-cryptography/labs/length-extension/patched/mac_service.py)):

```python
def sign(msg: bytes) -> bytes:
    return hmac.new(_SECRET, msg, hashlib.sha256).digest()

def verify(msg: bytes, tag: bytes) -> bool:
    expected = hmac.new(_SECRET, msg, hashlib.sha256).digest()
    return hmac.compare_digest(expected, tag)      # constant-time
```

| Change | Why it closes the hole |
|---|---|
| `H(secret ‖ msg)` → **HMAC-SHA256** | The visible tag is the **outer** hash over the inner digest. Extending it isn't what the server computes; recomputing the outer hash needs the key. |
| `==` → `hmac.compare_digest` | Comparison time doesn't depend on matching bytes (lab 05.4). |
| `hashlib`, not custom code | No home-made crypto in the server. |

**Not covered:** replay (a captured pair stays valid forever: add a timestamp or nonce inside the signed message and reject stale ones); parser ambiguity (sign exact serialized bytes, parse strictly); non-repudiation (every verifier can also forge: use Ed25519 if third parties must verify); key management.

**Detection:** SAST/review for `hash(secret + msg)` or `md5/sha1/sha256(key ‖ data)` used as a MAC.

**What test.sh checks:** first self-tests the pure-Python SHA-256 against `hashlib` on four inputs (empty, `abc`, 56 bytes where padding spills into a second block, and 130 bytes); then the usual vulnerable-succeeds / patched-fails check, with a maximum secret-length guess of 32.

**Common mistakes:** leaving the glue out of the byte count already processed (nothing ever verifies); building the forged message as `msg + suffix` without the glue; passing bits instead of bytes to the glue calculation; confusion over `\x010` in the printed message (it's bytes `01 30`, Python prints `0x30` as `0`).

### Lab 05.4: Timing-unsafe compare, recover a secret byte by byte

[LAB.md](../modules/05-applied-cryptography/labs/timing-compare/LAB.md) · [SOLUTION.md](../modules/05-applied-cryptography/labs/timing-compare/SOLUTION.md) · [exploit/](../modules/05-applied-cryptography/labs/timing-compare/exploit/) · Easy-Medium · 1 h · folder `modules/05-applied-cryptography/labs/timing-compare`

**Goal:** recover a 20-byte secret token from a comparison that stops at the first wrong byte, then fix it with a constant-time compare.

**The bug** ([vulnerable/compare.py](../modules/05-applied-cryptography/labs/timing-compare/vulnerable/compare.py)): `check()` loops over the candidate and the secret and `return`s at the first mismatch (marked `# BUG: early exit`). To make the lab reliable, `check()` also returns `compared`, the number of bytes it looked at, as a **noise-free stand-in for timing**. `compared` = correct leading bytes + 1. A wrong-length candidate returns 0 immediately (in real life, a length leak too).

**The attack idea, in plain words:**

1. Make candidates of the right length (20 bytes): the bytes you already know, then a guess, then filler.
2. For the current position, try all 256 guess values. 255 of them stop at the same place; **exactly one gets one byte further**. That's the secret's byte. (A histogram for byte 0: `{1: 255, 2: 1}`.)
3. Keep it and move to the next position.
4. **Last byte:** every guess compares all 20 bytes, so the signal can't tell them apart. Use the yes/no result instead: the right guess returns `True`.

That's at most 256 × 20 = 5,120 guesses instead of 256^20. In the real world you'd measure nanoseconds, repeat each guess many times, and compare medians.

**Result:** against `vulnerable/`: `recovered = <40 hex chars>  verified=True` → `EXPLOIT SUCCEEDED`. Against `patched/`: every guess reports `compared = 20` (histogram `{20: 256}`), so the exploit keeps its default `0x00` everywhere: `recovered = 0000…0000  verified=False` → `EXPLOIT FAILED`. Code: [exploit/attack.py](../modules/05-applied-cryptography/labs/timing-compare/exploit/attack.py).

**Real timing, measured in SOLUTION.md** (4 KiB secret, mismatch at the first vs last byte): `==` took ~41 ns vs ~97 ns (it gets slower the later the mismatch); `compare_digest` took ~2,840 ns vs ~2,740 ns (the same, within noise). `compare_digest` is slower in absolute terms because it deliberately touches every byte. That's the price of not leaking. Python's `bytes ==` uses `memcmp`, which stops early, so "it's in C" doesn't make it safe.

**The fix** ([patched/compare.py](../modules/05-applied-cryptography/labs/timing-compare/patched/compare.py)):

```python
def check(candidate: bytes):
    ok = hmac.compare_digest(candidate, _SECRET)
    return ok, len(_SECRET)        # `compared` is constant -> no timing signal
```

`compare_digest` XOR-accumulates differences over every byte with no data-dependent branch, and is written in C to resist compiler shortcuts. The lab's timing proxy is now constant too.

**Not covered:** length leaks (fine here because the length is fixed at 20 and not secret; for variable lengths, HMAC both sides with a random key and compare digests); other side channels (unblinded RSA/ECDSA, cache timing, secret-dependent branches like logging near-misses); online guessing of short secrets like PINs (needs rate limiting); storing the token in plaintext (store a hash and compare hashes).

**Detection:** SAST for `==`, `!=`, `memcmp`, `strcmp` on secrets, MACs, tokens, signatures; review auth checks that return early.

**What test.sh checks:** pure stdlib, deterministic (uses the byte count, not wall-clock time): exploit succeeds against `vulnerable/`, prints `EXPLOIT FAILED` against `patched/`.

**Common mistakes:** wrong candidate length (everything reports 0); using the timing signal for the last byte; taking the first guess that goes further instead of the best of all 256; trusting a noisy real-timing version with too few samples.

### Lab 05.5: Predictable token, predict a password-reset token

[LAB.md](../modules/05-applied-cryptography/labs/weak-token/LAB.md) · [SOLUTION.md](../modules/05-applied-cryptography/labs/weak-token/SOLUTION.md) · [exploit/](../modules/05-applied-cryptography/labs/weak-token/exploit/) · Easy-Medium · 1 h · folder `modules/05-applied-cryptography/labs/weak-token`

**Goal:** predict a victim's password-reset token made by a time-seeded Mersenne Twister, knowing only roughly when it was issued. Then switch to `secrets`.

**The bug** ([vulnerable/token_service.py](../modules/05-applied-cryptography/labs/weak-token/vulnerable/token_service.py)):

```python
rng = random.Random(issued_at)           # BUG: predictable seed, non-CSPRNG
token = rng.getrandbits(128)
```

Two separate mistakes: `random` is the Mersenne Twister (deterministic, state recoverable from output), **and** the seed is the current Unix second. Note that this is `random.getrandbits`: proof that `getrandbits` is not a safe source (see the [note](#35-randomness-readme-5)). Also, `check_token` compares with `==`.

**See it:** two calls with the same second give the **same** token (`96dfd2e7…` for second 1,700,000,321), so two users resetting in the same second would even share a token. The next second gives a completely different-looking token, but it's still a pure function of the clock.

**The attack idea, in plain words:**

1. The attacker knows when the token was issued to within a few minutes (they triggered the reset themselves, or read the email's `Date:` header).
2. For every second in that window, they seed their own `random.Random` with it and generate a token exactly like the server does.
3. They try each candidate on the reset endpoint (in the lab, `check_token`). One of them is the victim's.

The lab's window is ±300 s = **600 seeds**, about **9.2 bits** of real unpredictability for a "128-bit" token. Even a full hour is only 3,601 seeds, a fraction of a second offline and a few thousand requests online if there's no rate limit. And even with an unguessable seed, 624 leaked 32-bit MT outputs (156 old tokens) let an attacker clone the generator and predict all future tokens (SOLUTION.md step 4 shows this). That's why the fix is "use a CSPRNG", not "seed it better".

**Result:** against `vulnerable/`: `predicted token at second 1700000321: 96dfd2e74eb19bace7233231bb0da9f8` → `EXPLOIT SUCCEEDED`. Against `patched/`: `searched 600 seconds, no match` → `EXPLOIT FAILED`. Code: [exploit/attack.py](../modules/05-applied-cryptography/labs/weak-token/exploit/attack.py).

**The fix** ([patched/token_service.py](../modules/05-applied-cryptography/labs/weak-token/patched/token_service.py)):

```python
return secrets.token_hex(16), issued_at       # 128 bits from the OS CSPRNG
...
return hmac.compare_digest(user_token, real_token)
```

| Change | Why it closes the hole |
|---|---|
| `random.Random(time)` → `secrets.token_hex(16)` | Reads the OS CSPRNG (`getrandom(2)` / `/dev/urandom`): no seed, no recoverable state, 2^128 possibilities. |
| `issued_at` no longer feeds the token | The clock is public; it must never be a source of secrecy. (It's still returned only to keep the interface.) |
| `==` → `hmac.compare_digest` | Bonus: no timing leak on the check (lab 05.4). |

**Not covered (randomness is necessary, not sufficient):** tokens must be single-use, expire quickly (15-60 min) and be bound to the account; store a **hash** of the token server-side; tokens in URLs leak via `Referer`, logs, history and link-preview bots; rate-limit the reset endpoint anyway (also stops email bombing); early-boot entropy on VMs (`secrets` uses `getrandom`, which blocks until seeded).

**Detection:** SAST for `random`, `Math.random`, `rand()`, `mt19937`, `seed(time/pid/counter)` used for tokens, keys, nonces, salts, session IDs, OTPs; grep for "token", "nonce", "salt", "otp", "reset" near a non-crypto RNG.

**What test.sh checks:** pure stdlib, deterministic (the victim's second is fixed): vulnerable predicts the token, patched prints `EXPLOIT FAILED`.

**Common mistakes:** reusing one module-level `random` (other calls consume outputs) instead of a fresh `Random(seed)` per guess; hex formatting that drops leading zeros; thinking `random.Random()` with no seed is fixed (still MT, still clonable); seeding with `time.time_ns()` (wider search, about 2^38 for a few minutes, still feasible, and MT is still clonable).

### Project 05 (portfolio): secure-envelope library and crypto-misuse linter

[project.md](../modules/05-applied-cryptography/project.md). Build "a paved road plus a guardrail":

**1. A misuse-resistant library** on a vetted backend (`cryptography`, libsodium or Tink), one obvious way per task:

| API | Under the hood |
|---|---|
| `seal(plaintext, context)` / `open(token, context)` | AEAD (XChaCha20-Poly1305, AES-GCM-SIV, or AES-GCM with safe nonces), `context` as associated data, version + `kid` in the header |
| `mac(msg)` / `verify(msg, tag)` | HMAC-SHA256, constant-time verify |
| `hash_password` / `verify_password` | Argon2id, standard encoded format, optional pepper from a KMS |
| `random_token(nbytes)` | CSPRNG only |
| `derive_keys(master, labels)` | HKDF with a separate label per key |

Requirements: the API **never takes a nonce** from the caller; keys come from a pluggable provider (`env` for dev, KMS for prod) with **envelope encryption**; a versioned token format `vN.kid.<aead-ct>` where `open` rejects unknown versions (no downgrade); tests that replay all five lab attacks and show the library resists them.

**2. A linter** (Semgrep and/or an AST pass) that flags `modes.ECB`, unauthenticated CBC/CTR, hard-coded or caller-supplied nonces/IVs, `hashlib.*(secret + msg)` MACs, fast-hash password storage, `random`/`Math.random`/`rand()` for secrets, `==`/`memcmp` on secrets, `verify=False`/`CERT_NONE`, textbook/PKCS#1 v1.5 RSA, and hard-coded keys. Each finding: file:line, why it's dangerous, the fix. It should **light up on this book's `vulnerable/` lab code and be clean on `patched/`**.

Should-haves: SARIF output for GitHub code scanning, a pre-commit hook, a key-rotation drill (encrypt under KEK v1, rotate to v2, old data still opens), Argon2 benchmarks for your hardware. Nice-to-haves: hybrid PQC `seal` (X25519 + ML-KEM) behind the same API; a fuzzer that feeds `open` tampered tokens and checks it always fails closed.

Milestones: (1) `seal`/`open` + versioned header; (2) `mac`, `hash_password`, `random_token`, `derive_keys` with tests mirroring labs 05.3-05.5; (3) KMS provider + envelope + `kid` rotation; (4) linter on the lab corpus; (5) SARIF + pre-commit + CI; (6) stretch: PQC + fuzzing.

A great version makes the insecure thing **impossible to express** (no nonce parameter, no ECB option, no raw compare), not just discouraged, and is itself threat-modeled (key-provider outage → fail closed; partial rotation; malformed tokens; compromised KEK).

Interview pitch: *"Most crypto bugs are misuse, so I built a misuse-resistant API plus a linter. The API has no way to reuse a nonce or pick ECB, and the linter catches every lab vulnerability."*

---

## 5. Commands to remember

All labs are plain Python, so they run on your Mac, in the `lab` VM, or in the lab container (`make lab-shell`, which already has `cryptography`). Run lab commands from the lab's folder.

| Command | What it does | Where to run it |
|---|---|---|
| `make test-labs M=05` | Run all five Module 05 lab tests | Repo root (Mac, `lab` VM or container) |
| `bash test.sh` | Run one lab's automatic check | The lab's folder |
| `python3 exploit/attack.py vulnerable` / `patched` | Run the lab's provided exploit against one target (exit 0 = succeeded) | The lab's folder |
| `python3 -m venv /tmp/v && /tmp/v/bin/pip install -r common/requirements.txt` | Install `cryptography` for labs 05.1/05.2 | Lab folder (Mac or `lab` VM) |
| `python3 -c "import cryptography; print(cryptography.__version__)"` | Check `cryptography` is installed (needs ≥ 42) | Anywhere |
| `make lab-shell` | Open the lab container | Repo root |
| `python3 -c "import secrets; print(secrets.token_hex(16))"` | A safe 128-bit random token | Anywhere |
| `python3 -c "import secrets; print(secrets.token_urlsafe(32))"` | A safe URL-friendly token (256 bits) | Anywhere |
| `openssl rand -hex 32` | 32 random bytes from OpenSSL's CSPRNG (e.g. a key) | Anywhere |
| `head -c 32 /dev/urandom \| xxd -p` | 32 random bytes straight from the OS | Mac or Linux |
| `printf 'msg' \| openssl dgst -sha256 -hmac 'key'` | HMAC-SHA256 of a message | Anywhere |
| `printf 'abc' \| shasum -a 256` | SHA-256 (Mac); `sha256sum` on Linux | Mac / `lab` VM |
| `python3 -c "import hmac,hashlib; print(hmac.new(b'k', b'm', hashlib.sha256).hexdigest())"` | HMAC in Python | Anywhere |
| `grep -rnE 'modes\.ECB\|AES/ECB' .` | Find ECB use | Any codebase |
| `grep -rnE '\brandom\.(random\|randint\|getrandbits\|choice)\|Math\.random' .` | Find non-crypto RNG use (then check if it's for a secret) | Any codebase |
| `grep -rnE '(md5\|sha1\|sha256)\(.*(secret\|key).*\+' .` | Rough hunt for secret-prefix MACs | Any codebase |
| `bandit -r .` | Python SAST; flags `random` for security and weak hashes, among others (`pip install bandit`) | Any Python codebase |

---

## 6. Defense in depth

| Control | Layer | Stops | Does NOT stop | Lab |
|---|---|---|---|---|
| **Use an AEAD** (GCM, ChaCha20-Poly1305) | Primitive | Tampering, padding oracles, ECB splicing, bit-flipping | Nonce reuse; key compromise; replay without AD binding | 05.1, 05.2 |
| **Unique nonce per key** (or SIV / XChaCha) | Usage | Keystream reuse, GCM auth-key recovery | Weak keys; bad randomness | |
| **Associated data = context** | Usage | Replaying a ciphertext in another context | Attacks within the same context | |
| **HMAC / signatures** (not `H(secret‖m)`) | Construction | Length-extension forgery; tampering | Key leakage; wrong key for the purpose; replay | 05.3 |
| **Argon2id / scrypt / bcrypt + salt (+ pepper)** | Storage | Offline cracking, rainbow tables | Online guessing (needs rate limiting and MFA); phishing | |
| **CSPRNG for all secrets** | Usage | Predicted tokens, keys, nonces | Leaked secrets; token reuse; long expiry | 05.5 |
| **Constant-time compare / crypto** | Implementation | Timing recovery of tags and keys | Logic bugs; power/EM side channels; length leaks | 05.4 |
| **Authenticate peer keys** (certs, pinning) | Protocol | MITM on ECDH | Compromised endpoint; mis-issued cert | Module 02 |
| **KMS/HSM + envelope encryption** | Key management | Key theft from app or host; enables rotation and audit | App-level misuse; over-broad KMS permissions | |
| **Key rotation + versioned ciphertext** | Key management | Long-term exposure of one key | Compromise before the next rotation | |
| **Crypto agility + hybrid PQC** | Design | Future algorithm breaks; harvest-now-decrypt-later | Today's misuse; downgrade if negotiated | |
| **Vetted high-level libraries** | All | Whole classes of construction bugs | Using them wrong (nonces, key reuse) | |
| **Crypto-misuse linter in CI** (project) | SDLC | New ECB, `random`, `==`, secret-prefix MACs reaching main | Misuse the rules don't recognize; logic bugs | All |

---

## 7. Common mistakes

1. **ECB**, including by accident: Java's bare `"AES"` cipher name defaults to ECB in many providers. Leaks patterns and allows block splicing (lab 05.1).
2. **Encryption without authentication** (CBC or CTR with no verified MAC). Padding oracles and bit-flipping. Use an AEAD (lab 05.2).
3. **MAC-then-encrypt.** Padding still gets checked before the MAC, so the oracle survives (POODLE, Lucky13). Encrypt-then-MAC, or an AEAD.
4. **Nonce/IV reuse with GCM or CTR.** Keystream reuse, and for GCM, auth-key recovery and forgery of any message. Let the library make nonces; stay under ~2^32 random nonces per key.
5. **`H(secret ‖ message)` as a MAC.** Length extension. Use HMAC (lab 05.3).
6. **Fast hashes for passwords** (`sha256(pw)`), no salt, or one shared salt. GPUs crack them at billions per second. Use Argon2id with a per-user salt.
7. **HKDF (or one SHA-256) on a password.** HKDF assumes a strong input and doesn't slow guessing. Use Argon2, scrypt or PBKDF2.
8. **`random`, `Math.random`, `rand()` for tokens, keys, nonces, salts, session IDs, OTPs.** And **`random.getrandbits` is not an exception**: it's the same Mersenne Twister. Use `secrets` (lab 05.5).
9. **"Fixing" a PRNG by seeding it better** (`time_ns`, PID + time, `Random()` with OS seed). The output is still clonable from 624 values. Change the generator.
10. **`==` / `memcmp` on secrets, tags, signatures.** Timing leak. Use a constant-time compare (lab 05.4).
11. **Textbook or PKCS#1 v1.5 RSA, static-nonce ECDSA, one key pair for signing and encryption.** Use OAEP, PSS, Ed25519 or RFC 6979, and separate keys.
12. **Not authenticating the peer's key** in ECDH (MITM), or not verifying the full signed structure (JWT `alg` confusion).
13. **Keys in code, git, images or env vars**, shared across environments, never rotated. Use a KMS/secrets manager and scan for leaks.
14. **Rolling your own** protocol or construction instead of libsodium, Tink or platform primitives.
15. **No algorithm, version or key id** in ciphertexts and tokens, so you can't rotate keys or migrate algorithms.
16. **Encrypting when you should sign** (or the reverse), or encrypting without binding the context (replay).
17. **Thinking AES-128 vs AES-256 is the big decision.** The mode, nonce discipline and key management matter far more.
18. **Thinking "strip `&` and `=` from input" protects encrypted tokens.** The ECB attack never injects text; it rearranges ciphertext.

---

## 8. Interview questions, with short answers

**1. When would you use AES-GCM vs AES-CBC vs ChaCha20-Poly1305?**
Default to an AEAD: AES-GCM where there's AES hardware (AES-NI), ChaCha20-Poly1305 where there isn't (mobile, embedded; also constant-time by design). Both give secrecy and integrity and both need a unique nonce per key; use XChaCha20-Poly1305 or AES-GCM-SIV if you want random-nonce safety. CBC only for legacy interop, and only encrypt-then-MAC. Never ECB. Pass context as associated data.

**2. Why is ECB insecure, and how would you show it?**
Each block is encrypted independently, so identical plaintext blocks give identical ciphertext blocks (the ECB penguin), and blocks can be cut and pasted between ciphertexts because nothing binds them. Show it by encrypting a long run of one byte and pointing at the repeated ciphertext blocks, or (lab 05.1) by splicing an `admin`+padding block over the `user`+padding block of a token. Fix with an AEAD.

**3. What is a padding oracle and how does it decrypt without the key?**
An unauthenticated CBC receiver that reveals whether padding was valid (by error, status code, timing or behavior). Since `P_i = D_k(C_i) ⊕ C_{i-1}` and the attacker controls the previous block, they forge it until the last decrypted byte is `01`, learning one byte of `D_k(C_i)`, then `02 02`, and so on; XOR with the real previous block gives plaintext. About 128 queries per byte on average (lab 05.2: ~5,000-6,300 for 48 bytes). Fix: authenticate first (AEAD or encrypt-then-MAC).

**4. Why must you never reuse a nonce with AES-GCM?**
GCM is CTR plus a GHASH tag. Same (key, nonce) means the same keystream, so `C1 ⊕ C2 = P1 ⊕ P2` (secrecy gone), and it lets the attacker recover the auth key `H` and forge any message. Random 96-bit nonces: NIST's limit is ~2^32 messages per key (the birthday point where a repeat becomes likely is ~2^48). Beyond that use a counter, rotate keys, or use AES-GCM-SIV / XChaCha20-Poly1305.

**5. Explain SHA-256 length extension. Why does HMAC prevent it?**
SHA-256 is Merkle-Damgard: its output is its full internal state. Given `H(secret ‖ msg)`, an attacker loads that state and keeps hashing the glue padding plus a suffix, getting a valid tag for `secret ‖ msg ‖ glue ‖ suffix` without the secret; only the secret's length must be guessed. HMAC wraps the inner hash in an outer keyed hash; the attacker could extend only the inner one, which is never revealed. (Real case: Flickr's API, 2009, with MD5.)

**6. How should passwords be stored, and why not SHA-256?**
With a slow, salted, ideally memory-hard function: Argon2id first (e.g. OWASP minimum m = 19 MiB, t = 2, p = 1), then scrypt or bcrypt (cost ≥ 12), with a per-user random salt, tuned to ~100-250 ms, optionally with a pepper kept outside the database. SHA-256 is far too fast (GPUs: tens of billions per second), and without a salt identical passwords share a hash and rainbow tables work. Also rate-limit, add MFA, and prefer passkeys.

**7. Hash vs MAC vs signature?**
A hash detects accidental change only (an attacker recomputes it). A MAC uses a shared key: proves integrity and authenticity to key holders, but anyone who can verify can forge, so no proof to third parties. A signature uses a private key to sign and a public key to verify: only the holder can sign, anyone can check, giving non-repudiation. HMAC for internal symmetric auth; signatures when third parties verify.

**8. How do timing attacks on comparison work, and how do you prevent them?**
An early-exit compare takes longer the more leading bytes match, so measuring it (statistically, over many samples) reveals one byte at a time: 256 × n guesses instead of 256^n (lab 05.4: 5,120 max for 20 bytes). Prevent with `hmac.compare_digest`, `crypto_verify`, `subtle.ConstantTimeCompare`, `MessageDigest.isEqual`, and constant-time crypto generally (blinding, AES-NI, no secret-dependent branches or table lookups). Watch for length leaks.

**9. Why can't you use `random` / `Math.random()` for security tokens?**
They're statistical PRNGs: deterministic from a seed, and state recoverable from output (624 Mersenne Twister outputs rebuild the whole state). If seeded from time or PID, the seed is guessable (lab 05.5: ±5 minutes = 600 seeds ≈ 9 bits). Use a CSPRNG: `secrets`, `os.urandom`, `random.SystemRandom`, `crypto.randomBytes`, `SecureRandom`, `getrandom`. Note `random.getrandbits` is MT, not a CSPRNG.

**10. Explain envelope encryption and why it's used.**
The KMS holds a KEK that never leaves it. For each object, make a random DEK locally, encrypt the data with it (AES-GCM), have the KMS wrap the DEK, and store the wrapped DEK with the ciphertext. You don't ship bulk data to the KMS, the KEK stays protected and audited, KEK rotation only re-wraps DEKs, per-object DEKs limit blast radius, and deleting a key crypto-shreds the data.

**11. ECDH gives you a shared secret with anyone. What's the catch?**
"Anyone" includes a man-in-the-middle who ran ECDH with each side separately. You must authenticate the peer's public key (certificate chain, pinned key or known identity) and run the raw shared secret through a KDF. That's why TLS pairs ECDHE with certificate validation.

**12. Why avoid PKCS#1 v1.5 and textbook RSA?**
Textbook RSA is deterministic (leaks equality) and malleable (multiplicative). PKCS#1 v1.5 encryption is open to Bleichenbacher padding-oracle attacks (ROBOT, 2017, found it still live). Use OAEP for encryption (better: hybrid-encrypt a symmetric key) and PSS for signatures. For ECDSA, use a unique random or RFC 6979 deterministic nonce; reuse or bias leaks the key (PS3).

**13. What is crypto agility, and what's the downside?**
Being able to change algorithms or keys without re-architecting: version, algorithm and key ids in every ciphertext and token, swappable abstractions, an inventory. Downside: negotiation enables downgrade and misconfiguration (export suites, `alg: none`). Be agile at deployment (roll forward) but pin one strong choice at runtime and never negotiate down. Essential for the post-quantum move.

**14. What should an engineer do today about quantum computers?**
Guard against harvest-now-decrypt-later for long-lived secrets: AES-256 and SHA-384+ (Grover halves symmetric strength), crypto agility, and hybrid key exchange (X25519 + ML-KEM, e.g. TLS X25519MLKEM768) as libraries ship it. Plan migration to ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205). Signatures are less urgent than confidentiality.

**15. Design a client-side token carrying a user id and role.**
Prefer an opaque random session id (CSPRNG) looked up server-side, so the client holds no claims. If it must be self-contained, use a vetted format (signed JWT with EdDSA/ES256, or PASETO) with a strict `alg` allowlist (never `none`, never trust the token's `alg`), a `kid`, an audience, an expiry, and constant-time verification. If it must also be secret, use an AEAD with associated data binding purpose and `kid`. Keys in a KMS, rotation via `kid`. Never ECB, never unauthenticated.

**16. Would CBC with a random IV (no MAC) have stopped the lab 05.1 attack?**
It stops that exact block paste (each block depends on the previous ciphertext block, so a pasted block decrypts to garbage). But unauthenticated CBC is still malleable (flip bits in the previous block to change chosen bytes) and padding errors can become an oracle (lab 05.2). The real fix is integrity: an AEAD.

**17. MAC-then-encrypt vs encrypt-then-MAC?**
MAC-then-encrypt makes the receiver decrypt and unpad before it can check the MAC, so padding and MAC failures can be told apart by message or timing (POODLE, Lucky13). Encrypt-then-MAC verifies the MAC over the ciphertext first and rejects tampered input before decryption. AEADs do the safe thing for you.

**18. Which hashes are length-extendable?**
Ones that output their full Merkle-Damgard state: MD5, SHA-1, SHA-256, SHA-512. Not: SHA-512/256 and SHA-384 (truncated output hides part of the state), SHA-3 (sponge with hidden capacity), BLAKE2/BLAKE3 (finalization flag). HMAC is safe even with SHA-256 because the extendable inner hash is never revealed.

**19. When do you use HKDF vs Argon2?**
HKDF turns an already-strong secret (a DH output, a random master key) into several independent keys, one per `info` label. It's fast and adds no protection against guessing. Argon2 (or scrypt/PBKDF2) turns a weak secret (a password) into a key or stored hash, and is deliberately slow and memory-hungry. Never HKDF on a password.

---

## 9. If you remember nothing else

1. **Crypto fails by misuse, not by math.** Every primitive has preconditions. Break one and it fails silently.
2. **Default to an AEAD** (AES-GCM, ChaCha20-Poly1305) from a vetted, high-level library. Never ECB. Never encryption without authentication. Verify the tag before you use anything.
3. **Never reuse a nonce under the same key.** Let the library make nonces. Random 96-bit GCM nonces: stay under ~2^32 per key (NIST); XChaCha20 or AES-GCM-SIV if you want random nonces without worry.
4. **Use HMAC (or a signature), never `H(secret ‖ msg)`.** Merkle-Damgard hashes (MD5, SHA-1, SHA-256) are length-extendable.
5. **Passwords need slow, salted, memory-hard hashing:** Argon2id (or scrypt/bcrypt), per-user salt, cost tuned to ~100-250 ms, optional pepper outside the database. Never a plain fast hash; never HKDF.
6. **Secrets come from a CSPRNG: `secrets`, `os.urandom`, `SystemRandom`.** Not `random`, not `random.getrandbits`, not `Math.random`. A long token from a guessable seed is a short token.
7. **Compare secrets in constant time** (`hmac.compare_digest`). `==` leaks one byte at a time.
8. **Authenticate public keys** before trusting an ECDH result or a signature: certificates, pinning, strict `alg` allowlists.
9. **Key management is where systems really fail.** KMS/HSM, envelope encryption, a `kid` in every token, routine rotation, and never keys in code.
10. **Plan for change:** versioned formats, crypto agility without runtime downgrade, AES-256/SHA-384 for long-lived data, and hybrid post-quantum key exchange as libraries ship it.
