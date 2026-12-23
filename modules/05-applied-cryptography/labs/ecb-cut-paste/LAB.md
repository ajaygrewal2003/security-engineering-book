# Lab 05.1: ECB cut-and-paste → forge an admin token

**Difficulty:** Medium · **Time:** 1-2 hours · **Language:** Python (`cryptography`)

## Goal

Forge an "admin" profile token using only the server's token-issuing function as an oracle, exploiting the fact that AES-ECB encrypts each 16-byte block independently so ciphertext blocks can be cut and pasted. Then switch the server to authenticated encryption (AES-GCM) and watch the spliced token get rejected.

```
labs/ecb-cut-paste/
├── vulnerable/token_service.py   AES-ECB over "name=<u>&id=1000&role=user"
├── patched/token_service.py      AES-256-GCM (nonce||ct||tag)
├── exploit/attack.py             two make_token() calls + a block splice
└── test.sh                       builds a venv, installs `cryptography`
```

## Setup

```bash
cd modules/05-applied-cryptography/labs/ecb-cut-paste
python3 -m venv /tmp/v && /tmp/v/bin/pip install -r common/requirements.txt
/tmp/v/bin/python vulnerable/token_service.py alice      # see a token and its profile
```

## Steps

1. **See ECB's tell.** Make a token for `"A"*43` and look at the ciphertext in 16-byte blocks: blocks 1 and 2 are identical. Why 43? `name=` takes 5 bytes, so 11 A's finish block 0 and the next 32 fill blocks 1 and 2 with `AAAAAAAAAAAAAAAA`. (`"A"*32` would give only one full block of A's, so no repeat.) Two identical plaintext blocks give two identical ciphertext blocks. That determinism is the whole weakness.
2. **Build the admin block.** The profile is `name=<u>&id=1000&role=user`. `name=` is 5 bytes, so `username = "A"*11 + "admin" + "\x0b"*11` makes the second 16-byte block exactly `admin` + PKCS7 padding. Record that ciphertext block.
3. **Align a victim token.** With `username = "B"*13`, the text up to and including `role=` is 32 bytes, so `user` + padding lands in its own final block.
4. **Splice.** Replace the victim token's last block with the admin block. Decrypted, it reads `...&role=admin`.
5. `python3 exploit/attack.py vulnerable` then `... patched`.
6. `bash test.sh`.

## Hints

<details><summary>Hint 1: why can the parser be fooled by a pasted block?</summary>

ECB decryption of the spliced block yields `admin` + valid PKCS7 padding, and the field parser reads `role=admin`. The server never notices the ciphertext came from two different tokens, because ECB provides no integrity and no binding between blocks.
</details>

<details><summary>Hint 2: getting the padding right</summary>

The admin block must be valid as the *final* block after splicing, so it needs real PKCS7 padding. `admin` is 5 bytes, so pad with eleven `0x0b` bytes to fill 16.
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show</summary>

```python
admin_block = blocks(make_token(b"A"*11 + b"admin" + bytes([11])*11))[1]
victim      = blocks(make_token(b"B"*13))
forged      = b"".join(victim[:-1]) + admin_block
authorize(forged)  # {'name': 'BBBBBBBBBBBBB', 'id': '1000', 'role': 'admin'}
```
</details>

## Why the patch works

AES-GCM is an AEAD: it appends an authentication tag computed over the ciphertext (and any associated data). On decrypt, the tag is verified first; a spliced, reordered or bit-flipped ciphertext fails verification (`InvalidTag`) and never reaches the parser. The role is server-set inside authenticated plaintext, and tokens can't be recombined.

**What it does NOT cover:** a stolen *valid* token (use short expiry, bind to the session/device); a nonce reused across two messages under the same key (catastrophic for GCM, see the chapter and the module project); and key management (rotation, storage). For user-facing tokens, prefer a vetted format (signed/encrypted JWT, PASETO, or server-side session IDs) rather than rolling your own, see Module 09.

## Detection idea

- **Design review / SAST:** flag `modes.ECB`, `AES/ECB/*` (Java), `ECB` anywhere. There is almost no good reason to use ECB.
- **Black box:** encrypt input with long runs of a repeated byte and look for repeated 16-byte ciphertext blocks (the "ECB detector").
- **Runtime:** spikes in token-parse errors / `InvalidTag` can indicate tampering attempts.

## Stretch goals

1. Implement the **ECB byte-at-a-time decryption** attack (cryptopals #12): an oracle that appends a secret suffix before encrypting lets you recover the suffix one byte at a time.
2. Show that AES-**CBC** with attacker-controlled plaintext and no MAC is also malleable (bit-flipping in `C_{i-1}` flips chosen bits of `P_i`), motivating lab 05.2.
3. Add a nonce-reuse bug to the GCM version and recover the authentication key (forbidden-attack); explain why you must never reuse a GCM nonce.
