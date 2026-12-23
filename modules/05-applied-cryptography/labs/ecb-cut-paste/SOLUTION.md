# Solution — Lab 05.1 ECB cut-and-paste → forge an admin token

> **Spoiler warning.** This is the complete answer. Try the hints in [LAB.md](LAB.md) first; the "aha" of lining up block boundaries is worth earning.
> **Time to follow along:** 30-45 minutes.
> **Where to run it:** every command runs from the lab directory, `modules/05-applied-cryptography/labs/ecb-cut-paste`, on Linux, macOS, or inside `make lab-shell`. You need Python 3 with `cryptography` (`python3 -c "import cryptography"`), or the venv from LAB.md Setup (then use `/tmp/v/bin/python` instead of `python3`).
> The key is random per run, so your hex will differ from what's shown. The block *structure* is identical.

---

## 1. The bug in one paragraph

`vulnerable/token_service.py` builds a profile string `name=<username>&id=1000&role=user` and encrypts it with **AES in ECB mode** (`modes.ECB()` in `_ecb()`), handing the ciphertext to the user as their token. `authorize()` decrypts any token and trusts the `role` field. ECB encrypts every 16-byte block **independently with the same key**, and nothing (no MAC, no chaining) ties blocks together or to the token they came from. Since the attacker chooses `username`, they choose where block boundaries fall, so they can get the server to encrypt a block that is exactly `admin`+padding, then paste that block over the `user`+padding block of another token. The server decrypts `...&role=admin` and grants admin.

## 2. Background you need

Module README **2.1 ECB — never use it** (`../../README.md`).

```
 ECB:   C_i = E_k(P_i)        each block on its own

 P:  [ block 0 ][ block 1 ][ block 2 ]
        |           |          |
      E_k         E_k        E_k          same key, no chaining, no IV
        |           |          |
 C:  [  X    ][   Y    ][   Z    ]

 consequences:
   same P block  -> same C block    (leaks equality / patterns)
   any C block decrypts on its own  (blocks can be swapped between tokens)
```

**PKCS7 padding** fills the last block with `n` copies of byte `n`. A 5-byte final block (`admin`) needs 11 bytes of `0x0b`.

## 3. Step-by-step walkthrough

### Step 1 — See a normal token

```bash
# dir: modules/05-applied-cryptography/labs/ecb-cut-paste
python3 vulnerable/token_service.py alice
```

```
token: 28402fd99c9e2af5d8fc41bab319de9bebb81697ff160373c523a4c148d83f8d
profile: {'name': 'alice', 'id': '1000', 'role': 'user'}
```

`name=alice&id=1000&role=user` is 28 bytes, padded to 32 = two blocks = 64 hex characters. The role is set by the server; you only control `alice`.

### Step 2 — See ECB's tell: identical blocks

```bash
# dir: modules/05-applied-cryptography/labs/ecb-cut-paste
python3 - <<'EOF'
import sys; sys.path.insert(0, 'vulnerable'); import token_service as s
t = s.make_token("A"*43)
for i in range(0, len(t), 16): print(i//16, t[i:i+16].hex())
EOF
```

```
0 eb13f402d7861c4229dc11d553638a9d
1 0270db0330717eab0422d3f0e928a40e
2 0270db0330717eab0422d3f0e928a40e
3 cbc2b2330d73f125c40fc32d31537d7d
4 bcaa8c25f9952640efb65b70c91a9417
```

Blocks 1 and 2 are byte-for-byte identical. Why 43 A's? `name=` takes 5 bytes, so the first block is `name=` + 11 A's; then 32 more A's fill blocks 1 and 2 completely with `AAAAAAAAAAAAAAAA`. Same plaintext block → same ciphertext block. (LAB.md step 1 suggests `"A"*32`; with the 5-byte `name=` prefix that only fills *one* full block of A's, so you won't see a repeat. Use 43, or any length ≥ 43.)

This is also how you detect ECB from the outside: feed long runs of one byte and look for repeated 16-byte ciphertext blocks.

### Step 3 — Plan the block boundaries

Print the plaintext blocks the server will encrypt for the two usernames we'll use:

```bash
# dir: modules/05-applied-cryptography/labs/ecb-cut-paste
python3 - <<'EOF'
import sys; sys.path.insert(0, 'vulnerable'); import token_service as s
def show(p):
    p = s._pkcs7(p)
    for i in range(0, len(p), 16): print(f"  block {i//16}: {p[i:i+16]!r}")
u1 = b"A"*11 + b"admin" + bytes([11])*11
print("token 1 plaintext:"); show(b"name=" + u1 + b"&id=1000&role=user")
u2 = b"B"*13
print("token 2 plaintext:"); show(b"name=" + u2 + b"&id=1000&role=user")
EOF
```

```
token 1 plaintext:
  block 0: b'name=AAAAAAAAAAA'
  block 1: b'admin\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b'
  block 2: b'&id=1000&role=us'
  block 3: b'er\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e'
token 2 plaintext:
  block 0: b'name=BBBBBBBBBBB'
  block 1: b'BB&id=1000&role='
  block 2: b'user\x0c\x0c\x0c\x0c\x0c\x0c\x0c\x0c\x0c\x0c\x0c\x0c'
```

**Token 1 (the "donor"):** 11 filler A's complete block 0, so our `admin` + eleven `0x0b` bytes become block 1 *on its own*. That block is what a valid final block saying `admin` looks like. The `0x0b` bytes survive because `make_token` only strips `&` and `=`.

**Token 2 (the "victim"):** 13 B's make `name=BBBBBBBBBBBBB&id=1000&role=` exactly 32 bytes (5 + 13 + 14), so `user` + padding sits alone in the last block.

```
 donor:   [name=AAAAAAAAAAA][admin + 0b*11][&id=1000&role=us][er + 0e*14]
                                  |
                                  | cut
                                  v
 victim:  [name=BBBBBBBBBBB][BB&id=1000&role=][user + 0c*12]   <- replace this block
 forged:  [name=BBBBBBBBBBB][BB&id=1000&role=][admin + 0b*11]
```

### Step 4 — Splice by hand

```bash
# dir: modules/05-applied-cryptography/labs/ecb-cut-paste
python3 - <<'EOF'
import sys; sys.path.insert(0, 'vulnerable'); import token_service as s
a = s.make_token(b"A"*11 + b"admin" + bytes([11])*11)
v = s.make_token(b"B"*13)
ab = a[16:32]                 # donor block 1
forged = v[:32] + ab          # victim blocks 0,1 + donor block 1
print("admin block:", ab.hex())
print("forged:", forged.hex())
print(s.authorize(forged))
EOF
```

```
admin block: 1174435c95a17d00e0e74e5fee3f7cb0
forged: 833d4131cc982eb4e8f16453dc5241c0a91147518c760261e52b7fc15cd9f9f51174435c95a17d00e0e74e5fee3f7cb0
{'name': 'BBBBBBBBBBBBB', 'id': '1000', 'role': 'admin'}
```

You are admin. The server decrypted three blocks that each decrypt fine under its key, saw valid padding (`0x0b * 11`), and parsed `role=admin`. It has no way to know the third block came from a different token.

### Step 5 — Why the obvious injection doesn't work (and why that's not enough)

```bash
# dir: modules/05-applied-cryptography/labs/ecb-cut-paste
python3 -c "import sys; sys.path.insert(0,'vulnerable'); import token_service as s; print(s.authorize(s.make_token('x&role=admin')))"
```

```
{'name': 'xroleadmin', 'id': '1000', 'role': 'user'}
```

The service strips `&` and `=`, so classic parameter injection fails. Developers often stop here and think they're safe. ECB lets the attacker inject at the **ciphertext** level instead, where input filtering is irrelevant.

### Step 6 — Run the provided exploit against both versions

```bash
# dir: modules/05-applied-cryptography/labs/ecb-cut-paste
python3 exploit/attack.py vulnerable; echo rc=$?
python3 exploit/attack.py patched; echo rc=$?
```

```
[vulnerable] forged profile: {'name': 'BBBBBBBBBBBBB', 'id': '1000', 'role': 'admin'}
EXPLOIT SUCCEEDED: obtained an admin token via ECB cut-and-paste
rc=0
[patched] forged token rejected: InvalidTag: 
EXPLOIT FAILED
rc=1
```

Against the patched service the very same splice fails with `InvalidTag` (the empty text after the colon is normal; `InvalidTag` carries no message).

### Step 7 — Poke at the patched token

```bash
# dir: modules/05-applied-cryptography/labs/ecb-cut-paste
python3 - <<'EOF'
import sys; sys.path.insert(0, 'patched'); import token_service as s
t = s.make_token("B"*13); print(len(t)); print(s.authorize(t))
f = bytearray(t); f[20] ^= 1
try: s.authorize(bytes(f))
except Exception as e: print(type(e).__name__)
EOF
```

```
64
{'name': 'BBBBBBBBBBBBB', 'id': '1000', 'role': 'user'}
InvalidTag
```

A GCM token is 12 (nonce) + 36 (ciphertext, no padding) + 16 (tag) = 64 bytes. Flipping a **single bit** gets rejected. There are no independent "blocks" to swap.

## 4. The exploit, explained line by line

File: `exploit/attack.py`.

```python
def blocks(b):
    return [b[i:i + BS] for i in range(0, len(b), BS)]
```
Split ciphertext into 16-byte blocks. In ECB each one is a self-contained unit.

```python
    admin_plain = b"admin" + bytes([11]) * 11
    u1 = b"A" * 11 + admin_plain
    ct1 = svc.make_token(u1)
    admin_block = blocks(ct1)[1]
```
Step 1 of the plan: 11 A's finish block 0 (`name=` + 11 = 16), so `admin_plain` is exactly block 1. Its ciphertext `E_k(admin + 0b*11)` is saved. The server encrypted it for us; we never touch the key.

```python
    u2 = b"B" * 13
    ct2 = svc.make_token(u2)
    bl = blocks(ct2)
```
Step 2: a victim token whose last block is exactly `user` + padding (`19 + 13 = 32` bytes precede it).

```python
    forged = b"".join(bl[:-1]) + admin_block
```
Step 3: keep every victim block except the last, append the admin block.

```python
    try:
        prof = svc.authorize(forged)
    except Exception as e:
        ...
        print("EXPLOIT FAILED")
        return 1
    ...
    if prof.get("role") == "admin":
        print("EXPLOIT SUCCEEDED: ...")
```
Submit the forgery. Success means the role came back `admin`. On the patched service `authorize` raises `InvalidTag`, so we land in the `except`.

## 5. The fix, explained

```diff
-from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
-_KEY = os.urandom(16)
-def _ecb():
-    return Cipher(algorithms.AES(_KEY), modes.ECB())
+from cryptography.hazmat.primitives.ciphers.aead import AESGCM
+_KEY = AESGCM.generate_key(bit_length=256)
+_AEAD = AESGCM(_KEY)

 def make_token(username) -> bytes:
     ...
     profile = b"name=" + username + b"&id=1000&role=user"
-    enc = _ecb().encryptor()
-    return enc.update(_pkcs7(profile)) + enc.finalize()
+    nonce = os.urandom(12)
+    ct = _AEAD.encrypt(nonce, profile, None)        # ct includes the 16-byte tag
+    return nonce + ct

 def authorize(token: bytes) -> dict:
-    dec = _ecb().decryptor()
-    pt = _unpad(dec.update(token) + dec.finalize())
+    nonce, ct = token[:12], token[12:]
+    pt = _AEAD.decrypt(nonce, ct, None)             # raises InvalidTag if tampered
     ... same field parser ...
```

| Change | Why it closes the hole |
|---|---|
| ECB → **AES-256-GCM** | GCM is an AEAD: the 16-byte tag authenticates every ciphertext byte. Splicing, reordering or flipping anything breaks the tag, and `decrypt` raises before the parser runs. |
| Random 12-byte nonce per token | Same plaintext encrypts differently every time (no "identical blocks" leak). Each token's keystream is different, so pieces of two tokens can't be combined. |
| No padding | GCM is a stream mode; there's no `user`+padding block to target. |
| Parser unchanged | The parser was never the bug. Integrity was. The fix makes sure only server-authored plaintext ever reaches it. |

**What it still does NOT cover:**
- **A stolen valid token** still works. Add expiry, bind tokens to a session/device, support revocation.
- **Nonce reuse** under one key would destroy GCM's confidentiality and integrity. Random 96-bit nonces are fine until ~2^32 tokens per key.
- **No associated data / purpose binding.** A token from this service could be replayed to another service using the same key. Use AD or per-purpose keys.
- **No key id / rotation.** Real tokens carry a `kid` and rotate keys. Prefer a vetted format (PASETO, a well-configured JWT, or opaque server-side session IDs; see Module 09) instead of a home-grown one.

## 6. Verify

```bash
# dir: modules/05-applied-cryptography/labs/ecb-cut-paste
bash test.sh; echo rc=$?
```

```
== vulnerable ==
[vulnerable] forged profile: {'name': 'BBBBBBBBBBBBB', 'id': '1000', 'role': 'admin'}
EXPLOIT SUCCEEDED: obtained an admin token via ECB cut-and-paste
== patched ==
  [patched] forged token rejected: InvalidTag: 
  EXPLOIT FAILED
PASS
rc=0
```

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| `ValueError: bad padding` from `authorize` | Your admin block isn't a valid final block | It must be `admin` followed by exactly eleven `0x0b` bytes (16 total) |
| `role` comes back as `user` or garbage like `useradmin` | Victim token not aligned; `user` isn't alone in the last block | Victim username must be 13 bytes so `name=...&role=` is exactly 32 bytes |
| Name field looks wrong (`AAAA...`) | You spliced the donor's blocks 0/2 instead of the victim's | Keep the **victim's** blocks, add only donor block 1 |
| No repeated blocks with `"A"*32` | `name=` eats 5 bytes, so only one full block of A's | Use 43+ A's (Step 2) |
| `ModuleNotFoundError: cryptography` | Package missing | Use the venv from LAB.md Setup or `make lab-shell` |
| Trying `&role=admin` in the username | Separators are stripped | That's the point: attack the ciphertext, not the input (Step 5) |

## 8. Check your understanding

<details><summary>1. Why did 13 B's align the victim token, and what length would you need if the server's prefix were <code>username=</code> (9 bytes) instead of <code>name=</code>?</summary>

The text before `user` is `prefix + u + "&id=1000&role="` = `5 + len(u) + 14`; we want it to be a multiple of 16, so `len(u) = 13` (total 32). With a 9-byte prefix: `9 + len(u) + 14 = 32` → `len(u) = 9`.
</details>

<details><summary>2. Would switching to AES-CBC with a random IV (but no MAC) stop this attack?</summary>

It stops this exact block-paste (each block now depends on the previous ciphertext block, so the pasted block decrypts to garbage XOR the wrong previous block). But unauthenticated CBC is still malleable: an attacker can flip bits in `C_{i-1}` to change `user` into `admn`-style chosen bytes, and padding errors can create an oracle (lab 05.2). The real fix is integrity: an AEAD.
</details>

<details><summary>3. The attacker never learned the key or decrypted anything. What exactly did they use?</summary>

The server's own `make_token()` as an **encryption oracle**: it encrypted attacker-chosen plaintext blocks. ECB's determinism and block independence then let them recombine those ciphertexts into a message the server never issued.
</details>

<details><summary>4. Why is the attack impossible against GCM even though the attacker can still call <code>make_token()</code> as often as they like?</summary>

Each token has a fresh nonce, so its keystream and tag are unique to that token. The tag covers the whole ciphertext; any recombination produces a ciphertext whose tag the attacker can't compute without the key, and `decrypt` rejects it.
</details>

<details><summary>5. How would you detect ECB in a black-box assessment?</summary>

Submit input with a long run of one repeated byte (≥ 3 blocks' worth) and look for two or more identical 16-byte ciphertext blocks. In source review, grep for `modes.ECB`, `AES/ECB`, or ciphers created without an IV/nonce.
</details>
