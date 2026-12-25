# Solution — Lab 05.2 CBC padding oracle → decrypt without the key

> **Spoiler warning.** This is the full answer. Try the hints in [LAB.md](LAB.md) first; you learn far more from getting stuck on the `0x01` false positive yourself.
> **Time to follow along:** 45-60 minutes.
> **Where to run it:** every command below runs from the lab directory, `modules/05-applied-cryptography/labs/cbc-padding-oracle`, on Linux, macOS, or inside `make lab-shell`. You need Python 3 with the `cryptography` package (`python3 -c "import cryptography"` must succeed, or create the venv from LAB.md Setup and use `/tmp/v/bin/python` instead of `python3`).
> Note: the ciphertext uses a random key and IV on every run, so the hex bytes you see will differ from the ones below. The *shape* of the output (which byte is found, the recovered plaintext) is the same.

---

## 1. The bug in one paragraph

`vulnerable/oracle.py` encrypts a secret with **unauthenticated AES-CBC** and then exposes `padding_ok(blob)`, which decrypts any attacker-supplied `IV||ciphertext` and returns `True`/`False` depending on whether the PKCS7 padding is valid (last line: `return _valid_pkcs7(pt)  # BUG`). Nothing checks that the ciphertext is the one the server produced. Because CBC decryption is `P_i = D_k(C_i) XOR C_{i-1}`, and the attacker fully controls `C_{i-1}`, they can choose a fake previous block, ask the oracle "is the padding valid now?", and from that single bit deduce `D_k(C_i)` one byte at a time. XOR that with the *real* previous block and you have the plaintext. About 256 queries per byte, no key needed.

## 2. Background you need

Read the module README section **2.2 CBC — malleable, and padding oracles** (`../../README.md`). The short version:

**CBC decryption of one block:**

```
            C_{i-1} (attacker controls this!)        C_i (the block we want to read)
                 |                                      |
                 |                                 +----v----+
                 |                                 |  AES    |   key k (secret)
                 |                                 | decrypt |
                 |                                 +----+----+
                 |                                      |   I = D_k(C_i)   "intermediate"
                 +----------------> XOR <---------------+
                                     |
                                     v
                                    P_i       <- the server checks padding on THIS
```

**PKCS7 padding:** the plaintext is padded to a multiple of 16 bytes with `n` copies of the byte `n`. Valid endings are `...01`, `...02 02`, `...03 03 03`, ..., up to sixteen `0x10` bytes. Anything else is invalid.

**The key insight:** if we replace `C_{i-1}` with a block `C'` we choose, the server computes `P' = I XOR C'`. We don't know `I`, but if the server says "padding valid" we learn that `P'` ends in a valid pad, which pins down the last byte(s) of `I`:

```
  valid padding with 1-byte pad   =>   P'[15] = 0x01
                                  =>   I[15] XOR C'[15] = 0x01
                                  =>   I[15] = C'[15] XOR 0x01        (we know C'[15]!)
  real plaintext                       P[15] = I[15] XOR C_{i-1}[15]  (we know C_{i-1}!)
```

## 3. Step-by-step walkthrough

### Step 1 — Check your environment

```bash
# dir: modules/05-applied-cryptography/labs/cbc-padding-oracle
python3 -c "import cryptography; print(cryptography.__version__)"
```

```
50.0.1
```

Any version `>= 42` works (see `common/requirements.txt`). If you get `ModuleNotFoundError`, use the venv from LAB.md.

### Step 2 — Look at what the server hands you

```bash
# dir: modules/05-applied-cryptography/labs/cbc-padding-oracle
python3 - <<'EOF'
import sys; sys.path.insert(0, 'vulnerable'); import oracle as o
b = o.get_message()
print(len(b), b[:16].hex(), len(b) - 16)
print("untouched:", o.padding_ok(b))
t = bytearray(b); t[-17] ^= 1
print("flip 1 bit in last byte of C_{n-1}:", o.padding_ok(bytes(t)))
EOF
```

```
64 0a970e93f395d7ce7b45d1bc55a08591 48
untouched: True
flip 1 bit in last byte of C_{n-1}: False
```

**What it means:** the blob is 64 bytes = a 16-byte IV + 48 bytes of ciphertext = 3 blocks. The secret is 46 bytes, so PKCS7 adds `02 02`. The untouched blob has valid padding (`True`). Flipping one bit of the *second-to-last* ciphertext block flips the same bit in the last plaintext byte, turning `0x02` into `0x03`, so `02 03` is now invalid padding: `False`. You just watched CBC malleability turn into an information leak.

```
 IV        C0        C1        C2
[16 B]  [16 B]   [16 B]   [16 B]
                    |        |
                    +-> XOR -+-> P2 = "...one" 02 02
```

### Step 3 — Recover ONE byte by hand

This is the heart of the attack. We keep the last ciphertext block `C2` and put a forged all-zero block in front of it, varying only the last byte from 0 to 255.

```bash
# dir: modules/05-applied-cryptography/labs/cbc-padding-oracle
python3 - <<'EOF'
import importlib.util
def load(w):
    s = importlib.util.spec_from_file_location("o_"+w, f"{w}/oracle.py")
    m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m
v = load("vulnerable")
blob = v.get_message()
iv, ct = blob[:16], blob[16:]
blocks = [iv] + [ct[i:i+16] for i in range(0, len(ct), 16)]
print("blocks:", len(blocks)-1, "ciphertext blocks + IV")
prev, cur = blocks[-2], blocks[-1]
# byte 15: find C'[15] that makes P'[15] == 0x01
for g in range(256):
    f = bytearray(16); f[15] = g
    if v.padding_ok(bytes(f) + cur):
        print(f"guess=0x{g:02x} -> padding valid")
        inter15 = g ^ 0x01
        print(f"D_k(C)[15] = 0x{g:02x} ^ 0x01 = 0x{inter15:02x}")
        print(f"P[15] = 0x{inter15:02x} ^ prev[15]=0x{prev[15]:02x} = 0x{inter15^prev[15]:02x}")
        break
# byte 14: force P'[15]=0x02, then search C'[14] so that P'[14]==0x02
for g in range(256):
    f = bytearray(16); f[15] = inter15 ^ 0x02; f[14] = g
    if v.padding_ok(bytes(f) + cur):
        i14 = g ^ 0x02
        print(f"byte14: guess=0x{g:02x} -> D[14]=0x{i14:02x} P[14]=0x{i14^prev[14]:02x}")
        break
EOF
```

```
blocks: 3 ciphertext blocks + IV
guess=0x63 -> padding valid
D_k(C)[15] = 0x63 ^ 0x01 = 0x62
P[15] = 0x62 ^ prev[15]=0x60 = 0x02
byte14: guess=0x39 -> D[14]=0x3b P[14]=0x02
```

**What it means:** we recovered the last two plaintext bytes, `0x02 0x02`, which is exactly the PKCS7 padding we predicted in Step 2. No key involved.

**Under the hood, round 2 (byte 14):**

```
 known:  I[15] = 0x62
 want P'[15] = 0x02   ->  set C'[15] = I[15] XOR 0x02 = 0x60
 now search C'[14] = 0..255 until the oracle says valid: P' ends in 02 02
                      ->  I[14] = C'[14] XOR 0x02
 repeat: for byte 13 force P'[14..15] = 03 03 and search C'[13], ... up to 0x10.
```

### Step 4 — The `0x01` false positive (why the exploit has a "probe")

When searching byte 15 with a forged block, there can be **two** values that give valid padding: the one that makes `P'[15]=0x01`, and, if `P'[14]` happens to be `0x02`, the one that makes `P'[15]=0x02` (valid `02 02`). If you pick the wrong one you compute a wrong `I[15]` and the rest of the block is garbage.

The fix: after a hit for `pad == 1`, flip byte 14 of the forged block and ask again. If padding is still valid, byte 14 didn't matter, so it really was a 1-byte pad. If it becomes invalid, you'd hit the `02 02` case: discard and keep searching. (In Step 3 the all-zero prefix gave only one hit, which is the common case, but the exploit must handle the rare one.)

### Step 5 — Run the full exploit against the vulnerable oracle

```bash
# dir: modules/05-applied-cryptography/labs/cbc-padding-oracle
time python3 exploit/attack.py vulnerable; echo rc=$?
```

```
[vulnerable] recovered in 5255 oracle queries: b'the launch code is 0000-1234-ACED; tell no one'
EXPLOIT SUCCEEDED: decrypted the secret via the padding oracle

real	0m0.056s
user	0m0.052s
sys	0m0.004s
rc=0
```

All three blocks (48 bytes) decrypted in well under a tenth of a second. The exploit counts every call to the oracle: here 5,255 queries for 48 bytes. The exact number varies per run with the random key and IV (100 runs gave about 4,500 to 7,300, mean about 6,100), averaging roughly 128 per byte, which is the average of a 0..255 search. Over a network at 10 ms per request that's a minute. That's why padding oracles in web frameworks (ASP.NET 2010, JSF) were so devastating.

### Step 6 — Try the patched (AEAD) version

```bash
# dir: modules/05-applied-cryptography/labs/cbc-padding-oracle
python3 exploit/attack.py patched; echo rc=$?
```

```
[patched] attack aborted on block 1 after 256 oracle queries: no valid padding byte found (not an oracle?)
EXPLOIT FAILED: every forged ciphertext was rejected; no padding oracle
rc=1
```

The exploit runs exactly the same attack as before; nothing in it special-cases the patched target. The patched blob is 74 bytes = 12-byte nonce + 46-byte ciphertext (no padding, GCM is a stream mode) + 16-byte tag. The exploit still slices it into 16-byte "blocks" as if it were CBC and starts on byte 15 of block 1. All 256 guesses return `False`, because every forged blob fails the tag check, so `recover_block` raises `RuntimeError` and the exploit reports failure. The oracle is gone.

You can reproduce that one call by hand:

```bash
# dir: modules/05-applied-cryptography/labs/cbc-padding-oracle
python3 - <<'EOF'
import importlib.util
s = importlib.util.spec_from_file_location("a", "exploit/attack.py")
a = importlib.util.module_from_spec(s); s.loader.exec_module(a)
p = a.load("patched"); pb = p.get_message()
print("patched blob len", len(pb))
try:
    a.recover_block(p.padding_ok, pb[16:32])
except RuntimeError as e:
    print("RuntimeError:", e)
EOF
```

```
patched blob len 74
RuntimeError: no valid padding byte found (not an oracle?)
```

## 4. The exploit, explained line by line

File: `exploit/attack.py`.

```python
def load(which):
    path = os.path.join(os.path.dirname(__file__), "..", which, "oracle.py")
    spec = importlib.util.spec_from_file_location(f"oracle_{which}", path)
```
Loads `vulnerable/oracle.py` or `patched/oracle.py` by path. Both expose the same two functions, so one exploit tests both.

```python
def recover_block(oracle, cur):
    inter = bytearray(BS)
    for pad in range(1, BS + 1):
        pos = BS - pad
```
For one ciphertext block `cur`, find `I = D_k(cur)`. `pad` is the padding value we are trying to force (1, 2, ..., 16); `pos` is the byte we are solving (15, 14, ..., 0). The real previous block isn't needed here at all; `main` uses it afterwards to turn `I` into plaintext.

```python
            forged = bytearray(BS)
            for k in range(pos + 1, BS):
                forged[k] = inter[k] ^ pad
            forged[pos] = guess
```
Build the fake previous block. Every byte we already solved is set so that it decrypts to `pad` (`I[k] XOR (I[k] XOR pad) = pad`). The byte under test gets `guess`. Bytes in front stay `0x00`.

```python
            if oracle(bytes(forged) + cur):
```
Send `forged || cur`. The oracle treats `forged` as the IV and decrypts `cur` against it. This one boolean is the whole leak.

```python
                if pad == 1:
                    probe = bytearray(forged)
                    probe[pos - 1] ^= 0xFF
                    if not oracle(bytes(probe) + cur):
                        continue
```
The false-positive guard from Step 4: only for the first byte, change the neighbour and re-ask. Still valid means a true 1-byte pad.

```python
                inter[pos] = guess ^ pad
```
`P'[pos] = I[pos] XOR guess = pad`, so `I[pos] = guess XOR pad`.

```python
    blocks = [blob[i:i + BS] for i in range(0, len(blob) // BS * BS, BS)]
    queries = [0]

    def oracle(b):
        queries[0] += 1
        return svc.padding_ok(b)
```
In `main`: split the blob into `IV, C_0, C_1, ...` (a trailing partial block, which only the 74-byte GCM blob has, is ignored), and wrap the target's `padding_ok` so every question is counted.

```python
    try:
        for i in range(1, len(blocks)):
            inter = recover_block(oracle, blocks[i])
            recovered += bytes(a ^ b for a, b in zip(inter, blocks[i - 1]))
    except RuntimeError as e:
        print(f"[{which}] attack aborted on block {i} after {queries[0]} oracle queries: {e}")
        print("EXPLOIT FAILED: every forged ciphertext was rejected; no padding oracle")
        return 1
```
For each block, recover the intermediate and XOR with the **real** previous block (or the IV for the first block) to get the plaintext, then strip PKCS7 using the last byte. The same code runs against both targets: against `patched/` the very first `recover_block` call finds no valid-padding byte and raises, and that natural failure is what prints `EXPLOIT FAILED`.

## 5. The fix, explained

```diff
-from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
-_KEY = os.urandom(16)
+from cryptography.hazmat.primitives.ciphers.aead import AESGCM
+_KEY = AESGCM.generate_key(bit_length=256)
+_AEAD = AESGCM(_KEY)

 def get_message() -> bytes:
-    iv = os.urandom(BS)
-    enc = Cipher(algorithms.AES(_KEY), modes.CBC(iv)).encryptor()
-    ct = enc.update(_pad(_SECRET)) + enc.finalize()
-    return iv + ct
+    nonce = os.urandom(12)
+    return nonce + _AEAD.encrypt(nonce, _SECRET, None)

 def padding_ok(blob: bytes) -> bool:
-    iv, ct = blob[:BS], blob[BS:]
-    ...
-    pt = dec.update(ct) + dec.finalize()
-    return _valid_pkcs7(pt)        # BUG: leaks padding validity to the client
+    nonce, ct = blob[:12], blob[12:]
+    try:
+        _AEAD.decrypt(nonce, ct, None)     # integrity checked first; no padding to probe
+        return True
+    except Exception:
+        return False                        # single, uninformative failure
```

Why each change closes the hole:

| Change | Effect |
|---|---|
| CBC → **AES-GCM (AEAD)** | GCM computes a 16-byte tag over the ciphertext. `decrypt` verifies the tag **before** releasing any plaintext. A forged previous block changes the ciphertext, so the tag fails. |
| No `_pad` / `_valid_pkcs7` | GCM is a counter-mode stream cipher: no padding exists, so there is nothing to be "valid" about. |
| One `except` → `False` | Every forgery yields the same answer. The attacker's bit is now "is this exactly the server's own ciphertext?", which they already know. |
| Random 96-bit nonce per message | Required for GCM security (see README 2.3). |

```
 vulnerable:  forged blob -> decrypt -> check padding -> True/False  (depends on I = D_k(C))
 patched:     forged blob -> check tag -> FAIL (always)              (never reaches decrypt output)
```

**What it still does NOT cover:**
- **Nonce reuse.** If the same `(key, nonce)` is ever used twice, GCM leaks the XOR of plaintexts and the authentication key `H`. `os.urandom(12)` is fine up to roughly 2^32 messages per key.
- **No associated data.** `None` is passed as AD, so a valid ciphertext could be replayed in a different context. Real systems bind context (user id, purpose, version) as AD.
- **Other side channels.** If the server took a different code path *after* successful decryption (e.g. parsing errors), that could become a new oracle. And `cryptography` checks the tag in constant time; a hand-rolled tag compare with `==` would leak via timing (lab 05.4).
- **Key management.** The key lives in a module global; production keys belong in a KMS (README section 8).

## 6. Verify

```bash
# dir: modules/05-applied-cryptography/labs/cbc-padding-oracle
bash test.sh; echo rc=$?
```

```
== vulnerable ==
[vulnerable] recovered in 6193 oracle queries: b'the launch code is 0000-1234-ACED; tell no one'
EXPLOIT SUCCEEDED: decrypted the secret via the padding oracle
== patched ==
  [patched] attack aborted on block 1 after 256 oracle queries: no valid padding byte found (not an oracle?)
  EXPLOIT FAILED: every forged ciphertext was rejected; no padding oracle
PASS
rc=0
```

`test.sh` uses the system `python3` if it already has `cryptography`; otherwise it builds a throwaway venv and installs it from PyPI. It passes only if the exploit succeeds against `vulnerable/` **and** prints `EXPLOIT FAILED` against `patched/`.

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| `ModuleNotFoundError: No module named 'cryptography'` | Package not installed for this Python | `python3 -m venv /tmp/v && /tmp/v/bin/pip install -r common/requirements.txt`, then run with `/tmp/v/bin/python` |
| `test.sh` prints `pip install failed` | No network to PyPI | Use `make lab-shell` (has the package) or install it once while online |
| Your own attack recovers garbage for the last block | You accepted the `02 02` false positive for byte 15 | Add the probe: flip byte 14 and re-check before accepting a `pad==1` hit |
| Recovered text is right but has `\x02\x02` at the end | Forgot to strip PKCS7 | Drop the last `recovered[-1]` bytes |
| First block decrypts wrong, others right | XORed with the wrong "previous block" | Block 0's previous block is the **IV** |
| `RuntimeError: no valid padding byte found` against vulnerable | You built `forged` with the wrong pad value for known bytes | Known bytes must be `inter[k] ^ pad` for the **current** `pad`, recomputed every round |
| Every guess is `True` | You passed the real ciphertext, not `forged + cur` | The oracle must see your forged block as the IV |

## 8. Check your understanding

<details><summary>1. Why does the attacker need the real previous block at all, if the oracle only ever sees forged ones?</summary>

The oracle reveals the intermediate value `I = D_k(C_i)`, which is independent of the previous block. The plaintext is `P_i = I XOR C_{i-1}` using the **real** `C_{i-1}` (or IV) from the intercepted message. Forged blocks only serve to learn `I`.
</details>

<details><summary>2. Would adding an HMAC over the plaintext (MAC-then-encrypt) fix this?</summary>

Not reliably. With MAC-then-encrypt the server still has to decrypt and strip padding before it can check the MAC, so a padding error and a MAC error can be distinguished (by message or by timing). That is exactly POODLE and Lucky13. The safe order is **encrypt-then-MAC** (verify the MAC over the ciphertext first) or an AEAD.
</details>

<details><summary>3. In production the oracle is rarely a boolean. Name three ways it can appear.</summary>

Different HTTP status codes (500 vs 200/403), different error messages ("bad padding" vs "bad MAC"/"bad user"), and timing differences (padding check fails fast, later processing takes longer). Even "does a later side effect happen" works.
</details>

<details><summary>4. Roughly how many oracle queries does it take to decrypt an N-byte message, and why not 256^N?</summary>

About 128 per byte on average (256 worst case), so ~128·N. The attack is byte-at-a-time: each byte is confirmed independently by the padding bit, turning an exponential search into a linear one. Over 100 runs, step 5's attack took about 4,500 to 7,300 queries for 48 bytes.
</details>

<details><summary>5. Why does the patched oracle answer `False` for every single guess, even the "right" one?</summary>

There is no "right" forged block: GCM's tag covers every ciphertext byte, and without the key the attacker can't compute a tag for anything except the exact message the server produced. So every modification fails authentication before any plaintext (or padding) is considered.
</details>
