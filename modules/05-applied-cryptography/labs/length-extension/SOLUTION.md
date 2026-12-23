# Solution — Lab 05.3 SHA-256 length extension → forge a MAC without the key

> **Spoiler warning.** Full answer below. Try the hints in [LAB.md](LAB.md) first.
> **Time to follow along:** 45-60 minutes.
> **Where to run it:** every command runs from the lab directory, `modules/05-applied-cryptography/labs/length-extension`. Pure Python 3 stdlib, no venv. Works the same on Linux, macOS and in `make lab-shell`.
> The server's secret is random per run; the hex tags you see will differ, the structure won't.

---

## 1. The bug in one paragraph

`vulnerable/mac_service.py` authenticates messages with `sign(msg) = sha256(_SECRET + msg)` (the line marked `# BUG: secret-prefix construction`) and `verify` recomputes the same thing. That looks like a keyed hash, but SHA-256 is a **Merkle-Damgard** hash whose output *is* its complete internal state after processing `secret || msg || padding`. Anyone holding one valid tag can load that state into a SHA-256 engine and keep hashing more data. The result is a valid tag for `secret || msg || glue_padding || suffix` that the attacker computed **without the secret**. The only unknown is the secret's *length*, which is trivially brute-forced. `is_admin()` grants admin to any authenticated message containing `&admin=true`, so the attacker appends exactly that.

## 2. Background you need

Module README **3.2 MACs and the length-extension trap** (`../../README.md`).

**How SHA-256 processes a message:**

```
 input:  secret || msg                     (38 bytes here: 16 + 22)
 pad:    || 0x80 || 0x00... || len_in_bits(8 bytes)    -> total multiple of 64
           \______________ "glue" ______________/

          IV (fixed constants _H0)
           |
     +-----v------+
     | compress   |<-- block 0: secret||msg||glue  (64 bytes)
     +-----+------+
           |  state = 8 x 32-bit words
           v
        DIGEST  == the state, printed as 32 bytes   <- this is the "tag"
```

**The extension:** the attacker sets the engine's state to the digest and feeds it another block:

```
     tag (= state after block 0)
           |
     +-----v------+
     | compress   |<-- block 1: "&admin=true" || new padding (length counts 64+11 bytes)
     +-----+------+
           v
     forged_tag  ==  SHA256(secret || msg || glue || "&admin=true")
```

The server computes exactly the same thing when it verifies `forged_msg = msg || glue || "&admin=true"`, because its input is `secret || forged_msg`.

**Why HMAC is immune:** `HMAC(K,m) = H((K⊕opad) || H((K⊕ipad) || m))`. The extendable value is the inner hash, but the tag you see is the *outer* hash, and you can't compute the outer hash without `K`.

## 3. Step-by-step walkthrough

### Step 1 — Check the pure-Python SHA-256 matches the real one

```bash
# dir: modules/05-applied-cryptography/labs/length-extension
python3 -c "import sys;sys.path.insert(0,'common');import sha256,hashlib;print(sha256.sha256(b'abc')==hashlib.sha256(b'abc').digest())"
```

```
True
```

`common/sha256.py` is a normal SHA-256 with two extra knobs: `state=` (start from given words instead of the standard IV) and `prelen=` (pretend this many bytes were already absorbed, so the final length field is right). Python's `hashlib` doesn't expose these, but the compression function is public, so an attacker can always reimplement it.

### Step 2 — Compute the glue padding for a guessed secret length

The secret is 16 bytes in this lab (the attacker won't know this; Step 4 brute-forces it).

```bash
# dir: modules/05-applied-cryptography/labs/length-extension
python3 - <<'EOF'
import sys; sys.path.insert(0, 'common'); import sha256
msg = b"user=guest&admin=false"
L = 16
glue = sha256.glue_padding(L + len(msg))
print("len(secret||msg) =", L + len(msg))
print("glue len", len(glue), "->", glue.hex())
print("total after glue:", L + len(msg) + len(glue))
EOF
```

```
len(secret||msg) = 38
glue len 26 -> 8000000000000000000000000000000000000000000000000130
total after glue: 64
```

**Reading the glue:** `80` is the mandatory 1-bit followed by zero bits; then zero bytes until we're 8 bytes short of a 64-byte boundary; then the original length in **bits** as a big-endian 64-bit number: `0x130` = 304 bits = 38 bytes. After the glue we sit exactly on a block boundary (64), which is where the attacker can resume.

### Step 3 — Prove the extension works (with a secret you know)

Before attacking, convince yourself with a fake secret `S*16` that extending a tag gives the same answer as hashing everything from scratch.

```bash
# dir: modules/05-applied-cryptography/labs/length-extension
python3 - <<'EOF'
import sys; sys.path.insert(0, 'common'); import sha256
msg = b"user=guest&admin=false"; L = 16
glue = sha256.glue_padding(L + len(msg))
secret = b"S"*16
tag = sha256.sha256(secret + msg)
print("tag =", tag.hex())
print("state words =", [hex(x) for x in sha256.state_from_digest(tag)])
ext  = sha256.sha256(b"&admin=true", state=sha256.state_from_digest(tag), prelen=L + len(msg) + len(glue))
real = sha256.sha256(secret + msg + glue + b"&admin=true")
print("extended tag    =", ext.hex()); print("real full hash  =", real.hex()); print("equal:", ext == real)
EOF
```

```
tag = 6451b854830f29071ea2232f9b839b539fab79f4147bd3a19406376ba5f17c1c
state words = ['0x6451b854', '0x830f2907', '0x1ea2232f', '0x9b839b53', '0x9fab79f4', '0x147bd3a1', '0x9406376b', '0xa5f17c1c']
extended tag    = 5d38c5bda6873b00752b579e9734d84caf86f48df5d83df65ae729d3373b0b9b
real full hash  = 5d38c5bda6873b00752b579e9734d84caf86f48df5d83df65ae729d3373b0b9b
equal: True
```

The "state words" are just the tag cut into eight 4-byte chunks. That's all `state_from_digest` does. The extended tag (computed **without** using `secret`) equals the real hash of the longer message.

Is this a quirk of the lab's hash? No. Real `hashlib` agrees, and HMAC doesn't:

```bash
# dir: modules/05-applied-cryptography/labs/length-extension
python3 - <<'EOF'
import sys, hashlib, hmac; sys.path.insert(0, 'common'); import sha256
secret = b"S"*16; msg = b"user=guest&admin=false"
glue = sha256.glue_padding(16 + len(msg))
ext = sha256.sha256(b"&admin=true", state=sha256.state_from_digest(sha256.sha256(secret + msg)), prelen=16 + len(msg) + len(glue))
print("hashlib agrees:", hashlib.sha256(secret + msg + glue + b"&admin=true").digest() == ext)
t = hmac.new(secret, msg, hashlib.sha256).digest()
e2 = sha256.sha256(b"&admin=true", state=sha256.state_from_digest(t), prelen=16 + len(msg) + len(glue))
print("HMAC of forged msg matches extension?", hmac.new(secret, msg + glue + b"&admin=true", hashlib.sha256).digest() == e2)
EOF
```

```
hashlib agrees: True
HMAC of forged msg matches extension? False
```

### Step 4 — Run the real attack (unknown secret, brute-forced length)

```bash
# dir: modules/05-applied-cryptography/labs/length-extension
time python3 exploit/attack.py vulnerable 32; echo rc=$?
```

```
[vulnerable] forged at secret_len=16
           forged_msg = b'user=guest&admin=false\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x010&admin=true'
EXPLOIT SUCCEEDED: forged a valid tag granting admin (no secret)

real	0m0.021s
...
rc=0
```

The exploit tried `L = 0, 1, ..., 16` and the server's `verify` accepted the forgery at 16. Look at `forged_msg`: the original text, then the glue (`\x80`, 23 zero bytes, `\x01` and `0` — Python prints the byte `0x30` as the character `0`, so `\x010` is really bytes `01 30` = `0x130`), then our suffix. It still contains `&admin=false`; `is_admin` only checks whether `&admin=true` appears anywhere, so we win. Hint 1 in LAB.md discusses how real parsers (last-value-wins query strings, "ignore junk") make this practical.

### Step 5 — Run it against HMAC

```bash
# dir: modules/05-applied-cryptography/labs/length-extension
python3 exploit/attack.py patched 32; echo rc=$?
```

```
[patched] no forgery up to secret_len=32
EXPLOIT FAILED
rc=1
```

All 33 length guesses fail: the extended value is never what HMAC would output.

## 4. The exploit, explained line by line

File: `exploit/attack.py`.

```python
    msg = b"user=guest&admin=false"
    tag = svc.sign(msg)                      # the one legitimate pair the attacker captured
    suffix = b"&admin=true"
```
The attacker's starting knowledge: one message and its valid tag (think: a signed API request seen in a log or URL). The secret is never read.

```python
    for L in range(0, maxlen + 1):           # brute-force the secret length
        glue = sha256.glue_padding(L + len(msg))
```
For each guess of `len(secret)`, compute the padding SHA-256 *would have* appended to `secret||msg`. The padding depends only on the length, never on content.

```python
        state = sha256.state_from_digest(tag)
        prelen = L + len(msg) + len(glue)
        forged_tag = sha256.sha256(suffix, state=state, prelen=prelen)
```
Resume from the tag's state. `prelen` tells the hasher "you've already done `prelen` bytes", so the final padding encodes the length of `secret||msg||glue||suffix`. If `prelen` is wrong by even one byte, the length field differs and the tag is wrong — which is why the right `L` is unique.

```python
        forged_msg = msg + glue + suffix
        if svc.verify(forged_msg, forged_tag):
```
The server hashes `secret + forged_msg`, which is exactly the byte string we "extended". One `verify` call per guess; 17 calls total here.

```python
            if svc.is_admin(forged_msg):
                print("EXPLOIT SUCCEEDED: ...")
```
Authenticated *and* contains `&admin=true`: privilege escalation.

## 5. The fix, explained

```diff
-import sha256
-_SECRET = os.urandom(16)
-def sign(msg: bytes) -> bytes:
-    return sha256.sha256(_SECRET + msg)          # BUG: secret-prefix construction
-def verify(msg: bytes, tag: bytes) -> bool:
-    return sha256.sha256(_SECRET + msg) == tag
+import hashlib, hmac
+_SECRET = os.urandom(16)
+def sign(msg: bytes) -> bytes:
+    return hmac.new(_SECRET, msg, hashlib.sha256).digest()
+def verify(msg: bytes, tag: bytes) -> bool:
+    expected = hmac.new(_SECRET, msg, hashlib.sha256).digest()
+    return hmac.compare_digest(expected, tag)      # constant-time
```

| Change | Why it closes the hole |
|---|---|
| `H(secret‖msg)` → `HMAC-SHA256(secret, msg)` | The visible tag is `H(K⊕opad ‖ inner)`. Extending it would extend the *outer* hash, which the server never computes that way; the attacker would need `K` to recompute the outer hash over a new inner digest. |
| `==` → `hmac.compare_digest` | Comparison time doesn't depend on how many leading bytes match, so the tag can't be guessed byte-by-byte by timing (lab 05.4). |
| Uses `hashlib`'s vetted implementation | No custom crypto in the server. |

```
 vulnerable:  tag = H(secret || msg)                    <- tag = state, extendable
 patched:     tag = H(K^opad || H(K^ipad || msg))       <- outer hash hides inner state
```

**What it still does NOT cover:**
- **Replay.** A captured `(msg, tag)` is still valid forever. Add a timestamp/nonce inside the authenticated message and reject stale ones.
- **Parser ambiguity.** `is_admin` scanning for a substring is fragile. Canonicalize, and authenticate structured data (e.g. sign the exact serialized bytes and parse strictly).
- **Non-repudiation.** HMAC is symmetric: every verifier can also forge. If third parties must verify origin, use a signature (Ed25519).
- **Key management.** `_SECRET` is a module global; production keys belong in a KMS with rotation.
- Hashes like SHA-3, BLAKE2/3, and SHA-512/256 are not length-extendable, but HMAC is still the interoperable default.

## 6. Verify

```bash
# dir: modules/05-applied-cryptography/labs/length-extension
bash test.sh; echo rc=$?
```

```
  sha256 ok
== vulnerable ==
[vulnerable] forged at secret_len=16
           forged_msg = b'user=guest&admin=false\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x010&admin=true'
EXPLOIT SUCCEEDED: forged a valid tag granting admin (no secret)
== patched ==
  [patched] no forgery up to secret_len=32
  EXPLOIT FAILED
PASS
rc=0
```

`test.sh` first self-tests the pure-Python SHA-256 against `hashlib` on four inputs (including a 56-byte edge case where padding spills into a second block), then runs the exploit against both versions.

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| Your forgery never verifies for any `L` | `prelen` excludes the glue | `prelen = L + len(msg) + len(glue)` (the glue was absorbed too) |
| Verifies for one `L` but `is_admin` is False | Suffix typo | Suffix must contain exactly `&admin=true` |
| `forged_msg` built as `msg + suffix` | Forgot the glue in the message | The server must hash the glue bytes as part of the message: `msg + glue + suffix` |
| Glue length looks wrong | Passed bits or `len(msg)` alone | `glue_padding()` takes the **byte** length of `secret||msg` |
| "Why does `\x010` show up?" | Python prints byte `0x30` as `0` | Bytes are `01 30` = length 0x130 bits = 38 bytes |
| Trying to extend with `hashlib` directly | `hashlib` doesn't let you set the state | Use `common/sha256.py` (or tools like `hash_extender`) |

## 8. Check your understanding

<details><summary>1. Why did the attacker need to brute-force the secret length but not the secret itself?</summary>

The glue padding and the final length field depend only on how many bytes were hashed, not what they were. The secret's content is already "baked into" the state (the tag). So only `len(secret)` is unknown, and it's a tiny search space (here 17 guesses).
</details>

<details><summary>2. Would <code>H(msg || secret)</code> (secret as suffix) fix length extension?</summary>

It stops the direct extension (the attacker would have to append after the secret). But it becomes vulnerable to collisions in `H`: if `H(m1) = H(m2)` internally, `H(m1‖secret) = H(m2‖secret)`. For MD5/SHA-1 that's practical. Use HMAC rather than any ad-hoc construction.
</details>

<details><summary>3. Which of these are length-extendable: SHA-256, SHA-512, SHA-512/256, SHA3-256, BLAKE2b?</summary>

SHA-256 and SHA-512 (full Merkle-Damgard output = full state). SHA-512/256 is truncated, so the output doesn't reveal the full state: not extendable. SHA-3 (sponge with hidden capacity) and BLAKE2 (finalization flag) are not extendable either.
</details>

<details><summary>4. The forged message still contains <code>&admin=false</code>. When is that a problem for the attacker, and when not?</summary>

If the parser takes the **first** value of a duplicated key, or rejects messages with non-printable bytes (the glue), the forgery has no effect. If it takes the last value, does substring matching (like `is_admin`), or ignores junk, the attacker wins. Never rely on parser strictness for security; fix the MAC.
</details>

<details><summary>5. Why can HMAC safely use SHA-256 even though SHA-256 is length-extendable?</summary>

In HMAC the extendable output (the inner hash) is never revealed; it's fed into the outer keyed hash. Extending the visible outer digest would produce `H(K⊕opad ‖ inner ‖ glue ‖ suffix)`, which is not the HMAC of any message the verifier would compute.
</details>
