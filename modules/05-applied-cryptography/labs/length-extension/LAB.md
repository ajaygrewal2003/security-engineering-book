# Lab 05.3: SHA-256 length-extension → forge a MAC without the key

**Difficulty:** Medium-Hard · **Time:** 2-3 hours · **Language:** Python (stdlib; pure-Python SHA-256 included)

## Goal

Forge a valid authentication tag for a message you didn't author, against a server that uses the broken "secret-prefix MAC" `tag = SHA256(secret || msg)`, knowing only one legitimate `(msg, tag)` pair. Then switch the server to HMAC-SHA256 and watch the forgery fail.

```
labs/length-extension/
├── common/sha256.py        pure-Python SHA-256 with resume-from-state + glue padding
├── vulnerable/mac_service.py   tag = SHA256(secret || msg)
├── patched/mac_service.py      tag = HMAC-SHA256(secret, msg)
├── exploit/attack.py           length-extension forgery, brute-forcing secret length
└── test.sh
```

## Background

SHA-256 is a Merkle-Damgard hash: it absorbs 64-byte blocks, and its output *is* its full internal state after absorbing `secret||msg||padding`. So given `tag = H(secret||msg)`, you can load a SHA-256 engine with that state and keep hashing, appending:
1. the **glue padding** that `H` appended for `secret||msg` (the `0x80`, zeros, and the 64-bit length), then
2. any **suffix** you want.

The result is a valid tag for `secret || msg || glue || suffix`, computed with no knowledge of `secret`. You only need `len(secret)` (brute-forced over a small range).

## Setup

```bash
cd modules/05-applied-cryptography/labs/length-extension
python3 -c "import sys;sys.path.insert(0,'common');import sha256,hashlib;print(sha256.sha256(b'abc')==hashlib.sha256(b'abc').digest())"
```

## Steps

1. Capture the legit pair: `msg = b"user=guest&admin=false"`, `tag = sign(msg)`.
2. For each candidate secret length `L`, compute `glue = glue_padding(L + len(msg))`.
3. Resume SHA-256 from `tag`'s state with `prelen = L + len(msg) + len(glue)`, hash `suffix = b"&admin=true"`.
4. Submit `forged_msg = msg + glue + suffix` with the forged tag to `verify`; the correct `L` is accepted.
5. `python3 exploit/attack.py vulnerable 32` then `... patched 32`.
6. `bash test.sh`.

## Hints

<details><summary>Hint 1: the forged message has junk in the middle</summary>

`forged_msg` contains the glue padding bytes (`\x80`, zeros, a length) between the original message and the suffix. That's fine for many real parsers that scan for a field like `&admin=true`, ignore trailing junk, or treat the blob as opaque. The lab's `is_admin` just checks for the substring.
</details>

<details><summary>Hint 2: why doesn't this work on HMAC?</summary>

HMAC nests two hashes: `H((K⊕opad) || H((K⊕ipad) || m))`. The value you can extend is the *inner* hash, but the tag is the *outer* hash of that, whose state you don't have. Length extension gets no traction.
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show</summary>

See `exploit/attack.py`. Key calls: `sha256.glue_padding(L+len(msg))`, `sha256.state_from_digest(tag)`, `sha256.sha256(suffix, state=state, prelen=L+len(msg)+len(glue))`.
</details>

## Why the patch works

HMAC's outer hash breaks the Merkle-Damgard extension property: an attacker who knows the tag cannot continue the computation, because the tag is `H(outer_key || inner_digest)` and they can't recompute the outer hash without the key. HMAC is a proven PRF/MAC under standard assumptions. Verification also uses `hmac.compare_digest` (constant-time, lab 05.4).

**What it does NOT cover:** key management, and choosing HMAC where a *signature* is needed (HMAC is symmetric: any party that can verify can also forge, so it can't prove origin to third parties). SHA-3/BLAKE2/BLAKE3 are not length-extendable and have keyed modes, but HMAC remains the interoperable default.

## Detection idea

- **SAST/review:** flag `hash(secret + msg)`, `md5/sha1/sha256(key || data)` used as a MAC. Require HMAC or an AEAD.
- Prefer a hash without the weakness (SHA-512/256, SHA-3, BLAKE2/3) if you must build a prefix MAC, but still use HMAC or a keyed mode.

## Stretch goals

1. Extend the pure-Python implementation to **SHA-1** and **MD5** and forge against those (historically the common targets, e.g. Flickr's API signature bug).
2. Use the real `hashpumpy`/`hash_extender` tools and compare.
3. Write the parser-robust version of the attack where the suffix must appear as a clean key=value after the glue, and discuss how parser leniency affects exploitability.
