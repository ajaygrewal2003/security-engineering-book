# Solution — Lab 05.4 Timing-unsafe comparison → recover a secret byte by byte

> **Spoiler warning.** Full answer below; try LAB.md's hints first.
> **Time to follow along:** 25-35 minutes.
> **Where to run it:** every command runs from the lab directory, `modules/05-applied-cryptography/labs/timing-compare`. Pure Python 3 stdlib. Same on Linux, macOS and `make lab-shell`.
> The secret is `os.urandom(20)` per run, so recovered hex differs every time. Wall-clock numbers in Step 5 depend on your CPU.

---

## 1. The bug in one paragraph

`vulnerable/compare.py`'s `check()` compares the candidate to the 20-byte secret in a Python loop and `return`s on the **first mismatching byte** (`if a != b:  # BUG: early exit`). So the amount of work done (and therefore the response time) grows with the number of correct leading bytes. An attacker who can measure that difference solves the secret one byte at a time: for byte 0 try 256 values and keep the one that takes longest, then byte 1, and so on. That's at most `256 × 20 = 5,120` guesses instead of `256^20`. To make the lab deterministic, `check()` returns `compared` (bytes examined) as a perfect stand-in for latency.

## 2. Background you need

Module README **6. Timing and other side channels** (`../../README.md`).

```
 secret:     38 7f 6d e0 ...
 guess A:    00 00 00 00 ...   compare byte 0: 00 != 38  -> stop   (1 step)
 guess B:    38 00 00 00 ...   byte 0 ok, byte 1: 00 != 7f -> stop (2 steps)  <- slower!
                 ^
          only the right first byte reaches step 2

 brute force all 20 bytes at once: 256^20 ≈ 1.5e48 tries   (impossible)
 one byte at a time with a timing signal: ≤ 256 × 20 = 5,120 tries
```

In real life you can't count steps; you measure nanoseconds, many times per guess, and compare medians. The lab's counter is the noise-free version.

## 3. Step-by-step walkthrough

### Step 1 — Watch the signal by hand

We peek at the secret here only so you can see the leak clearly. The attacker never does this.

```bash
# dir: modules/05-applied-cryptography/labs/timing-compare
python3 - <<'EOF'
import sys; sys.path.insert(0, 'vulnerable'); import compare as c
s = c._SECRET
print("secret (peek, for learning only):", s.hex())
print("wrong first byte:", c.check(bytes([s[0]^1]) + bytes(19)))
print("right first byte:", c.check(bytes([s[0]]) + bytes(19)))
print("first 5 right:   ", c.check(s[:5] + bytes(15)))
print("wrong length:    ", c.check(b"short"))
EOF
```

```
secret (peek, for learning only): 387f6de0ce99132f6c47c3f15c676d48de3184a3
wrong first byte: (False, 1)
right first byte: (False, 2)
first 5 right:    (False, 6)
wrong length:     (False, 0)
```

**What it means:** `compared` = (number of correct leading bytes) + 1. Getting the first byte right moves it from 1 to 2. Five right gives 6. Note also the length check returns `0` immediately: in a real system that's a *length* leak too (though here `secret_len()` just tells you anyway).

### Step 2 — Find byte 0 the attacker's way

Try all 256 values for byte 0 and see how many give each `compared` value:

```bash
# dir: modules/05-applied-cryptography/labs/timing-compare
python3 - <<'EOF'
import sys; sys.path.insert(0, 'vulnerable'); import compare as c
counts = {}
for g in range(256):
    _, k = c.check(bytes([g]) + bytes(19)); counts[k] = counts.get(k, 0) + 1
print("histogram of compared over 256 guesses for byte 0:", counts)
EOF
```

```
histogram of compared over 256 guesses for byte 0: {1: 255, 2: 1}
```

255 guesses stop after 1 byte; exactly one goes further. That outlier *is* the secret's byte 0. Repeat for every position.

### Step 3 — Run the exploit against the vulnerable compare

```bash
# dir: modules/05-applied-cryptography/labs/timing-compare
python3 exploit/attack.py vulnerable; echo rc=$?
```

```
[vulnerable] recovered final byte 19
[vulnerable] recovered = 85d928ca2db0e1f377c142aa57b6912391f2147e  verified=True
EXPLOIT SUCCEEDED: recovered the secret via the timing side channel
rc=0
```

The whole 20-byte secret, confirmed by `check()` returning `True`. (Different hex from Step 1 because each run generates a new secret.)

### Step 4 — Try the patched compare

```bash
# dir: modules/05-applied-cryptography/labs/timing-compare
python3 - <<'EOF'
import sys; sys.path.insert(0, 'patched'); import compare as c
counts = {}
for g in range(256):
    _, k = c.check(bytes([g]) + bytes(19)); counts[k] = counts.get(k, 0) + 1
print("patched histogram:", counts)
EOF
python3 exploit/attack.py patched; echo rc=$?
```

```
patched histogram: {20: 256}
[patched] recovered = 0000000000000000000000000000000000000000  verified=False
EXPLOIT FAILED: could not distinguish bytes (constant-time compare)
rc=1
```

Every guess reports 20. No outlier, so the exploit keeps its default guess `0x00` for every byte and the final check fails.

### Step 5 — (Optional) See the real timing difference on your machine

This measures Python's `==` vs `hmac.compare_digest` on a 4 KiB secret with the mismatch at the first vs the last byte:

```bash
# dir: modules/05-applied-cryptography/labs/timing-compare
python3 - <<'EOF'
import timeit, hmac, os
s = os.urandom(4096)
early = bytes([s[0]^1]) + s[1:]
late  = s[:-1] + bytes([s[-1]^1])
for name, f in [("==", lambda a: a == s), ("compare_digest", lambda a: hmac.compare_digest(a, s))]:
    t1 = min(timeit.repeat(lambda: f(early), number=20000, repeat=5))
    t2 = min(timeit.repeat(lambda: f(late),  number=20000, repeat=5))
    print(f"{name:15s} mismatch@0: {t1*1e9/20000:7.1f} ns   mismatch@4095: {t2*1e9/20000:7.1f} ns")
EOF
```

```
==              mismatch@0:    41.4 ns   mismatch@4095:    96.7 ns
compare_digest  mismatch@0:  2839.0 ns   mismatch@4095:  2742.8 ns
```

`==` gets measurably slower the later the mismatch (it uses `memcmp`, which stops early). `compare_digest` takes the same time either way (differences are noise). `compare_digest` is slower in absolute terms because it deliberately touches every byte; that's the price of not leaking. For a 20-byte token the `==` difference is a few nanoseconds per byte, which is why real attacks need many samples and statistics, but it has been done over networks (Crosby-Wallach; Brumley-Boneh).

## 4. The exploit, explained line by line

File: `exploit/attack.py`.

```python
    n = svc.secret_len()
    recovered = bytearray()
    for i in range(n):
        best_guess, best_signal = 0, -1
```
Solve one position at a time. `n` is the secret length (in reality you'd find it via the length leak from Step 1, or know it from the token format).

```python
        for g in range(256):
            cand = bytes(recovered) + bytes([g]) + b"\x00" * (n - i - 1)
            ok, compared = svc.check(cand)
```
Candidate = the bytes we already know + this guess + zero filler to the right length (so the length check passes).

```python
            if ok:
                recovered.append(g)
                print(f"[{which}] recovered final byte {i}")
                best_signal = None
                break
```
Only possible on the last byte: if the whole thing matches, we're done. This branch matters because on the **last** byte every guess compares all 20 bytes (`compared == 20` for right and wrong), so the timing signal can't distinguish them; the `ok` flag does.

```python
            if compared > best_signal:
                best_signal, best_guess = compared, g
        else:
            recovered.append(best_guess)
```
Keep the guess that got furthest. The `for ... else` runs `else` only if the loop wasn't `break`-ed, i.e. the normal case.

```python
    ok, _ = svc.check(bytes(recovered))
    ...
    if ok:
        print("EXPLOIT SUCCEEDED: ...")
```
Final confirmation. Against the patched version every `compared` is 20, the first guess (`0`) always "wins", and the result is twenty zero bytes, which fails.

## 5. The fix, explained

```diff
 def check(candidate: bytes):
-    compared = 0
-    if len(candidate) != len(_SECRET):
-        return False, compared
-    for a, b in zip(candidate, _SECRET):
-        compared += 1
-        if a != b:                 # BUG: early exit leaks how many bytes matched
-            return False, compared
-    return True, compared
+    ok = hmac.compare_digest(candidate, _SECRET)
+    return ok, len(_SECRET)        # `compared` is constant -> no timing signal
```

| Change | Why it closes the hole |
|---|---|
| Loop with early `return` → `hmac.compare_digest` | `compare_digest` XOR-accumulates differences over every byte with no data-dependent branch, so its time doesn't depend on where (or whether) the inputs differ. It's implemented in C specifically to resist compiler shortcuts. |
| `compared` → constant `len(_SECRET)` | The lab's timing proxy now carries zero information, mirroring the constant real-world time. |

**What it still does NOT cover:**
- **Length leaks.** `compare_digest` may return early if lengths differ. Compare fixed-length values (tags, hashes). The patched docstring/comment mentions "compare HMACs of both sides under a random per-process key", but the code compares the raw values directly; that's fine here because the secret is fixed-length, but the HMAC-both-sides trick is what you'd use for variable-length inputs.
- **Other side channels.** Non-constant-time crypto (unblinded RSA/ECDSA), cache-timing on table-based AES, branches on secret data elsewhere in the handler (e.g. logging only on near-misses).
- **Online guessing.** Without rate limiting, a 20-byte token is still safe (2^160), but short secrets (PINs, 6-digit codes) can be brute-forced without any side channel.
- **Storing the secret in plaintext.** For long-lived tokens store a hash and compare hashes, so a DB leak doesn't expose the token.

## 6. Verify

```bash
# dir: modules/05-applied-cryptography/labs/timing-compare
bash test.sh; echo rc=$?
```

```
== vulnerable ==
[vulnerable] recovered final byte 19
[vulnerable] recovered = 57cdd69aa2bf2960945e5e1dab4b47df3ab2399f  verified=True
EXPLOIT SUCCEEDED: recovered the secret via the timing side channel
== patched ==
  [patched] recovered = 0000000000000000000000000000000000000000  verified=False
  EXPLOIT FAILED: could not distinguish bytes (constant-time compare)
PASS
rc=0
```

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| Your attack returns `compared = 0` for everything | Candidate length ≠ 20 | Pad with filler to exactly `secret_len()` bytes |
| Last byte always wrong | On the last position every guess compares all bytes | Use the `ok` result for the final byte, not `compared` |
| Recovered bytes drift after the first wrong one | You picked "first guess with compared > 1" instead of the max | Track the best `compared` over all 256 guesses |
| Real-timing version is flaky | Noise (scheduler, CPU frequency) swamps ns-level differences | Many samples per guess, take the median/minimum, pin CPU, compare distributions |
| Thinking `==` on Python `bytes` is safe because it's in C | `bytes.__eq__` uses `memcmp`, which stops early | Step 5 shows the difference; always use `compare_digest` for secrets |

## 8. Check your understanding

<details><summary>1. Why does an early-exit compare turn 256^n work into 256·n?</summary>

Each byte gets its own yes/no-ish signal ("did the comparison get past position i?"), so you can solve positions independently and sequentially instead of guessing the whole secret at once.
</details>

<details><summary>2. Why does the exploit need the <code>ok</code> check for the final byte?</summary>

For the last position, right and wrong guesses both compare all n bytes, so `compared` (or timing) is identical. Only the boolean result tells you which guess is correct.
</details>

<details><summary>3. Name three places besides API tokens where you must use a constant-time compare.</summary>

MAC/HMAC tag verification (e.g. webhook signatures), password-hash comparison (after the slow hash), session/CSRF tokens, password-reset tokens, signature or AEAD tag checks in custom code.
</details>

<details><summary>4. Is <code>hmac.compare_digest(a, b)</code> constant-time if <code>len(a) != len(b)</code>?</summary>

No: it may return quickly on a length mismatch, which can leak the length. Compare fixed-length values, or HMAC both inputs with a random key and compare the digests.
</details>

<details><summary>5. Your measurements show only a 3 ns difference per byte over a network with 1 ms jitter. Is the attack hopeless?</summary>

Not necessarily. With enough samples per guess, statistical tests (e.g. comparing low percentiles) can extract tiny differences; published attacks recovered microsecond-to-nanosecond leaks over LANs. Rate limiting and constant-time code are still required.
</details>
