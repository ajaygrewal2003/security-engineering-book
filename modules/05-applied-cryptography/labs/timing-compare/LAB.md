# Lab 05.4: Timing-unsafe comparison → recover a secret byte by byte

**Difficulty:** Easy-Medium · **Time:** 1 hour · **Language:** Python (stdlib)

## Goal

Recover a secret token from a server whose comparison exits early on the first mismatched byte, using the timing side channel, then fix it with a constant-time compare. The lab makes the signal deterministic by exposing the number of bytes compared (a perfect stand-in for latency), so the exploit is reliable in CI; the real attack measures nanoseconds and averages over many samples.

```
labs/timing-compare/
├── vulnerable/compare.py   byte-by-byte == with early return; reports bytes compared
├── patched/compare.py      hmac.compare_digest; reports a constant count
├── exploit/attack.py       one byte at a time: keep the guess that "gets furthest"
└── test.sh
```

## Background

`a == b` for bytes (and naive loops) returns as soon as it finds a difference, so the time grows with the number of matching leading bytes. Measure that and you can solve each byte independently: 256*n work instead of 256^n.

## Setup / Steps

```bash
cd modules/05-applied-cryptography/labs/timing-compare
python3 exploit/attack.py vulnerable
python3 exploit/attack.py patched
bash test.sh
```

For each position, try all 256 byte values; the correct one advances the comparison one byte further (higher `compared`). Append it and continue.

## Hints

<details><summary>Hint 1: measuring real timing</summary>

In the real world you'd call the endpoint many times per guess, record `time.perf_counter_ns()`, and compare medians or use statistical tests (the difference per byte can be tens of nanoseconds, swamped by noise). Remote timing attacks are feasible over LANs and even the internet (Brumley-Boneh 2003; Crosby-Wallach). The lab's byte counter is the noise-free idealization.
</details>

<details><summary>Hint 2: why compare HMACs or hashes?</summary>

Comparing different-length inputs can leak length (`compare_digest` may return early on a length mismatch). The lab's secret has a fixed, public length, so `patched/` compares the raw values directly. For variable-length inputs, compare fixed-length HMACs/hashes of both sides (under a random key) so length reveals nothing either.
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show</summary>

See `exploit/attack.py`: pick the guess maximizing `compared` at each position. Patch: `hmac.compare_digest(candidate, secret)` and report a constant count.
</details>

## Why the patch works

`hmac.compare_digest` examines all bytes and accumulates differences without data-dependent branches or early exit, so its running time doesn't depend on how many bytes match. The timing signal carries no information, and the byte-by-byte search can't distinguish a right guess from a wrong one.

**What it does NOT cover:** timing leaks elsewhere (variable-time crypto like non-blinded RSA/ECDSA, cache side channels, branch-dependent code), and length leaks if you compare variable-length values. Use constant-time comparison for all secrets (tags, tokens, password hashes' outputs), and constant-time crypto libraries.

## Detection idea

- **SAST:** flag `==`/`!=` and `memcmp`/`strcmp` on secrets, tokens, MACs, signatures; require `hmac.compare_digest`, `crypto_verify`, `subtle.ConstantTimeCompare`, `MessageDigest.isEqual` (Java).
- **Review:** any auth check that returns as soon as it finds a mismatch.

## Stretch goals

1. Make the oracle return real timing (busy-loop proportional to matching bytes) and recover the secret statistically over many samples; plot the per-guess distributions.
2. Measure `==` vs `compare_digest` on your machine with `timeit` and show the data-dependent difference for the naive one.
3. Research Lucky13 and the RSA/ECDSA timing attacks; what makes crypto "constant-time"?
