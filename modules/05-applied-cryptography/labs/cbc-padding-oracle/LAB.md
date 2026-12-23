# Lab 05.2: CBC padding oracle → decrypt without the key

**Difficulty:** Medium-Hard · **Time:** 2-3 hours · **Language:** Python (`cryptography`)

## Goal

Decrypt a secret message encrypted with AES-CBC using only a function that tells you whether a submitted ciphertext has valid PKCS7 padding. No key, no plaintext. Then switch to AES-GCM and watch the oracle disappear.

```
labs/cbc-padding-oracle/
├── vulnerable/oracle.py   get_message(); padding_ok(blob) leaks padding validity
├── patched/oracle.py      AES-256-GCM; padding_ok True only for the authentic blob
├── exploit/attack.py      Vaudenay padding-oracle decryption
└── test.sh                venv + cryptography
```

## Background

CBC decryption: `P_i = D_k(C_i) XOR C_{i-1}` (and `C_{-1}` is the IV). The attacker controls `C_{i-1}`. By submitting a forged previous block and watching whether padding becomes valid, they learn `D_k(C_i)` byte by byte, then XOR with the real `C_{i-1}` to get `P_i`.

```
 want D_k(C_i)[15]:  send C' with C'[15] varying 0..255
   valid padding (0x01) when  D_k(C_i)[15] XOR C'[15] = 0x01
   => D_k(C_i)[15] = C'[15] XOR 0x01
 then fix last byte to 0x02 and solve byte 14 for padding 0x02 0x02, ... up the block.
```

## Setup

```bash
cd modules/05-applied-cryptography/labs/cbc-padding-oracle
python3 -m venv /tmp/v && /tmp/v/bin/pip install -r common/requirements.txt
```

## Steps

1. Read `padding_ok`: it returns one bit (valid/invalid). That's all you need.
2. Recover the last byte of the last block by searching 256 values of the previous block's last byte until padding is valid; handle the `0x01` false positive (tweak the second-to-last byte to confirm).
3. Generalize to a full block, then all blocks; XOR intermediates with the real previous block to get plaintext.
4. `python3 exploit/attack.py vulnerable` then `... patched`.
5. `bash test.sh`.

## Hints

<details><summary>Hint 1: the 0x01 false positive</summary>

When searching for `0x01` padding, you might accidentally create valid longer padding (e.g. the plaintext already ended in `0x02`). Confirm by flipping the second-to-last forged byte: if padding is still valid, you really had a 1-byte pad.
</details>

<details><summary>Hint 2: real-world oracles are rarely an explicit boolean</summary>

The signal can be an HTTP 500 vs 200, a different error message, a timing difference, or whether a later step runs. Vaudenay's attack, POODLE and Lucky13 all exploit such side channels. The lab's explicit boolean just makes the mechanism clear.
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show</summary>

See `exploit/attack.py`: `recover_block` finds each intermediate byte by forcing successive padding values `0x01, 0x02, ...`; plaintext is `intermediate XOR previous_block`.
</details>

## Why the patch works

AES-GCM authenticates the ciphertext with a tag that is checked before anything else, and GCM has no padding to probe. Any tampered input fails with one uninformative error, so there is no bit to leak. More generally the rule is **encrypt-then-MAC** (or an AEAD): verify integrity first, and only then decrypt.

**What it does NOT cover:** nonce reuse in GCM (catastrophic); using a non-constant-time tag check (leaks via timing, see lab 05.4; `cryptography` does it in constant time); and the fact that AEAD still needs correct key management and associated-data binding.

## Detection idea

- **Design/SAST:** flag unauthenticated CBC (`modes.CBC` without a separate verified MAC), and any custom "decrypt then check padding" flow. Prefer AEAD.
- **Runtime:** many decrypt/verify failures from one client, or probing patterns (same ciphertext with the previous block incrementing) = a padding-oracle attack in progress; rate-limit and alert.

## Stretch goals

1. Add a CBC **encryption** oracle via the same primitive: once you can decrypt, you can forge chosen plaintexts (CBC-R).
2. Reproduce the attack over a tiny HTTP server where the oracle is a 200/500 status, not a boolean, to feel the real thing (bind to 127.0.0.1, port 18500+).
3. Explain Lucky13: the padding check's timing leaks even when the error is uniform; how does a constant-time MAC-then-decrypt mitigation work, and why is AEAD simpler?
