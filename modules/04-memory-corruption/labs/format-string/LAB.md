# Lab 04.2: Format-string information leak

**Difficulty:** Medium · **Time:** 1-2 hours · **Language:** C + Python

## Goal

Use a `printf(user_input)` bug to read a secret out of the program's memory, with no crash and no buffer overflow. Then patch it (constant format string, data as an argument) and see the leak disappear. The chapter explains the `%n` write primitive and GOT overwrite; this lab focuses on the read primitive, which is fully deterministic.

```
labs/format-string/
├── vulnerable/fmt.c    printf(line)      -- line is attacker-controlled
├── patched/fmt.c       printf("%s", line)
├── exploit/exploit.py  finds the arg index, then leaks the secret with %N$s
└── test.sh
```

## Background: what the specifiers do

`printf` pulls one argument per conversion from the calling convention's argument slots: on x86-64, first the registers `rsi, rdx, rcx, r8, r9` (after the format in `rdi`), then successive 8-byte slots up the stack. The attacker's input buffer is on that stack.

| Specifier | Effect | Primitive |
|---|---|---|
| `%p`, `%x` | print the next slot as a pointer/int | read + locate yourself |
| `%s` | treat the next slot as `char*`, print the string there | arbitrary read (if you control the slot) |
| `%7$p` | print the 7th slot (positional) | read a chosen slot |
| `%n` | write "bytes printed so far" to the `int*` in the next slot | arbitrary write |
| `%100c%n` | pad output to control the value written | controlled write |

## Setup

```bash
cd modules/04-memory-corruption/labs/format-string
gcc -O0 -g -no-pie -fno-stack-protector -o /tmp/fmt vulnerable/fmt.c
echo 'AAAA %p %p %p %p %p %p %p %p' | /tmp/fmt     # watch the stack leak out
```

## Steps

1. **Leak the stack.** Send `%p %p %p ...` and find where your own `AAAA` (0x41414141) appears. That tells you the argument index of your buffer.
2. **Confirm the index** with a positional read: `%6$p`, `%7$p`, ...
3. **Leak the secret.** The program prints the secret's address. Put that address in the input at an 8-byte-aligned slot and read it with `%N$s`. Because the address has null bytes, lead with the `%N$s` specifier (padded to a multiple of 8) and put the address at the *end* (`exploit.py` does this).
4. `python3 exploit/exploit.py /tmp/fmt`.
5. Patch, rebuild, re-run.
6. `bash test.sh`.

## Hints

<details><summary>Hint 1: null bytes in the address truncate the format string</summary>

`printf` stops at the first NUL in the format string. On x86-64 a heap/BSS address like `0x00404060` contains NULs, so if you put it first, `printf` never reaches your `%s`. Put the specifier first (padded to 8-byte alignment) and the address as the trailing qword, so the NULs come after all the conversions.
</details>

<details><summary>Hint 2: the %n write primitive (for the stretch goal)</summary>

`%n` writes the count of characters output so far to the pointer in the current slot. To write value V to address A: place A at a slot, print V characters first (`%Vc` or width), then `%k$n` targeting A's slot. For 64-bit addresses you usually split the write into two 16-bit halves with `%hn` to keep the character count manageable. glibc with `_FORTIFY_SOURCE` refuses `%n` when the format string is in writable memory.
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show</summary>

```python
# specifier first (so NULs in the address come last), padded to 8-byte alignment,
# address appended as the slot it references
spec = f"%{idx+k}$s".encode()
payload = spec + b"." * ((-len(spec)) % 8) + struct.pack("<Q", secret_addr)
```

Patch: `printf("%s", line);`
</details>

## Why the patch works

The format string is now a literal the programmer controls, so no byte of user input is ever interpreted as a conversion. User data flows only through `%s`, which prints it verbatim. `_FORTIFY_SOURCE=2` adds a runtime guard that aborts on `%n` in a writable-memory format string, a second layer if a format-string bug reappears elsewhere.

**What it does NOT cover:** format strings that are *partly* attacker-controlled but still passed as the format (e.g. `printf(prefix_user_controlled)`), or logging frameworks that treat the message as a format. The rule is absolute: never pass untrusted data as the format argument, in any language/function (`printf`, `syslog`, `err`, `NSLog`, Python's old `%`/`str.format` on untrusted templates, etc.).

## Detection idea

- **Compiler:** `-Wformat -Wformat-security -Werror=format-security` catches `printf(variable)` at build time. The vulnerable build emits exactly this warning.
- **SAST:** Semgrep/CodeQL rules for non-literal format arguments.
- **Runtime:** `_FORTIFY_SOURCE` abort messages; crashes inside `vfprintf`.

## Stretch goals

1. Implement the **%n write primitive**: overwrite a global `int` (the program can print its value), building the write with width specifiers and positional `%n`.
2. Overwrite a **GOT entry** (e.g. redirect `exit` to `win`) in the `-no-pie` build; explain why RELRO (`-z now`) would prevent it.
3. Use the leak to defeat ASLR: leak a libc address from the stack, compute libc base, then (conceptually) target `system`.
4. Write the Semgrep rule that would have caught this bug.
