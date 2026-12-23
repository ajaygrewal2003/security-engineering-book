# Lab 04.3: Use-after-free → tcache reuse → hijacked call

**Difficulty:** Medium-Hard · **Time:** 2-3 hours · **Language:** C + Python

## Goal

Free a heap object that holds a function pointer, keep using the dangling pointer, reclaim the freed chunk with attacker data, and make the program call through the overwritten pointer to `win()`. Then patch it (null the pointer after free, and remove the callable pointer from the object) and watch it fail.

This is deterministic because glibc's **tcache** returns the most-recently-freed chunk of a given size class first (LIFO), so `free(obj)` then `malloc(same size)` reuses the same address, with no heap grooming.

```
labs/use-after-free/
├── vulnerable/uaf.c    session{user[24]; greet()} ; free() leaves `s` dangling
├── patched/uaf.c       free-then-null + dispatch by integer kind (no pointer to hijack)
├── exploit/exploit.py  new; free; alloc <&win>; greet
└── test.sh
```

## Background: the glibc heap (short version)

`malloc` carves chunks from arenas. When you `free` a small chunk, glibc (2.26+) first puts it in a per-thread **tcache** bin for its size class (64 bins, up to 7 chunks each). The next `malloc` of that size pops from the tcache: **the same address you just freed**. A freed chunk's user area is reused to store tcache metadata (a `next` pointer, key), but for a simple reclaim-and-overwrite we just allocate the same size and write our data.

```
 new:   s ──▶ [ chunk C: user="alice", greet=real_greet ]
 free:  free(C)  → C goes to tcache[0x20];  s still points at C  (DANGLING)
 alloc: p = malloc(32) → tcache returns C;  we write &win at offset 24
 greet: s->greet(s)    → calls *(C+24) == win
```

## Setup

```bash
cd modules/04-memory-corruption/labs/use-after-free
gcc -O0 -g -no-pie -fno-stack-protector -o /tmp/uaf vulnerable/uaf.c
printf 'new\nfree\nalloc 4012e4\ngreet\n' | /tmp/uaf   # addresses vary; use winaddr
```

## Steps

1. **Observe reuse.** Run `new`, `free`, then `alloc 0`, and confirm `[alloc] reclaimed <addr>` equals the session address from `new`. That is the UAF: the attacker's allocation landed on the freed session.
2. **Get the target.** `winaddr` prints `&win`.
3. **Plant and fire.** `new; free; alloc <&win>; greet`. The `greet` command calls `s->greet(s)`, which now points at `win`.
4. `python3 exploit/exploit.py /tmp/uaf`.
5. **See it with ASan:** `gcc -fsanitize=address -g -o /tmp/uaf-asan vulnerable/uaf.c; printf 'new\nfree\ngreet\n' | /tmp/uaf-asan` prints a precise `heap-use-after-free` report.
6. Patch, rebuild, re-run.
7. `bash test.sh`.

## Hints

<details><summary>Hint 1: why does the reclaim land exactly on the freed chunk?</summary>

tcache is LIFO per size class and single-threaded here. The session is 32 bytes (24 + 8), a 0x20 chunk. Freeing it pushes that chunk onto `tcache[0x20]`. The attacker's `malloc(sizeof session)` is the same size class, so it pops that exact chunk back. No other allocation of that size happens in between.
</details>

<details><summary>Hint 2: what's the real-world version?</summary>

Objects with vtables (C++), callback structs, and reference-counted objects freed while another reference survives (classic browser/kernel UAFs). Modern glibc adds a tcache "key" and pointer "safe-linking" (mangling the `next` pointer) to make *tcache poisoning* (controlling the free list to return an arbitrary address) harder, but a plain reclaim-and-overwrite like this still works. Double-free of the same chunk is caught by the tcache key check.
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show</summary>

Exploit: `new\nfree\nalloc <hex &win>\ngreet\n`.

Patch (two independent fixes):
```c
free(s); s = NULL;                 // 1: no dangling pointer; `greet` guards on !s
/* object holds an int `kind`, dispatched via switch; no raw function pointer to overwrite */
```
</details>

## Why the patch works

Fix 1 (null after free) removes the dangling pointer: the only reference to the freed chunk is gone, so the later `greet` sees `s == NULL` and refuses. Fix 2 (no callable pointer in the heap object; dispatch by an integer `kind` through a `switch` to functions the program chose) removes the *target*: even if a stale object were reused, there's no function pointer in it to redirect, and `win()` is not reachable through the switch. Together they kill both the bug and the exploit primitive.

**What it does NOT cover:** other objects in the program; UAFs that corrupt non-pointer but security-relevant data; and the general difficulty of getting free/null correct everywhere by hand, which is why the industry answer is **memory-safe languages** (Rust's ownership, Swift/Go/Java GC) and, for C/C++, hardened allocators (glibc tcache hardening, Scudo, hardened_malloc, GWP-ASan), `-fsanitize=address` in testing, and compiler mitigations.

## Detection idea

- **Testing:** ASan/MSan in CI; fuzzing. ASan reports UAF with both the free and the use stack traces.
- **Static:** clang-tidy/CodeQL use-after-free and "pointer used after free" queries; coding standards that require `p = NULL` after `free` (or a `free_and_null` macro / `__attribute__((cleanup))`).
- **Production:** hardened allocators that detect double-free and some UAFs; GWP-ASan samples a fraction of allocations to catch UAF/overflow in the field; crash telemetry clustering on the same free/use site.

## Stretch goals

1. Implement **tcache poisoning**: free two chunks, corrupt the first's `next` pointer so that the second `malloc` returns an arbitrary address (account for safe-linking on glibc 2.32+). Explain how the tcache key defeats a naive double-free.
2. Rebuild the vulnerable program against **hardened_malloc** or **Scudo** and see which steps still work.
3. Rewrite the whole thing in **Rust** and explain why the compiler rejects the dangling use at compile time.
4. Add a double-free to the vulnerable program and show the glibc `free(): double free detected in tcache 2` abort.
