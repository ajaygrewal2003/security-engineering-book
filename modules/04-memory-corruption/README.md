# Module 04 — Memory Corruption

> C and C++ let you put bytes anywhere and trust you got the sizes and lifetimes right. When you don't, the bytes you wrote become the program the CPU runs. Memory-corruption bugs (stack and heap overflows, use-after-free, double-free, format strings, integer overflows) are how attackers turn "wrong input" into "my code, your privileges". They have been the top source of critical CVEs for thirty years, roughly 70% of the serious bugs at Microsoft and Google alike. You may write mostly memory-safe languages, but you depend on a mountain of C: the kernel, libc, OpenSSL, image and video codecs, parsers, language runtimes, and the sandboxes that contain everything else. This module teaches the mechanics from the stack frame up: how the bugs work, how exploits defeat each mitigation, why the mitigations exist, and why the industry is finally moving to memory-safe languages. You will write working (deterministic, in-container) exploits for a stack overflow, a format string and a use-after-free, and patch each one.

## Learning objectives

- **Describe** process memory layout and the x86-64 System V stack frame and calling convention.
- **Exploit** a stack buffer overflow to overwrite a function pointer (and understand return-address overwrite), reaching attacker-chosen code.
- **Explain and exploit** a format-string bug as both a read and a write primitive.
- **Explain and exploit** a use-after-free via glibc tcache reuse to hijack an indirect call.
- **Explain** heap internals (chunks, bins, tcache), double-free, and integer-overflow-to-overflow.
- **Explain** every major mitigation (NX/DEP, stack canaries, ASLR/PIE, RELRO, FORTIFY, CFI, shadow stacks/CET, MTE) and how exploits bypass it (ret2libc/ROP, info leaks, partial overwrites).
- **Patch** each bug at the source level and build with mitigations, and **detect** these bugs with sanitizers, fuzzing and SAST.
- **Argue** when and why to use memory-safe languages.

## Prerequisites

- Modules 01, 03. Ability to read C and basic x86-64 assembly.
- Tools: `gcc`/`clang`, `gdb` (ideally with `pwndbg`/`gef`), `objdump`, `readelf`, `checksec`, Python 3. Optional: `pwntools`, `ltrace`, AFL++.
- A Linux x86-64 environment. Labs use `-no-pie` and/or `setarch -R` so exploits are deterministic.

> **On an Apple Silicon Mac:** run these labs in the x86-64 lab container (`make lab-shell`, then `make test-labs M=04`), which uses Rosetta. For gdb step-through debugging, use a small cloud x86 VM or pwn.college's in-browser workspace, because ptrace under emulation is unreliable. See [00-setup/macos.md](../../00-setup/macos.md). **Bonus:** once you've finished the x86 labs, rebuild `stack-overflow` natively in your ARM64 Linux VM and redo the exploit. The bug is the same, but the calling convention and the return-address handling are different, which is a great way to really learn both.

> **Ethics up front:** every exploit here targets a program in this repository, on your own machine, that prints its own secret addresses to make the lab deterministic. Writing exploits for software you aren't authorized to test is illegal. See the note at the end.

---

## 1. Mental model: data is code waiting to happen

The CPU has one program counter (`rip`). It executes whatever bytes `rip` points at and jumps wherever it's told: by `ret` (to the address on top of the stack), by `call`/`jmp` through a register or memory (indirect calls through function pointers and vtables), and by exceptions/signals. **Memory corruption is the art of controlling one of those targets**, or the data that decides them.

```
   Normal:   input ──▶ [ program logic ] ──▶ output
   Corrupt:  input ──▶ [ writes past a buffer / to a freed object / via a bad format ]
                           │
                           ├─▶ overwrites a return address        ─┐
                           ├─▶ overwrites a function pointer/vtable ├─▶ rip = attacker's choice
                           └─▶ overwrites a GOT entry              ─┘
```

Every exploit is a chain: a **bug** (out-of-bounds write, dangling pointer, uncontrolled format) gives a **primitive** (write-what-where, arbitrary read, controlled free), which you use to overwrite a **control target** (return address, function pointer, GOT entry), to achieve **code execution** (jump to existing code, chain gadgets, or run injected shellcode). Mitigations try to break one link; exploits add a step to repair it (an info leak to beat ASLR, a canary leak to beat the canary, ROP to beat NX).

> **Interview tip:** When asked "how bad is this overflow?", reason in primitives: how many bytes, what do they overwrite, do you control the contents, is there an info leak, which mitigations are on? "One NUL byte past a heap buffer" and "attacker-controlled length into a stack buffer next to a function pointer" are worlds apart.

---

## 2. Process memory layout

```
  0x7fff... ┌──────────────────────────┐ high addresses
            │ stack  (grows down ↓)    │  locals, saved rbp/rip, args; per-thread
            │   ...                    │
            │   ↓                      │
            │                          │
            │   ↑                      │
            │ mmap region             │  shared libraries (libc), mmap'd files,
            │   (libs, big malloc)     │  large malloc, thread stacks  ← ASLR'd base
            │                          │
            │ heap   (grows up ↑)      │  malloc/free (brk + mmap)     ← ASLR'd base
            ├──────────────────────────┤
            │ .bss   (zero-init globals)│
            │ .data  (init globals)     │  writable
            │ .rodata (constants)       │  read-only
            │ .text  (code)             │  read + execute, not writable (W^X)
  0x400000  └──────────────────────────┘ low (fixed if -no-pie; ASLR'd if PIE)
```

Key facts:
- **W^X / NX:** no region is both writable and executable (the stack and heap are `rw-`, `.text` is `r-x`). So you can't write shellcode to the stack and jump to it without first making it executable. This forces *code reuse*.
- **ASLR** randomizes the base of the stack, heap, mmap/libraries and (with PIE) the executable itself, each run. Offsets *within* a region are fixed, so one leaked address reveals a whole region.
- **`-no-pie`** places `.text` at a fixed address (0x400000-ish). Our labs use this so function addresses are constant and the exploits are deterministic. Real modern binaries are PIE, so real exploits need an info leak.

Inspect it: `cat /proc/self/maps`, `gdb` `vmmap` (pwndbg), `readelf -l`.

---

## 3. The stack frame and the x86-64 SysV calling convention

Calling convention (System V AMD64, used by Linux/macOS):

| Role | Registers |
|---|---|
| Integer/pointer args 1-6 | `rdi, rsi, rdx, rcx, r8, r9` (more on the stack) |
| Return value | `rax` (and `rdx` for 128-bit) |
| Callee-saved | `rbx, rbp, r12-r15` (callee must preserve) |
| Caller-saved | `rax, rcx, rdx, rsi, rdi, r8-r11` |
| Stack alignment | 16-byte aligned at the point of a `call` |

A `call`:
```
  caller: push args beyond 6 (right to left) ; call foo   → pushes return address (rip)
  foo:    push rbp ; mov rbp, rsp            → save/establish frame pointer
          sub rsp, N                         → allocate locals
          ...
          leave  (= mov rsp,rbp ; pop rbp)   → tear down
          ret                                → pop return address into rip
```

A single frame:

```
 higher addresses
   ┌───────────────────────────┐
   │ caller's frame            │
   │ arg8, arg7 (if any)       │
   │ return address  (8 bytes) │ ◀── classic overwrite target
   │ saved rbp                 │
   │ local: buf[64]            │ ◀── overflow source
   │ local: canary (if on)     │     (between locals and saved rbp/rip)
   │ ...                       │
   └───────────────────────────┘ rsp
 lower addresses
```

The lab's struct puts a **function pointer right above a buffer**, so a linear overflow reaches the pointer first, which is a clean control target that doesn't require defeating the stack canary (the canary sits higher, guarding the saved rbp/return address).

---

## 4. Stack buffer overflow

### 4.1 How it works

A write past the end of a stack array clobbers whatever is at higher addresses: other locals, a saved frame pointer, the return address, or (in the lab) an adjacent function pointer.

### 4.2 Vulnerable code (lab 04.1)

```c
struct record { char buf[64]; void (*handler)(void); };   // handler sits above buf
...
unsigned int len; fread(&len, 1, 4, stdin);               // attacker-controlled length
char *tmp = malloc(len); fread(tmp, 1, len, stdin);
memcpy(r.buf, tmp, got);                                   // BUG: got can exceed 64
r.handler();                                               // indirect call through (clobbered) pointer
```

### 4.3 Exploit

```
payload = p32(72) + b"A"*64 + p64(&win)    # 64 fill + 8-byte function pointer
```

```
$ python3 exploit/exploit.py ./vuln
[*] win() = 0x401270
[read_record] read 72 bytes; handler = 0x401270
[win] control-flow hijacked ...
WIN
EXPLOIT SUCCEEDED
```

Deterministic because `-no-pie` fixes `&win`, which the program prints (modeling an info leak). To overwrite the **return address** instead, you'd fill to the saved rip (past `buf`, the canary and saved rbp) and, with the canary on, you'd need to leak and replace it.

### 4.4 Patch and why it works

```c
if (len > sizeof r.buf) return;        // reject over-long records
fread(r.buf, 1, len, stdin);           // bounded
```

The overflow can't happen, so no control target is reached. See the mitigations section for the independent defenses the patched binary also compiles in.

### 4.5 Finding the offset in real life

Use a cyclic De Bruijn pattern so each 4/8-byte window is unique: `pwn cyclic 200 > in`, crash the program, read the faulting value, `pwn cyclic -l 0x6161...` gives the offset. Or read the disassembly for the buffer's position relative to `rbp`.

### 4.6 Watching the hijack in gdb

Reproduce the lab's control-flow hijack step by step so the abstract "overwrite a pointer" becomes concrete bytes:

```
$ gcc -O0 -g -fno-stack-protector -no-pie -o vuln vulnerable/vuln.c
$ gdb -q ./vuln
(gdb) break read_record
(gdb) run < <(python3 -c 'import struct,sys; sys.stdout.buffer.write(struct.pack("<I",72)+b"A"*64+struct.pack("<Q",0x401270))')
(gdb) print &r                       # struct base
(gdb) print &r.buf                    # buf at offset 0
(gdb) print &r.handler                # handler at offset 64 -> 64 bytes to reach it
(gdb) p (void*)r.handler              # before the copy: normal_handler
(gdb) next                            # step over the memcpy
(gdb) p (void*)r.handler              # after: 0x401270 == &win  ← overwritten
(gdb) x/i r.handler                   # the instruction we're about to call
(gdb) stepi                           # into win()
```

The `x/s`, `x/i`, `info registers rip` and `vmmap` (pwndbg/gef) commands are your microscope: you can see the exact byte where `handler` lives, watch `memcpy` write past `buf`, and confirm `rip` lands on `win`. This loop (set a breakpoint before the vulnerable write, inspect the target, step past the write, inspect again) is how you develop and debug every memory-corruption exploit.

### 4.7 A minimal ROP chain (concept)

When there's no convenient `win()` and NX is on, you build one from gadgets. To call `system("/bin/sh")` on x86-64 you need `rdi` pointing at `"/bin/sh"` and then a return into `system`:

```
 stack after the overflow (each is 8 bytes, consumed by successive `ret`s):
   [ saved rip  ] → address of `pop rdi; ret`      gadget (from the binary/libc)
   [ +8         ] → address of the string "/bin/sh"  (in libc, or one you wrote)
   [ +16        ] → address of `ret`                 (stack alignment pad for movaps)
   [ +24        ] → address of `system`
 execution: pop rdi;ret loads rdi=&"/bin/sh", then ret → system, which reads rdi.
```

Find gadgets with `ROPgadget --binary ./bin` or `ropper`; pwntools' `ROP(elf)` automates building the chain. On a PIE binary with ASLR you first need an info leak (e.g. print a libc address) to rebase every gadget and string address. The alignment `ret` is needed because glibc's `system` uses `movaps`, which faults on a misaligned stack, a classic "my chain is right but it still crashes" gotcha.

---

## 5. Shellcode and why NX changed everything

Historically you'd write machine code ("shellcode", e.g. a 23-byte `execve("/bin/sh")`) into the buffer and overwrite the return address to point at it on the stack. Example of the classic payload shape (not run in the labs):

```asm
; execve("/bin/sh", NULL, NULL) on x86-64
xor esi, esi ; xor edx, edx
mov rbx, 0x68732f6e69622f ; "/bin/sh\0" ; push rbx ; mov rdi, rsp
mov al, 59 ; syscall
```

**NX/DEP** made the stack non-executable, so jumping to stack shellcode faults. Attackers moved to **code reuse**:
- **ret2libc:** overwrite the return address with the address of `system`, and arrange its argument. On x86-64 that means setting `rdi` to a `"/bin/sh"` pointer, which needs a `pop rdi; ret` gadget.
- **ROP (Return-Oriented Programming):** chain short instruction sequences ending in `ret` ("gadgets") already present in the binary/libc to perform arbitrary computation, e.g. set up and invoke a `mprotect` to make a region executable, then run shellcode. Tools: ROPgadget, ropper, pwntools' `ROP`.
- **JOP/COP:** jump/call-oriented variants for when `ret` is constrained.

Shellcode still matters where W^X isn't enforced: JITs (writable+executable code pages), some embedded systems, and after a ROP chain re-enables execution.

---

## 6. Format-string bugs

### 6.1 How it works

`printf(user)` makes user input the *format*, so conversion specifiers read and write the process's memory via the argument-passing mechanism (section covered in lab 04.2). `%p`/`%x` and positional `%n$p` give an **arbitrary read** (combined with `%s` on a controlled pointer); `%n` gives an **arbitrary write** of the running output-character count.

### 6.2 Exploit (read primitive, lab 04.2)

```
# specifier first (NULs in the address must come last), address appended at an aligned slot
payload = b"%7$s" + b"...."(pad) + p64(secret_addr)
→ leaks "S3CR3T-canary-..."
```

### 6.3 The write primitive (concept)

To write value V to address A: put A on the stack (in your buffer), print V characters, then `%k$n` where slot k holds A. For 64-bit targets, split into `%hn` (16-bit) writes to keep the character count small, and target a GOT entry or a saved return address.

### 6.4 Patch and why it works

```c
printf("%s", line);     // constant format; data is an argument
```

No user byte is ever a conversion. Also build with `-D_FORTIFY_SOURCE=2` (rejects `%n` in writable-memory formats) and `-Werror=format-security` (compile-time error on non-literal formats). The rule generalizes to every language and logging API: the format/template is always programmer-controlled.

---

## 7. Heap exploitation

### 7.1 glibc allocator in one page

`malloc` returns chunks; freed chunks go on free lists ("bins") for reuse. Order of reuse:

```
 tcache   per-thread, per size class (0x20..0x410), up to 7 chunks, LIFO   ← first choice (glibc ≥2.26)
 fastbins per size class, LIFO, single-linked
 unsorted a staging list for recently freed larger chunks
 small/large bins   size-segregated, double-linked
 top chunk / mmap   fresh memory
```

A chunk header holds its size (with flags in the low bits, including PREV_INUSE); a free chunk reuses its user area for list pointers. This metadata-in-band design is why heap overflows are so powerful: overflowing one chunk corrupts the next chunk's header or free-list pointers.

### 7.2 Use-after-free (lab 04.3)

**Bug:** free an object, keep the pointer, use it. **Primitive:** the freed chunk is reused by the next same-size `malloc`, so the attacker's data backs the stale object. **Target:** a function pointer / vtable in the object.

```c
free(s);                  // s dangles (not set to NULL)
... attacker: p = malloc(sizeof *s); p->greet = &win; ...
s->greet(s);              // calls win() through the reclaimed chunk
```

Deterministic via tcache LIFO: `free(C)` then `malloc(sizeof C)` returns `C`.

**Patch:** `free(s); s = NULL;` plus removing the callable pointer from the object (dispatch by an integer `kind`). Fix the dangling pointer *and* remove the target.

### 7.3 Other heap bug classes

| Bug | Mechanism | Primitive |
|---|---|---|
| **Heap overflow** | write past a chunk | corrupt next chunk's size/pointers → overlapping chunks, arbitrary write |
| **Double free** | free the same chunk twice | free list points to a live chunk → later allocate it twice; glibc tcache key detects simple cases |
| **tcache poisoning** | overwrite a freed chunk's `next` | `malloc` returns an arbitrary address (safe-linking mangles `next` since 2.32) |
| **House of *** techniques | abuse specific allocator invariants | arbitrary write/alloc (House of Spirit, Force, Einherjar, Orange…) |
| **Type confusion** | treat an object as the wrong type | fields reinterpreted; vtable control (huge in browsers) |

### 7.4 Integer bugs that become memory bugs

Integer issues are a leading *root cause* of overflows:

```c
int len = get_len();               // attacker sends negative or huge
char *p = malloc(len + 1);         // len+1 overflows to small / wraps; malloc too small
memcpy(p, src, len);               // but memcpy uses len as size_t → huge copy
```

- **Overflow/wrap:** `len + 1` wraps to 0; `count * size` overflows (use `calloc`/`reallocarray`, or check).
- **Signed/unsigned confusion:** a negative `int` length becomes a huge `size_t`.
- **Truncation:** assigning a 64-bit length to a 32-bit field.

Signed overflow is undefined behavior in C, so compilers may optimize away your "if (x + 1 < x)" check. Use `-fsanitize=integer`/UBSan, `__builtin_add_overflow`, and size types consistently.

---

## 8. Mitigations and how exploits bypass them

```
 bug ──▶ primitive ──▶ control target ──▶ execution
   │         │              │                 │
   │         │              │                 ├─ NX/DEP ....... blocks stack shellcode → ROP/ret2libc
   │         │              │                 ├─ CFI/CET ...... restricts indirect call/ret targets
   │         │              ├─ ASLR/PIE ...... randomizes addresses → need info leak
   │         │              ├─ RELRO ......... GOT read-only → pick another target
   │         │              └─ stack canary .. detects seq. return-addr overwrite → leak canary / go around
   │         └─ FORTIFY/bounds .. catch known-size overflows at compile/run time
   └─ memory-safe language / sanitizers / hardened allocator .. remove or detect the bug class
```

| Mitigation | What it does | How it's bypassed | Flag |
|---|---|---|---|
| **NX / DEP / W^X** | No writable+executable memory; stack/heap non-exec | Code reuse: ret2libc, ROP, JOP | default; `-z noexecstack` |
| **Stack canary** | Random value before saved rbp/rip, checked on return | Leak it (format string, overread) and rewrite it; overwrite a target *before* the canary (the lab's function pointer); overwrite past it without touching it via arbitrary write | `-fstack-protector-strong` |
| **ASLR** | Randomize stack/heap/mmap/lib base | Info leak of any address in a region; partial overwrite of low bytes; low-entropy on 32-bit; non-PIE binaries have a fixed base | kernel `randomize_va_space=2` |
| **PIE** | Randomize the executable's base too | Leak a code pointer | `-fPIE -pie` |
| **RELRO (full)** | GOT resolved at startup and made read-only | Target other writable pointers (function pointers, `__free_hook`—removed in 2.34, vtables) | `-Wl,-z,relro,-z,now` |
| **FORTIFY_SOURCE** | Compile/run-time bounds checks on known-size libc calls; blocks `%n` in writable formats | Bugs where sizes aren't known at compile time; non-libc copies | `-D_FORTIFY_SOURCE=2/3` |
| **CFI (Control-Flow Integrity)** | Indirect calls must target valid function signatures | Data-only attacks; allowed-but-wrong targets; bugs in coarse CFI | clang `-fsanitize=cfi`, Windows CFG |
| **Shadow stack / CET** | Hardware second copy of return addresses (`IBT` for indirect-branch targets) | Very strong against ROP; attackers shift to JOP/data-only; needs HW + OS + toolchain | Intel CET / `-fcf-protection` |
| **MTE (Memory Tagging)** | ARMv8.5 tags pointers and memory; mismatch faults, catching overflow and UAF probabilistically | 4-bit tags → ~1/16 chance to guess; sync vs async modes | ARM; Android adopting |
| **Hardened allocators** | Detect double-free, some overflow/UAF; randomize; guard pages | Not all bugs; performance budget | Scudo, hardened_malloc, GWP-ASan |
| **Pointer authentication (PAC)** | ARMv8.3 signs pointers (return addresses, function pointers) with a key | Signing gadgets; leaks of signed pointers | Apple arm64e |

The arms race is real: each mitigation raised the bar, and exploits adapted (NX → ROP; ASLR → info leaks; canaries → leaks and non-linear writes; RELRO → other targets; ROP → CFI/CET → data-only and JOP). This is the core argument for memory safety: you can't win a bug-by-bug race against an intelligent adversary on a language that makes the bugs easy.

---

## 9. Why memory-safe languages matter

~70% of serious vulnerabilities in large C/C++ codebases (Microsoft, Chrome, Android) are memory-safety bugs. Mitigations reduce exploitability but don't remove the bugs, and each has bypasses. Memory-safe languages remove whole classes:

- **Rust:** ownership and borrow checking prevent use-after-free, double-free and data races at compile time; bounds-checked indexing prevents overflows at runtime; `unsafe` blocks isolate the small amount of code that opts out (audit those).
- **Go, Java, C#, Swift, Python, JavaScript:** garbage collection removes UAF/double-free; bounds checking removes overflows (at some runtime cost).

Policy momentum: CISA/NSA "memory safe by design" guidance, the US ONCD report urging migration, Android's data showing new Rust code has dramatically fewer memory bugs, and Chrome/Microsoft adopting Rust for new components. For a security engineer the takeaways: prefer memory-safe languages for new code, especially parsers and anything touching untrusted input; isolate unavoidable C/C++ (sandboxing, fuzzing, sanitizers, hardened build flags); and when reviewing C/C++, treat every length, index, lifetime and format string as a potential bug.

> **In production:** the highest-leverage move for a large C/C++ codebase is usually (1) turn on all the build-time mitigations and `-Werror` for the dangerous warnings, (2) fuzz every untrusted-input parser with ASan in CI, and (3) rewrite the riskiest components (new ones first) in Rust behind a stable interface.

---

## 10. Finding these bugs

| Technique | Finds | Notes |
|---|---|---|
| **AddressSanitizer (ASan)** | overflows (stack/heap/global), UAF, double-free, leaks | compile-time instrumentation; ~2x slowdown; precise reports; use in tests/fuzzing, not prod |
| **MemorySanitizer** | use of uninitialized memory | needs instrumented deps |
| **UBSan** | integer overflow, bad shifts, misaligned access, more | `-fsanitize=undefined` |
| **Valgrind/memcheck** | UAF, overflow, leaks | no recompile; ~20x slowdown |
| **Fuzzing (libFuzzer, AFL++)** | reachable crashes on untrusted input | combine with ASan; the single best technique for parsers |
| **Static analysis** | some overflow/UAF/format patterns | clang-tidy, CodeQL, Coverity, Semgrep; false positives |
| **checksec / build audits** | missing mitigations in binaries | gate in CI |
| **Manual review** | logic, lengths, lifetimes, trust boundaries | irreplaceable for complex invariants |

A good C/C++ CI pipeline: build with hardening flags and `-Werror=format-security`, run unit tests under ASan+UBSan, continuously fuzz parsers with ASan, run CodeQL/Semgrep, and run `checksec` on release artifacts.

---

## Defense-in-depth summary

| Control | Layer | Stops what | Does NOT stop what |
|---|---|---|---|
| Bounds checks / safe APIs | Source | The overflow itself | UAF, logic bugs, bugs elsewhere |
| free-then-NULL, no heap function pointers | Source | Use-after-free control hijack | Other dangling refs; non-pointer corruption |
| Constant format strings | Source | Format-string read/write | Partially-controlled formats elsewhere |
| NX/DEP | Build/HW | Executing injected shellcode | Code reuse (ROP/ret2libc) |
| Stack canary | Build | Linear return-address overwrite | Function-pointer/GOT overwrite; non-linear writes; leaked canary |
| ASLR + PIE | OS/Build | Hardcoded-address exploits | Exploits with an info leak; partial overwrites |
| Full RELRO | Build | GOT overwrite | Other writable targets |
| FORTIFY_SOURCE | Build | Known-size overflow; `%n` in writable format | Unknown-size copies; non-libc code |
| CFI + CET/shadow stack | Build/HW | ROP and invalid indirect calls | Data-only attacks; allowed-target confusion |
| MTE / PAC | HW | Most overflow/UAF (probabilistic) | Guessed tags; leaked signed pointers |
| Hardened allocator / GWP-ASan | Runtime | Double-free, some UAF/overflow | All bugs; low sampling misses rare paths |
| ASan + fuzzing in CI | Testing | Reachable memory bugs before release | Unreachable-in-fuzzing paths |
| Memory-safe language | Design | Entire bug classes | `unsafe`/FFI; logic bugs; resource exhaustion |
| Sandboxing (seccomp, process isolation) | Architecture | Turning a code-exec bug into full compromise | The code-exec within the sandbox |

---

## Common mistakes engineers make

1. **Trusting a length field** from input and using it as a copy size without bounds-checking.
2. **Off-by-one** (`<=` vs `<`, forgetting the NUL terminator), which overwrites one adjacent byte (often enough: a NUL into a size field, a saved rbp byte).
3. **`strcpy`/`strcat`/`sprintf`/`gets`** instead of bounded forms, and misusing `strncpy` (it may not NUL-terminate).
4. **Using a pointer after `free`** or after the object's owner has freed it; **double-free** on error paths.
5. **`printf(user)`**, `syslog(user)`, logging frameworks fed untrusted templates.
6. **Integer overflow in size math** (`n * size`, `len + 1`), and signed/unsigned confusion.
7. **Assuming mitigations make bugs safe.** "ASLR is on" is not a fix; it's a speed bump.
8. **Shipping binaries without mitigations** (no canary, no PIE, exec stack) because a flag got dropped.
9. **Not fuzzing parsers** of untrusted formats (the single highest-value testing you can do).
10. **Reinventing memory management** in C when a memory-safe language or a well-reviewed library would do.
11. **Ignoring compiler warnings**, especially `-Wformat-security`, `-Warray-bounds`, `-Wstringop-overflow`.
12. **`unsafe` Rust / FFI without the same scrutiny** you'd give C; the safety guarantees stop at the boundary.

---

## Labs

| Lab | What you do | Difficulty | Time |
|---|---|---|---|
| [04.1 Stack overflow → function pointer](labs/stack-overflow/LAB.md) | Overwrite an adjacent function pointer to reach `win()`; patch with bounds check + mitigations | Medium | 2-3 h |
| [04.2 Format-string leak](labs/format-string/LAB.md) | Leak a secret via `printf(user)`; patch to constant format | Medium | 1-2 h |
| [04.3 Use-after-free → tcache reuse](labs/use-after-free/LAB.md) | Reclaim a freed object and hijack its call to `win()`; patch (free-then-NULL, no heap fn-ptr) | Medium-Hard | 2-3 h |

All exploits are deterministic in this container (`-no-pie` and/or `setarch -R`). Run all checks: `make test-labs M=04`.

---

## Interview questions

<details>
<summary><b>1. Walk me through what happens to the stack during a function call on x86-64.</b></summary>

Caller puts the first six integer/pointer args in rdi,rsi,rdx,rcx,r8,r9 (further args pushed right-to-left), then `call` pushes the return address and jumps. The callee pushes rbp, sets rbp=rsp, subtracts from rsp for locals (and possibly a stack canary just below the saved rbp). On return it restores rsp/rbp (`leave`) and `ret` pops the return address into rip. A buffer overflow in a local can overwrite, in order of address, other locals, the canary, saved rbp, and the return address.
</details>

<details>
<summary><b>2. Why doesn't a stack buffer overflow just let you run shellcode on the stack anymore?</b></summary>

NX/DEP marks the stack non-executable, so jumping to shellcode there faults. Attackers use code reuse instead: ret2libc (return into `system` with rdi pointing at "/bin/sh") or ROP (chain gadgets ending in `ret` to perform arbitrary operations, e.g. call `mprotect` to make a region executable, then run shellcode). Shellcode still works where W^X isn't enforced, like JIT pages.
</details>

<details>
<summary><b>3. Explain ASLR and how exploits defeat it.</b></summary>

ASLR randomizes the base addresses of the stack, heap, mmap/libraries, and (with PIE) the executable, each run. Offsets within a region stay fixed, so leaking one address (via a format string, an out-of-bounds read, an uninitialized-memory disclosure) reveals the whole region, defeating it. Other bypasses: partial overwrites of the low bytes (which aren't randomized within a page), low entropy on 32-bit, brute force where the process respawns, and non-PIE executables whose base is fixed.
</details>

<details>
<summary><b>4. What is a stack canary and what are its limits?</b></summary>

A random value placed between the local variables and the saved frame pointer/return address at function entry and checked before return; a linear overflow that reaches the return address also corrupts the canary, and the mismatch aborts via `__stack_chk_fail`. Limits: it doesn't protect data below it (adjacent function pointers, as in lab 04.1), it's bypassed if leaked (then rewritten with the same value), and it doesn't stop targeted/arbitrary writes that skip over it. The per-process canary has a NUL byte to thwart string-based leaks.
</details>

<details>
<summary><b>5. Explain a use-after-free and how it becomes code execution.</b></summary>

A pointer is used after the object it referenced was freed. If an attacker can allocate an object of the same size in between, the allocator (glibc tcache, LIFO per size class) hands back the freed chunk, so attacker-controlled bytes now back the stale object. When the program dereferences a function pointer or vtable in that object, it calls attacker-chosen code. Fixes: null the pointer after free, use smart pointers/ownership, avoid raw function pointers in heap objects, and prefer memory-safe languages or hardened allocators.
</details>

<details>
<summary><b>6. How does a format-string bug give both read and write primitives?</b></summary>

`printf(user)` interprets user input as the format. `%p`/`%x` and positional `%n$p` read successive argument slots (registers then stack, where the user's buffer lives); combined with `%s` on a pointer the attacker placed on the stack, that's an arbitrary read. `%n` writes the number of characters printed so far to the pointer in the current slot; with width specifiers and positional `%n`, that's an arbitrary write (commonly split into `%hn` halves). Fix: never pass untrusted data as the format; `_FORTIFY_SOURCE` blocks `%n` in writable formats.
</details>

<details>
<summary><b>7. What is ROP and what stops it?</b></summary>

Return-Oriented Programming chains short instruction sequences ("gadgets") ending in `ret`, already present in the binary/libc, to perform arbitrary computation without injecting code, defeating NX. It's stopped or hindered by CFI (restricting indirect-call/return targets), hardware shadow stacks / Intel CET (a protected copy of return addresses that must match), and ASLR without a leak (you can't locate gadgets). Attackers then shift to JOP/COP or data-only attacks.
</details>

<details>
<summary><b>8. How do integer bugs lead to memory corruption?</b></summary>

A size computed from attacker input can wrap (`n*size` overflow, `len+1` wrapping to 0), be negative then reinterpreted as a huge `size_t`, or be truncated into a smaller field. The allocation ends up too small or the copy too large, producing a heap overflow. Signed overflow is undefined behavior, so hand-written checks may be optimized out. Use `calloc`/`reallocarray`, `__builtin_*_overflow`, consistent `size_t`, and UBSan.
</details>

<details>
<summary><b>9. What's the difference between CFI, shadow stacks, and MTE?</b></summary>

CFI (software, e.g. clang) checks that indirect calls go to functions of a valid type, constraining forward-edge control flow. Shadow stacks / Intel CET protect the backward edge: a hardware second copy of return addresses that must match on `ret`, killing ROP; CET's IBT also constrains indirect branches. MTE (ARM memory tagging) is orthogonal: it tags pointers and memory regions and faults on mismatch, catching spatial (overflow) and temporal (UAF) bugs probabilistically regardless of control flow. They compose.
</details>

<details>
<summary><b>10. Your team maintains a 2M-line C++ service. What's your memory-safety strategy?</b></summary>

Turn on all build mitigations (canary, PIE, full RELRO, FORTIFY, `-fcf-protection`, CFI where feasible) and `-Werror` for the dangerous warnings; run the test suite under ASan+UBSan and continuously fuzz every untrusted-input parser with ASan in CI; add CodeQL/Semgrep; adopt a hardened allocator and GWP-ASan in production for field detection; and incrementally rewrite the highest-risk components (new code and parsers first) in Rust behind stable interfaces, measuring the bug rate. Sandbox the parsers so a residual bug isn't full compromise.
</details>

<details>
<summary><b>11. Why is `strncpy` not a safe drop-in for `strcpy`?</b></summary>

`strncpy(dst, src, n)` copies at most n bytes but does *not* NUL-terminate if `src` is at least n bytes long, leaving `dst` unterminated and causing later overreads. It also zero-pads the whole buffer (a performance cost). Prefer `snprintf`, `strlcpy`/`strlcpy`-like helpers, or explicit length handling, and always ensure termination.
</details>

<details>
<summary><b>12. What is W^X and where is it violated legitimately?</b></summary>

Write-xor-execute: no memory page is both writable and executable, so attackers can't write code and then run it. It's enforced for normal code/data. Legitimate violations: JIT compilers (JavaScript engines, the JVM, LuaJIT) that generate code at runtime; they mitigate with techniques like writing to a separate mapping then flipping to executable, W^X JIT hardening, and PaX/MPROTECT policies. Those writable-then-executable windows are prime exploit targets.
</details>

<details>
<summary><b>13. How does the glibc tcache work and why does it matter for exploitation?</b></summary>

Since glibc 2.26 each thread has a tcache: per-size-class single-linked LIFO bins holding up to 7 freed chunks. `free` pushes to the matching bin; `malloc` pops from it first. For exploitation this makes reuse deterministic (free then same-size malloc returns the same chunk, enabling reliable UAF reclaim) and introduces tcache poisoning (overwriting a freed chunk's `next` to make malloc return an arbitrary address). Hardening added a per-bin key (detects simple double-frees) and safe-linking (mangles `next` with the chunk's address since 2.32).
</details>

<details>
<summary><b>14. You found a one-byte NUL overflow past a heap buffer. Is it exploitable?</b></summary>

Possibly, very. A single NUL into the adjacent chunk's size field (the "off-by-one NULL byte"/"poison null byte") can shrink/merge chunks and create overlapping allocations, leading to a controlled write ("House of Einherjar"-style). Exploitability depends on heap layout, allocator version (safe-linking, size sanity checks), and whether you can groom allocations. Never dismiss a small overflow; reason about what the clobbered byte controls.
</details>

<details>
<summary><b>15. Why are memory-safety mitigations described as an "arms race," and what's the way out?</b></summary>

Each mitigation blocked one link in the exploit chain and attackers added a step to restore it: NX led to ROP, ASLR led to info leaks, canaries led to canary leaks and targeted writes, RELRO led to other writable targets, ROP led to CFI/CET which led to data-only and JOP attacks. The defender must stop every path; the attacker needs one. The structural way out is memory safety (Rust and GC'd languages) that removes the bug classes, plus sandboxing so residual bugs don't mean full compromise.
</details>

---

## Further reading

- Aleph One, ["Smashing the Stack for Fun and Profit"](http://phrack.org/issues/49/14.html), Phrack 49 (1996) — the classic; now historical because of mitigations.
- "The Shellcoder's Handbook" (Anley, Heasman, Lindner, Richarte); "Hacking: The Art of Exploitation" (Erickson).
- Shacham, ["The Geometry of Innocent Flesh on the Bone: Return-into-libc without Function Calls (ROP)"](https://hovav.net/ucsd/papers/s07.html) (CCS 2007).
- scwuaptx / how2heap: <https://github.com/shellphish/how2heap> (glibc heap techniques, runnable).
- Szekeres, Payer, Wei, Song, ["SoK: Eternal War in Memory"](https://oakland10.cs.virginia.edu/) (IEEE S&P 2013) — the mitigation landscape.
- Intel CET, ARM MTE and PAC whitepapers; LLVM CFI docs; `_FORTIFY_SOURCE` glibc docs.
- pwn.college, Nightmare, ROP Emporium, pwnable.kr/tw — exercises; pwntools docs.
- Microsoft (~70% memory-safety CVEs) and Google Project Zero writeups; CISA/NSA/ONCD memory-safety guidance; the Android "memory safe languages" blog posts.
- *The Rust Programming Language* (ownership and borrowing chapters).

---

## Ethics & legal note

Exploit development is legal only against software you own or are explicitly authorized to test. Every target in this module is a small program in this repository, running on your machine, that deliberately prints its own secret addresses so the exercises are deterministic and need no real attack skills to reproduce. Do not point these techniques at other people's software, services or devices without written authorization; doing so is a crime in essentially every jurisdiction (CFAA and equivalents), regardless of intent. Practice on CTFs (pwnable.tw, pwn.college), deliberately vulnerable targets, and bug-bounty programs whose scope permits it. When you find a memory-corruption bug in real software, report it responsibly to the vendor and give them time to fix it before any disclosure.
