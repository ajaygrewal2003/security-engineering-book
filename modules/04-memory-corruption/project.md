# Project 04 — Harness a Real C Parser: Fuzz It, Break It, Fix It, Prove It

## Problem statement

Memory-corruption theory sticks only when you find a real bug. Take a small, real-world C/C++ library that parses an untrusted format (an image, font, archive, config, or network protocol), build a fuzzing harness with sanitizers, triage what you find, write a minimal exploit or a crash PoC, fix it, and prove the fix. Then wrap the parser in defense in depth so that a *future* bug is survivable.

## Requirements

### Must have
1. **Target selection:** a small C/C++ parser you can build, ideally one with known historical CVEs you can study (e.g. a TLV/protocol parser, a BMP/GIF/TGA decoder, a `.ini`/`.toml` parser, a compression routine). You may also use an intentionally vulnerable target (e.g. one of this module's labs scaled up) if you can't get a real one building.
2. **Fuzz harness:** a `LLVMFuzzerTestOneInput` entry point built with libFuzzer or AFL++, compiled with `-fsanitize=address,undefined`. A seed corpus of valid inputs and a dictionary.
3. **Triage:** for each unique crash, the sanitizer report, the faulting input (minimized with the fuzzer's minimizer), the root cause (overflow/UAF/integer/etc.), and the primitive it yields.
4. **PoC or exploit:** at least a reliable crash PoC; ideally, for one bug, a control-flow demonstration (reach a `win`-style function or show `rip` control) in a `-no-pie`/ASLR-off build, exactly as the labs do, with a clear explanation of what a real exploit would add (leak, ROP) on a hardened build.
5. **Fix + proof:** a source patch, plus the fuzzer running clean on the previously-crashing corpus, and a regression test with the minimized input.
6. **Build hardening report:** `checksec` before/after; enable canary, PIE, full RELRO, FORTIFY, `-fcf-protection`; document any that break the build and why.

### Should have
7. **Defense in depth around the parser:** run it in a seccomp-sandboxed child process (allow only the syscalls it needs; see Module 03), so a code-exec bug can't do I/O. Demonstrate the sandbox killing an attempted `execve`.
8. **Coverage:** report line/edge coverage of the corpus; show how a dictionary or structure-aware fuzzing improved it.
9. **CI integration:** the harness runs for a bounded time on each PR (OSS-Fuzz style), failing on new crashes.

### Nice to have
10. Rewrite the vulnerable function in **Rust** (or safe C++ with `std::span`/bounds-checked types) and show the class of bug is gone; benchmark the overhead.
11. Compare ASan vs Valgrind vs MTE (if you have ARM hardware) on the same bug.

## Architecture sketch

```
   seed corpus ─┐
   dictionary ──┼─▶ libFuzzer/AFL++ (+ASan/UBSan) ──▶ crashes ──▶ minimize ──▶ triage
   target lib ──┘                                                        │
                                                                          ├─▶ PoC / exploit
                                                                          ├─▶ source fix ──▶ re-fuzz clean
                                                                          └─▶ regression test
   production use: parser in a seccomp-sandboxed worker process (no ambient privilege)
```

## Milestones

| # | Milestone | Done when |
|---|---|---|
| 1 | Target builds; fuzz harness compiles with ASan/UBSan | `./fuzzer corpus/` runs |
| 2 | First crash, minimized, root-caused | A one-paragraph writeup + minimized input |
| 3 | Reliable crash PoC (and/or rip control in a soft build) | PoC reproduces every time |
| 4 | Source fix + clean re-fuzz + regression test | Fuzzer survives 10 min on the old corpus |
| 5 | Build-hardening before/after + sandbox wrapper | `checksec` diff; sandbox blocks execve |
| 6 | (stretch) Rust/safe-C++ rewrite + benchmark | Same input, no crash, measured overhead |

## What a great version looks like

- A clear bug story: input → sanitizer report → root cause → primitive → fix → proof.
- The harness is reusable and documented; someone else can run it in one command.
- You articulate what each mitigation would and wouldn't stop for *your specific bug*.
- The sandbox demonstrably neutralizes a code-exec PoC (it can crash, but it can't spawn a shell or read files).
- Honest scope: if you only got a crash (not full control), you say exactly what a real exploit would need on a modern build.

## How to talk about it in an interview

- "I fuzzed a real parser, found a <bug class>, root-caused it from the ASan trace, fixed it, and proved the fix by re-fuzzing. Then I sandboxed the parser so the next bug isn't game over."
- Explain one mitigation deeply using your bug: why the canary did/didn't help, why you needed `-no-pie` for the PoC and what a leak would replace it with on a PIE build.
- Discuss the "eternal war in memory" framing and where memory-safe languages fit.
- Show the CI gate: continuous fuzzing is how modern teams keep C/C++ honest.
