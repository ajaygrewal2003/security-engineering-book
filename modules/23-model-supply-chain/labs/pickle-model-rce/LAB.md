# Lab 23.1: Malicious pickle "models": RCE on load, scanner evasion, and a safe format

**Difficulty:** Intermediate · **Time:** 90 min · **Files:** `vulnerable/loader.py`, `patched/loader.py`

## Goal
Downloading a model and calling `load()` can be equivalent to `curl | bash`. You will:

1. Build a model file that runs code when loaded (`__reduce__` → `os.system`).
2. Watch a **denylist** scanner (like early picklescan/ModelScan rules) catch it, then evade it
   with a callable that isn't on the list: `timeit.timeit(stmt, setup)` **executes** `setup`.
3. Patch with (a) a minimal **safetensors-like format** (JSON header + raw bytes, nothing to
   execute) with strict bounds checks, and (b) an **allowlist** scanner plus a restricted
   `Unpickler.find_class` for legacy pickles.

## How pickle executes code
```
 \x80\x04                    PROTO 4
 \x8c\x06 timeit  \x94       SHORT_BINUNICODE 'timeit'   MEMOIZE
 \x8c\x06 timeit  \x94       SHORT_BINUNICODE 'timeit'   MEMOIZE
 \x93                        STACK_GLOBAL   -> push timeit.timeit (imports the module!)
 ( 'pass' '<CODE>' <time.perf_counter> 1 )  TUPLE
 R                           REDUCE         -> timeit.timeit('pass', '<CODE>', perf_counter, 1)
```
Dump any pickle with `python3 -m pickletools file.pkl` and you'll see this program.
`STACK_GLOBAL` takes its operands from the stack, and they're often fetched from the
**memo** (`BINGET`), so a scanner that only looks at `GLOBAL` opcodes or adjacent strings
misses them. That has been the basis of several real picklescan bypasses.

## Steps
1. `python3 exploit/exploit.py vulnerable`. P1 is blocked, P2 runs.
2. Run `python3 -m pickletools` on the P2 file (print the path in the exploit, or rebuild it).
3. Try to "fix" the denylist by adding `timeit.timeit`. Then list five more stdlib callables
   that would work (hints: `pydoc.pipepager`, `bdb.Bdb.run`, `cProfile.run`,
   `code.InteractiveInterpreter.runsource`, `pickle.loads` of a nested blob, `operator.attrgetter`
   chains). You can't win this way.
4. Implement `patched/loader.py`: `save_safe`/`load_safe`, an allowlist scan, and
   `RestrictedUnpickler`.
5. Make the safe loader reject P3 (offsets past EOF) with a `ValueError`. `bash test.sh`.

<details><summary>Hint: what must load_safe validate?</summary>

Header length ≤ cap and ≤ file size; header is valid UTF-8 JSON object; dtype in allowlist;
shape is non-negative ints; `0 ≤ start ≤ end ≤ len(buffer)`; `end - start == prod(shape) *
itemsize`; spans don't overlap. The real safetensors also forbids gaps and has a full test
suite plus an external audit (Trail of Bits, 2023).
</details>

<details><summary>Solution</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

See `patched/loader.py`. The key control is
```python
class RestrictedUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        if (module, name) not in ALLOWED_GLOBALS:
            raise pickle.UnpicklingError(...)
        return super().find_class(module, name)
```
This is exactly the mechanism behind `torch.load(weights_only=True)` (default since
PyTorch 2.6).
</details>

## Why the patch works
A safetensors-style file is data: the loader's only operations are parsing and copying bytes, so
there's no instruction an attacker can smuggle. For pickles you can't avoid, `find_class` runs
for **every** import the pickle performs, at load time. Anything off the allowlist fails
before it can be called, however it was encoded (memo, protocol tricks), because the check
sits at the point of use, not on a static view of the bytes.

**Not covered:** allowlisted callables that are themselves dangerous (keep the list tiny),
format parsers with memory-safety bugs (GGUF parsers in llama.cpp have had several heap overflows
from crafted headers), **architecture code** shipped with the model (`trust_remote_code=True` in
Hugging Face runs the repo's Python), Keras `Lambda` layers (use `safe_mode=True`), and
backdoored *weights* (Lab 23.2). A safe format proves the file can't run code. It doesn't
prove the model behaves.

## Detection idea
Scan every artifact at ingestion (pre-commit, registry upload, CI) with an allowlist scanner
(ModelScan, picklescan, Hugging Face's scanner, Protect AI Guardian) and alert on *any*
non-allowlisted global. At runtime, EDR rules for Python processes spawning shells right after
reading `*.pt|*.pkl|*.bin|*.joblib` are cheap and high-signal.

## Running against a real model
No LLM is involved. To see the real thing: `pip install torch` and compare
`torch.load(p, weights_only=False)` (runs P2) with the default `weights_only=True`, which
refuses. Then install `picklescan` and run it on both payloads. Check the current release
notes for which bypasses are patched.

## Stretch goals
- Add `bfloat16`/`F16` support and a `__metadata__` size cap.
- Write a converter: legacy pickle → (restricted load) → safe format, as an ingestion step.
- Implement a minimal GGUF header parser with fuzzing (`atheris`) and see what breaks.
