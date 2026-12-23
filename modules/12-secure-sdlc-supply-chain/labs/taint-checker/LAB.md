# Lab 12.1 — Build a taint checker with Python's `ast`

**Difficulty:** ★★★☆☆ · **Time:** 2–3 hours · **Deps:** Python 3.10+ stdlib (Semgrep optional)

## Goal
Build a small static analyzer that finds injection bugs the way SAST engines do: parse the code into a syntax tree, mark **sources** of attacker data, follow the data through assignments and string building, and report when it reaches a **sink** without passing a **sanitizer**.

- `vulnerable/app.py` has five planted bugs: three SQL injections (concatenation, f-string, `%`), one `os.system` and one `subprocess.run(..., shell=True)`. It also has one safe query that you must *not* flag.
- `patched/app.py` fixes all five with the standard fixes: bound parameters, `int()`, an allowlist dict for `ORDER BY`, and argv lists without a shell.
- Here the "exploit" is the analyzer: it must report the five bugs in `vulnerable/` and **zero** findings in `patched/`. A tool that flags everything is as useless as one that flags nothing, and `patched/` still calls `execute` and `subprocess.run`.

```
 lab layout
 ├── vulnerable/app.py, webstub.py   sample app (webstub fakes flask.request with the stdlib)
 ├── patched/app.py, webstub.py
 ├── exploit/taint_check.py          the analyzer (reference implementation, ~300 lines)
 ├── exploit/selftest.py             13 semantics cases: sanitizers, aliases, strong updates, loops
 ├── exploit/exploit.py              runs the analyzer, prints EXPLOIT SUCCEEDED / FAILED
 ├── exploit/confirm_sqli.py         dynamic proof: the flagged SQL sinks really leak the admin hash
 ├── rules/*.yaml + *.py             equivalent Semgrep rules with annotated test fixtures
 └── test.sh
```

## Setup
```bash
cd modules/12-secure-sdlc-supply-chain/labs/taint-checker
python3 -c "import ast; print(ast.dump(ast.parse('db.execute(\"SELECT \" + q)'), indent=2))"
bash test.sh
```

## Steps
1. **Look at the tree.** Dump the AST for `sql = "..." + term + "..."` and for `db.execute(sql, (x,))`. Find the `BinOp`, the `Call`, its `func` (an `Attribute`) and `args[0]`. Every rule you write matches shapes like these.
2. **Write the spec before the code.** For this app, list the sources, sinks and sanitizers. Decide the hard question: why is `db.execute(sql, (term,))` safe when `term` is tainted? (Answer: only `args[0]` is a sink.)
3. **Write `taint(expr, env) -> bool`.** `env` is the set of tainted variable names. A `Name` is tainted if it is in `env`; a `BinOp`, `JoinedStr` (f-string) or container is tainted if any child is; a call to a source is tainted; a call to a sanitizer is clean.
4. **Walk statements in order.** On `x = <expr>`, add `x` to `env` if the expression is tainted. On every `Call`, check whether it is a sink with a tainted first argument.
5. **Run it on both files** without looking at `exploit/taint_check.py`. Get five findings and zero findings.
6. **Run `exploit/selftest.py` against your version** (change the import). Each failing case is a real-world false positive or false negative. Fix the ones you care about.
7. **Confirm one finding dynamically:** `python3 exploit/confirm_sqli.py vulnerable`. A SAST finding is a hypothesis until a payload proves it.
8. **Optional:** install Semgrep (`pip install semgrep`) and run `semgrep --config rules/ vulnerable/ patched/` and `semgrep --test rules/`. Compare its output with yours: it should be the same five lines (plus one structural `shell=True` warning).

## Hints
<details><summary>Hint 1: resolving names</summary>

`from flask import request` and `import subprocess as sp` mean the code says `request.args.get` or `sp.run`, but your rules talk about `flask.request.args.get` and `subprocess.run`. Build an alias table from the module's `Import`/`ImportFrom` nodes and rewrite the first component of every dotted name before you match it.
</details>

<details><summary>Hint 2: what makes the ORDER BY fix "clean"?</summary>

`SORT_COLUMNS.get(col, "id")` returns a value *from a dict literal whose values are all constants*. Whatever the attacker sends, the result is one of your strings. Model it as a sanitizer: a `.get()` call or subscript on a module-level name that was assigned a dict of constants. Real engines let you declare custom sanitizers like this because every codebase has its own validation helpers.
</details>

<details><summary>Hint 3: reassignment</summary>

`x = input(); x = "constant"; execute(x)` is safe, so a clean assignment should *remove* `x` from `env` (a "strong update"). But if the clean assignment happens inside an `if`, the other path still carries taint, so inside branches only ever add taint. This is the simplest sound approximation of a control-flow merge.
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**
<details><summary>Reference implementation walk-through</summary>

`exploit/taint_check.py`:

```python
def taint(self, node, env):              # returns a trace (list of steps) or None
    if isinstance(node, ast.Name):      return env.get(node.id)
    if isinstance(node, ast.Constant):  return None
    if isinstance(node, (ast.Attribute, ast.Subscript)):
        if qualify(dotted(node)).startswith(SOURCE_PREFIXES): return [f"source {unparse(node)}"]
        ...
    if isinstance(node, ast.Call):      return self.taint_call(node, env)   # sources, sanitizers, propagation
    if isinstance(node, ast.Compare):   return None                          # bools carry no payload
    for child in ast.iter_child_nodes(node): ...                              # BinOp, f-strings, containers

def check_sink(self, node, env):
    if node.func.attr in {"execute", "executemany", "executescript"}: kind = "SQLI"
    elif q in {"os.system", "os.popen", ...}:                         kind = "CMDI"
    elif q in {"subprocess.run", ...} and shell=True literal:         kind = "CMDI"
    if kind and self.taint(node.args[0], env): report(...)
```

Output on `vulnerable/app.py` (abridged):
```
vulnerable/app.py:32:12: [SQLI] tainted data reaches db.execute() argument 1 (the SQL text)
      line 30: source request.args.get('q', '')
      line 30: term = ...
      line 31: sql = ...
      line 32: sink db.execute(sql)
...
vulnerable/app.py:57:5: [CMDI] tainted data reaches subprocess.run(..., shell=True)
5 finding(s)
```
The trace is what makes a finding actionable: a reviewer can check each step instead of re-deriving the flow.
</details>

## Why the patch works (and why the analyzer agrees)
- **Bound parameters**: the SQL text (`args[0]`) is a constant, and the tainted value travels in `args[1]`, which the driver hands to SQLite's `sqlite3_bind_text`. It never reaches the SQL tokenizer (Module 07). The analyzer only treats `args[0]` as a sink, which matches the real semantics.
- **`int()`** makes the value an integer, so it can't carry SQL syntax. A cast is a sanitizer for SQL, **but not** for, say, a path or a business-logic check (a negative ID is still an integer).
- **Allowlist dict** for identifiers that can't be parameterized.
- **argv list without a shell**: `execve` passes the value as one opaque argument. The analyzer has no sink for `subprocess.run([...])` without `shell=True`. That is correct for command injection, but **not** for argument injection (`--` and validation handle that), which this analyzer does not model.

## Detection idea
- Run the analyzer (or the Semgrep rules) in CI on **changed files only**, as a PR comment, with the trace. Block on high-confidence rules (taint into `execute`), and only warn on structural rules (`shell=True` anywhere).
- Track the false-positive rate per rule. A rule that engineers learn to ignore is worse than no rule. Add sanitizers (your company's validation helpers) to the model instead of suppressing findings one by one.
- Pair SAST with runtime signals: DB error-rate spikes, `sqlite_master`/`information_schema` in query logs, web processes spawning `/bin/sh` (Module 07 detections).

## Stretch goals
1. **Interprocedural taint:** compute a summary per function ("parameter 2 flows to a sink", "returns tainted data") and apply summaries at call sites. Make `def run_query(db, term): db.execute("..." + term)` + `run_query(db, request.args["q"])` a finding.
2. **Path sensitivity for guards:** recognise `if x not in ALLOWED: return` as a sanitizer for the rest of the function.
3. **SARIF output** (`--sarif`), so GitHub code scanning can show your findings inline on PRs.
4. **Second-order sources:** treat `cursor.fetchone()` results as tainted and find the second-order SQLi pattern from Module 07.
5. Write a Semgrep rule for Module 06's reflected-CORS bug: `Access-Control-Allow-Origin` set from `request.headers["Origin"]`.
