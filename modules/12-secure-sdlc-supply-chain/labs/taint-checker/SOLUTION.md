# Solution — Lab 12.1 Build a taint checker with Python's `ast`

> **Spoiler warning.** This walks through the whole reference analyzer. Try the hints in [LAB.md](LAB.md) first, and ideally write your own `taint()` before reading Section 4.
>
> **Time to follow along:** 60–90 minutes. **Where to run it:** any shell with Python 3.10+ (outputs below were captured with Python 3.13). Semgrep is optional and was not installed for these captures. All commands run from the lab directory:
> `cd modules/12-secure-sdlc-supply-chain/labs/taint-checker`

---

## 1. The bug in one paragraph

`vulnerable/app.py` builds SQL and shell commands by gluing attacker input into strings. Line 31 concatenates `request.args.get("q")` into a `LIKE` clause, line 37 puts `request.args["id"]` into an f-string, line 42 `%`-formats the `sort` parameter into `ORDER BY`; all three reach `execute()` (lines 32, 37, 44). Line 51 passes `"ping -c 1 " + target` to `os.system`, and line 57 runs a `.format()`-built string through `subprocess.run(..., shell=True)`. In every case the attacker's characters become part of a language (SQL or `/bin/sh`) that the sink will *parse*, so quotes, `UNION`, `;` and `$( )` become syntax. The lab's job is not to find these by eye but to build a tool that finds them mechanically, without flagging the safe code in `patched/app.py` that still calls `execute` and `subprocess.run`.

## 2. Background you need

- **AST.** Python's `ast.parse` turns source into a tree. `"a" + q` is a `BinOp`, `f"...{x}"` is a `JoinedStr`, `db.execute(sql)` is a `Call` whose `func` is an `Attribute(value=Name('db'), attr='execute')` and whose `args[0]` is the SQL text.
- **Taint analysis** has four parts:
  - **sources** — where attacker data enters (`request.args`, `input()`, `sys.argv`);
  - **propagation** — how it spreads (assignment, string building, method calls);
  - **sanitizers** — operations whose result is safe (`int()`, an allowlist lookup);
  - **sinks** — dangerous operations (`execute(<sql text>)`, `os.system`, `shell=True`).
  A finding is a path source → … → sink that doesn't pass through a sanitizer.
- **Why parameters are safe.** In `db.execute("... WHERE a = ?", (term,))`, the SQL text is constant; `term` goes to `sqlite3_bind_text` and never reaches the SQL tokenizer. So only `args[0]` is a sink.
- **Soundness trade-offs.** Real engines are approximations. This one is intraprocedural (doesn't follow function calls), path-insensitive (doesn't understand `if x in ALLOWED`), and conservative in branches.

Module README: [§4.1 From text to a tree](../../README.md#41-from-text-to-a-tree), [§4.2 Dataflow and taint tracking](../../README.md#42-dataflow-and-taint-tracking), [§4.4 Writing Semgrep rules](../../README.md#44-writing-semgrep-rules). Injection itself: Module 07.

## 3. Step-by-step walkthrough

### Step 1 — Look at the tree

```bash
python3 -c "import ast; print(ast.dump(ast.parse('db.execute(\"SELECT \" + q)'), indent=2))"
```

```
Module(
  body=[
    Expr(
      value=Call(
        func=Attribute(
          value=Name(id='db', ctx=Load()),
          attr='execute',
          ctx=Load()),
        args=[
          BinOp(
            left=Constant(value='SELECT '),
            op=Add(),
            right=Name(id='q', ctx=Load()))]))])
```

```bash
python3 -c "import ast; print(ast.dump(ast.parse('db.execute(sql, (x,))').body[0].value, indent=2))"
```

```
Call(
  func=Attribute(
    value=Name(id='db', ctx=Load()),
    attr='execute',
    ctx=Load()),
  args=[
    Name(id='sql', ctx=Load()),
    Tuple(
      elts=[
        Name(id='x', ctx=Load())],
      ctx=Load())])
```

**What it means.** A sink rule is "a `Call` whose `func` is an `Attribute` with `attr == 'execute'`; check whether `args[0]` is tainted". In the first tree, `args[0]` is a `BinOp` containing `Name('q')` — tainted if `q` is. In the second, `args[0]` is `Name('sql')`, and `x` lives in `args[1]`, which we deliberately don't check.

```
 Call ─┬─ func: Attribute(db . execute)    ← "is this a sink?"
       ├─ args[0]: BinOp(+)               ← SINK ARGUMENT: is any leaf tainted?
       │     ├─ Constant 'SELECT '          (no)
       │     └─ Name q                      (look q up in env)
       └─ args[1]: Tuple(x)               ← bound parameters: NOT a sink
```

### Step 2 — Write the spec for this app

| Kind | In this app |
|---|---|
| Sources | `request.args[...]`, `request.args.get(...)` (via `from webstub import request`), `input(...)` |
| Propagation | `=`, `+`, f-strings, `%`, `.format()`, `.strip()` on a tainted string |
| Sanitizers | `int(...)`, `SORT_COLUMNS.get(...)` (module-level dict of constants) |
| Sinks | `.execute(args[0])`, `os.system(...)`, `subprocess.run(..., shell=True)` |

The "safe query" at line 26 (`db.execute("SELECT count(*) FROM products")`) has a `Constant` as `args[0]`, so it is never tainted.

### Step 3 — Run the reference analyzer on the vulnerable app

```bash
python3 exploit/taint_check.py vulnerable/app.py; echo "rc=$?"
```

```
vulnerable/app.py:32:12: [SQLI] tainted data reaches db.execute() argument 1 (the SQL text)
      line 30: source request.args.get('q', '')
      line 30: term = ...
      line 31: sql = ...
      line 32: sink db.execute(sql)
vulnerable/app.py:37:12: [SQLI] tainted data reaches db.execute() argument 1 (the SQL text)
      line 36: source request.args['id']
      line 36: uid = ...
      line 37: sink db.execute(f'SELECT id, username FROM users WHERE id = {uid}')
vulnerable/app.py:44:5: [SQLI] tainted data reaches cur.execute() argument 1 (the SQL text)
      line 41: source request.args.get('sort', 'id')
      line 41: col = ...
      line 42: query = ...
      line 44: sink cur.execute(query)
vulnerable/app.py:51:5: [CMDI] tainted data reaches os.system() (runs /bin/sh -c)
      line 49: source request.args.get('host')
      line 49: host = ...
      line 50: target = ...
      line 51: sink os.system('ping -c 1 ' + target)
vulnerable/app.py:57:5: [CMDI] tainted data reaches subprocess.run(..., shell=True)
      line 55: source input('archive name: ')
      line 55: name = ...
      line 56: cmd = ...
      line 57: sink subprocess.run(cmd, shell=True)
5 finding(s)
rc=1
```

**What it means.** Five findings, one per planted bug, and none for line 26. Each comes with a **trace**: the source line, every assignment it flowed through, and the sink. That trace is what makes a SAST finding reviewable — a human can check each hop instead of re-deriving the flow. Exit code 1 = findings (linter convention, usable as a CI gate).

Under the hood, for `search_products()` the analyzer's environment evolves like this:

```
 line 30  term = request.args.get("q", "")   taint(Call) → source!     env = {term: [src@30, term@30]}
 line 31  sql = "..." + term + "..."         taint(BinOp) → child term env = {term, sql: [... , sql@31]}
 line 32  db.execute(sql)                    sink, args[0]=Name sql → tainted → FINDING with sql's trace
```

### Step 4 — Run it on the patched app

```bash
python3 exploit/taint_check.py patched/app.py; echo "rc=$?"
```

```
0 finding(s)
rc=0
```

This is the harder half. `patched/app.py` still has five `execute`/`subprocess.run` calls, and three of them involve tainted data somewhere. Why is each clean?

| Patched line | Why the analyzer says clean |
|---|---|
| `db.execute(sql, ("%" + term + "%",))` | `args[0]` is `sql`, assigned a constant. The tainted tuple is `args[1]`, not a sink. |
| `uid = int(request.args["id"])` | `int` is in `SANITIZER_CALLS`, so `uid` is never added to `env`. |
| `order_sql = SORT_COLUMNS.get(col, "id")` | `SORT_COLUMNS` is a module-level dict with constant keys and values → registered in `allowlists`; `.get` on it returns clean. So `query` is built from constants only. |
| `subprocess.run(["ping", ..., target], shell=False)` | `subprocess.run` is only a sink with a literal `shell=True`. |
| `subprocess.run(["tar", "czf", f"/tmp/{name}.tgz", ...])` | Same: no `shell=True`. (`name` is still tainted here — the regex check isn't modelled — but argv lists aren't a command-injection sink.) |

### Step 5 — Run the semantics self-test

```bash
python3 exploit/selftest.py
```

```
ok   parameterized query is safe
ok   concatenated query is a finding
ok   taint flows through .format() and a method call
ok   int() is a sanitizer
ok   constant-dict allowlist is a sanitizer
ok   clean reassignment clears taint (strong update)
ok   reassignment inside a branch does not clear taint
ok   import aliases are resolved
ok   argv list without shell is safe
ok   shell=True with a constant command is safe
ok   eval of input is code injection
ok   function parameters are not sources (known limit: intraprocedural)
ok   for-loop over tainted list taints the loop variable
13/13 semantics cases pass
```

If you wrote your own analyzer, change the import at the top of `selftest.py` (`from taint_check import analyze_source`) to your module. Each failure maps to a real-world problem: e.g. failing "reassignment inside a branch" means your tool will miss `x = input(); if cond: x = "safe"; execute(x)` (false negative), and failing "parameterized query is safe" means engineers will drown in false positives and stop reading the output.

### Step 6 — Prove the SQL findings are real

```bash
python3 exploit/confirm_sqli.py vulnerable; echo "rc=$?"
```

```
search_products -> [('admin', 'pbkdf2$admin-hash')]
user_by_id -> (1, 'pbkdf2$admin-hash')
EXPLOIT SUCCEEDED: password hash extracted through the flagged sinks
rc=0
```

The `q` payload `zzz%' UNION SELECT username, password_hash FROM users--` turns the query into:

```
SELECT name, price FROM products WHERE name LIKE '%zzz%' UNION SELECT username, password_hash FROM users--%'
                                                  └ closes ┘└───────── attacker's second SELECT ─────────┘└ comment eats the rest
```

The `id` payload `0 UNION SELECT 1, password_hash FROM users` needs no quote at all — it's a numeric context.

```bash
python3 exploit/confirm_sqli.py patched; echo "rc=$?"
```

```
search_products -> []
user_by_id raised ValueError: invalid literal for int() with base 10: '0 UNION SELECT 1, password_hash FROM users'
EXPLOIT FAILED: payloads were treated as data
rc=1
```

In the patched app the first payload is just a (weird) search term that matches nothing, and the second is rejected by `int()` before any SQL runs. A SAST finding is a hypothesis; this is the confirmation.

### Step 7 — See the analyzer's limits (one false negative, one false positive)

Write a small file in a temp directory:

```bash
T=$(mktemp -d)
cat > "$T/limits.py" <<'EOF'
from flask import request

def run_query(db, term):
    db.execute("SELECT * FROM t WHERE a = '" + term + "'")

def handler(db):
    run_query(db, request.args["q"])

def guarded(db):
    col = request.args["sort"]
    if col not in ("id", "total"):
        return
    db.execute("SELECT * FROM t ORDER BY " + col)
EOF
python3 exploit/taint_check.py "$T/limits.py"; echo "rc=$?"
```

```
/tmp/.../limits.py:13:5: [SQLI] tainted data reaches db.execute() argument 1 (the SQL text)
      line 10: source request.args['sort']
      line 10: col = ...
      line 13: sink db.execute('SELECT * FROM t ORDER BY ' + col)
1 finding(s)
rc=1
```

- **False negative:** `run_query` (line 4) is a real SQLi, but taint doesn't follow `request.args["q"]` into the `term` parameter (each function starts with an empty `env`). Stretch goal 1 fixes this with function summaries.
- **False positive:** `guarded` is safe — the early return guarantees `col` is `id` or `total` — but the analyzer doesn't understand guards (stretch goal 2).

Every SAST tool lives on this trade-off; the self-test cases document where this one sits.

## 4. The exploit, explained line by line

The "exploit" here is the analyzer, `exploit/taint_check.py`. Key pieces:

```python
SOURCE_PREFIXES = ("request.args", "request.form", ..., "sys.argv")
SOURCE_CALLS = {"input", "builtins.input"}
SANITIZER_CALLS = {"int", "float", "bool", "uuid.UUID", "shlex.quote", "pipes.quote"}
SQL_SINK_METHODS = {"execute", "executemany", "executescript"}
SHELL_STRING_SINKS = {"os.system", "os.popen", "subprocess.getoutput", ...}
SHELL_FLAG_SINKS = {"subprocess.run", "subprocess.call", "subprocess.Popen", ...}
```
The whole model in a few sets. Everything else is plumbing.

```python
def collect_module_facts(self):
    ... ast.Import / ast.ImportFrom → self.aliases[...]          # 'request' → 'webstub.request'
    ... ast.Assign of a Dict whose keys and values are all Constant → self.allowlists.add(name)
```
Pass 1 over the module: build the alias table (Hint 1) and find constant-dict allowlists like `SORT_COLUMNS` (Hint 2).

```python
def qualify(self, name):
    head, _, rest = name.partition(".")
    full = self.aliases.get(head, head)
    ...  # 'webstub.request.args' / 'flask.request.args' → 'request.args'
```
Turns what the code says (`sp.run`, `request.args.get`) into what the rules say (`subprocess.run`, `request.args`).

```python
def taint(self, node, env):
    if isinstance(node, ast.Name):      return env.get(node.id)        # variable lookup
    if isinstance(node, ast.Constant):  return None                     # literals are ours
    if isinstance(node, (ast.Attribute, ast.Subscript)):
        if q.startswith(SOURCE_PREFIXES): return [f"line ...: source ..."]
        if Subscript on an allowlist:     return None                   # ALLOWED[x]
        return self.taint(node.value, env)                              # x.attr / x[i] carry x's taint
    if isinstance(node, ast.Call):      return self.taint_call(node, env)
    if isinstance(node, ast.Compare):   return None                     # a bool can't carry SQL
    for child in ast.iter_child_nodes(node): ...                        # BinOp, JoinedStr, containers
```
Returns a **trace** (list of strings) instead of a bool, so findings explain themselves.

```python
def taint_call(self, node, env):
    if q in SOURCE_CALLS: return [...source...]             # input()
    if q in SANITIZER_CALLS: return None                    # int(x) is clean whatever x is
    if func is ALLOWLIST.get: return None                   # SORT_COLUMNS.get(col, "id")
    if method call: return taint(receiver)                  # tainted.strip() is tainted
    for a in args + kwargs: if taint(a): return it          # "{}".format(tainted) is tainted
```
Unknown calls are assumed to propagate taint from any argument — conservative, prefers false positives over false negatives.

```python
def check_sink(self, node, env):
    if node.func.attr in SQL_SINK_METHODS: kind = "SQLI"
    elif q in SHELL_STRING_SINKS:          kind = "CMDI"
    elif q in SHELL_FLAG_SINKS and shell is literal True: kind = "CMDI"
    elif q in CODE_SINKS:                  kind = "CODE"
    if kind and first is not None:
        t = self.taint(first, env)        # ONLY args[0]
```
Sinks check only the first argument. That one decision is why parameterized queries are not flagged.

```python
def assign(self, target, trace, env, in_branch, line):
    if trace: env[target.id] = trace + [f"line {line}: {target.id} = ..."]
    elif not in_branch: env.pop(target.id, None)   # strong update
```
Hint 3: a clean assignment at the top level clears taint; inside an `if`/loop/`try` it doesn't, because the other path may still carry it. Loops are run twice so taint created late in the body reaches sinks earlier in the body.

```python
if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
    self.run_block(st.body, {})  # fresh environment: parameters are not sources
```
The intraprocedural limit from Step 7.

`exploit/exploit.py` wraps this: it prints the findings and, for any path containing a `vulnerable` directory, requires exactly the set `{("SQLI", 32), ("SQLI", 37), ("SQLI", 44), ("CMDI", 51), ("CMDI", 57)}` to be found. So an analyzer that misses one fails, and an analyzer that flags "every `execute`" fails on `patched/`.

## 5. The fix, explained

```diff
+SORT_COLUMNS = {"id": "id", "total": "total", "-total": "total DESC", "created": "created"}
+ARCHIVE_NAME = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
 def search_products():
     term = request.args.get("q", "")
-    sql = "SELECT name, price FROM products WHERE name LIKE '%" + term + "%'"
-    return db.execute(sql).fetchall()
+    sql = "SELECT name, price FROM products WHERE name LIKE ?"
+    return db.execute(sql, ("%" + term + "%",)).fetchall()
 def user_by_id():
-    uid = request.args["id"]
-    return db.execute(f"SELECT id, username FROM users WHERE id = {uid}").fetchone()
+    uid = int(request.args["id"])
+    return db.execute("SELECT id, username FROM users WHERE id = ?", (uid,)).fetchone()
 def order_report():
     col = request.args.get("sort", "id")
-    query = "SELECT id, total FROM orders ORDER BY %s" % col
+    order_sql = SORT_COLUMNS.get(col, "id")
+    query = "SELECT id, total FROM orders ORDER BY %s" % order_sql
 def ping_host():
-    os.system("ping -c 1 " + target)
+    subprocess.run(["ping", "-c", "1", "--", target], shell=False, check=False)
 def archive_data():
-    cmd = "tar czf /tmp/{}.tgz data/".format(name)
-    subprocess.run(cmd, shell=True)
+    if not ARCHIVE_NAME.match(name):
+        raise ValueError("invalid archive name")
+    subprocess.run(["tar", "czf", f"/tmp/{name}.tgz", "data/"], check=False)
```

| Fix | Why it closes the hole |
|---|---|
| Bound parameter `?` | Data travels separately from the SQL text; the tokenizer never sees it. |
| `int()` | An integer can't contain SQL syntax. |
| Allowlist dict for `ORDER BY` | Identifiers can't be bound as parameters, so the user picks a *key* and the SQL fragment is one we wrote. Note the `-total` → `total DESC` mapping: the user never writes SQL, even for direction. |
| argv list, no shell | `execve` gets the value as one argument; there's no `/bin/sh` to parse `;` or `$( )`. |
| `--` before `target` | Stops *argument* injection: a host of `-f` can't become a ping option. |
| Regex on the archive name | Defence in depth: also blocks path tricks like `../../etc/x` in `/tmp/{name}.tgz`. |

**What it does NOT cover:**

- `int()` sanitizes for SQL, not for business logic (a negative or someone else's ID is still an int — that's IDOR, Module 09).
- The analyzer has no model of argument injection or path traversal, so it would not flag `subprocess.run(["tar", "czf", f"/tmp/{name}.tgz"])` even without the regex. Keep the regex.
- `LIKE ?` with `%term%` still lets the user send `%` or `_` wildcards (harmless here, but a DoS vector on big tables; escape them if it matters).
- The analyzer itself: intraprocedural, no types (any `.execute` is a DB), no guards (Step 7).

## 6. Verify

```bash
bash test.sh; echo "rc=$?"
```

```
== analyzer semantics self-test
ok   parameterized query is safe
...
13/13 semantics cases pass
== exploit (analyzer) vs vulnerable
vulnerable/app.py:32:12: [SQLI] tainted data reaches db.execute() argument 1 (the SQL text)
...
5 finding(s) in vulnerable/app.py
EXPLOIT SUCCEEDED: analyzer flags tainted flows into SQL / shell sinks
ok: analyzer flags vulnerable/
== exploit (analyzer) vs patched
0 finding(s) in patched/app.py
EXPLOIT FAILED: analyzer reports no source->sink flows
ok: patched/ is clean
== dynamic confirmation (SQLi) vs vulnerable
search_products -> [('admin', 'pbkdf2$admin-hash')]
user_by_id -> (1, 'pbkdf2$admin-hash')
EXPLOIT SUCCEEDED: password hash extracted through the flagged sinks
ok
== dynamic confirmation (SQLi) vs patched
search_products -> []
user_by_id raised ValueError: invalid literal for int() with base 10: '0 UNION SELECT 1, password_hash FROM users'
EXPLOIT FAILED: payloads were treated as data
ok
PASS: analyzer flags vulnerable/, reports zero on patched/
rc=0
```

If Semgrep is installed, `test.sh` also runs `semgrep --test rules/` (informational, not graded). The rules in `rules/*.yaml` are the same model in Semgrep taint mode: sources, sanitizers (including `$ALLOW.get(...)` where `$ALLOW` is UPPER_CASE), and a sink with `focus-metavariable: $QUERY` so only the first argument counts.

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| Your analyzer flags `patched/` line with `db.execute(sql, (...,))` | You check every argument of `execute` | Only check `node.args[0]` |
| No findings at all on `vulnerable/` | Sources not matched because the code says `request.args` but you match `flask.request.args` (or the other way round) | Build an alias table from imports and normalise names before matching |
| Line 44 (`cur.execute(query)`) missed | Your sink rule requires the receiver to be named `db` | Match on the method name (`attr`), not the receiver |
| Line 51 missed | Taint lost at `host.strip()` | A method call on a tainted receiver returns tainted |
| `order_report` flagged in `patched/` | `SORT_COLUMNS.get(...)` not treated as a sanitizer | Record module-level constant dicts and treat `.get`/`[]` on them as clean |
| Findings reported twice | Loop bodies analysed twice | De-duplicate on `(line, col, kind)` like `analyze()` does |
| `exploit.py` says "missed planted bugs" with your own analyzer | Your line numbers point at the assignment, not the sink call | Report `node.lineno` of the sink `Call` |

## 8. Check your understanding

<details><summary>1. Why is <code>db.execute(sql, (term,))</code> safe when <code>term</code> is tainted, and how does the analyzer encode that?</summary>

The SQL text (`args[0]`) is constant; `term` is bound by the driver and never parsed as SQL. The analyzer checks only `args[0]` for SQL sinks, so a tainted `args[1]` is never a finding.
</details>

<details><summary>2. <code>x = input(); x = "ls"; os.system(x)</code> — finding or not? What about the same with <code>if flag: x = "ls"</code>?</summary>

First: no finding — the top-level clean reassignment is a strong update that removes `x` from `env`. Second: finding — inside a branch the analyzer only ever adds taint, because on the path where `flag` is false `x` still holds the input.
</details>

<details><summary>3. Why is <code>int()</code> a sanitizer for SQL injection but not a general "make it safe" function?</summary>

An int can't carry SQL syntax, so the injection is impossible. But the value is still attacker-chosen: it can be negative, huge, or another user's ID (IDOR). Sanitizers are specific to a sink class.
</details>

<details><summary>4. Name one false negative and one false positive of this analyzer, and how a real engine handles each.</summary>

FN: taint passing through a function parameter (`run_query(db, request.args["q"])`) — real engines compute interprocedural summaries. FP: a guarded value (`if col not in ALLOWED: return`) — real engines use path-sensitive analysis or let you declare custom sanitizers/guards.
</details>

<details><summary>5. Why does the lab demand zero findings on <code>patched/</code> rather than just "fewer"?</summary>

Because precision is what makes a SAST tool usable. Engineers stop reading a tool that cries wolf, and a tool that flags every `execute` gives no signal. The patched file deliberately still calls `execute` and `subprocess.run` so that only a real taint model passes.
</details>
