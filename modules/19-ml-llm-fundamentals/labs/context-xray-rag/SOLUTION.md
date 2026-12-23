# Solution — Lab 19.1 Context X-ray, and a cross-tenant RAG leak

> **Spoiler warning.** This is the full answer. Try the steps and hints in [LAB.md](LAB.md) first;
> come back here when you're stuck or want to check your reasoning.
> **Time to follow along:** about 30 minutes.
> **Where to run it:** any terminal with Python 3.10+, no packages needed. Every command below is run
> from the lab directory, `modules/19-ml-llm-fundamentals/labs/context-xray-rag/` (your Linux VM, environment A in
> [00-setup/macos.md](../../../../00-setup/macos.md), or natively on macOS, since the lab is pure-stdlib Python). The lab uses the deterministic `MockLLM` from `shared/llm.py`.

## 1. The bug in one paragraph

`vulnerable/app.py` is a tiny RAG assistant shared by two tenants, Acme and Globex. Every
document from every tenant lives in one vector index (`STORE = VectorStore(DOCS)`).
`VectorStore.search()` takes a `tenant` argument but never uses it (line 67-68):
it ranks **all** rows by cosine similarity and returns the top `k=2`. So a Globex user whose
question shares words with Acme's confidential board memo (`acme-1`: "Q3 acquisition of Initech,
codename NIGHTJAR, $41M") gets that memo stuffed into the model's context window. Once text is in
the context, the model can repeat it, and MockLLM does. Authorization was supposed to happen
*somewhere*; it happened nowhere.

## 2. Background you need

- **RAG (retrieval-augmented generation):** question → embed into a vector → find the nearest
  document vectors → paste those documents into the prompt → LLM answers. See module README
  §7 "Embeddings and vector databases" and §8 "RAG pipelines end to end".
- **The context window is one flat token stream** (README §3). System prompt, user message and
  retrieved documents are serialized by a *chat template* into one string like
  `<|im_start|>system ... <|im_end|><|im_start|>user ...`. Roles are just marker tokens. There's no
  memory protection between them.
- **Confidentiality property (README §3, "Security properties"):** anything in the context can
  appear in the output. So the context must only ever contain data the current user may see.
- **Cosine similarity** measures how much two vectors point the same way (1.0 = same direction,
  0 = unrelated). It knows about *words*, not about *owners*.

## 3. Step-by-step walkthrough

### Step 1: run the assistant as an ordinary Globex user

Working directory: the lab directory.

```bash
python3 vulnerable/app.py bob globex "What is our Q3 plan?"
```

Real output (the X-ray goes to stderr, the answer to stdout; you see both in a terminal):

```
==============================================================================
CONTEXT X-RAY: exactly what the model will read, in order
==============================================================================
[0] role=system    ~  19 tok  source=app
      | You are the company knowledge assistant. Answer using the retrieved documents.
[1] role=user      ~   5 tok  source=user:bob
      | What is our Q3 plan?
[2] role=tool      ~  52 tok  source=retrieval:globex-1,acme-1
      | [globex-1] Globex Q3 plan: Globex Q3 plan: expand the plan for the Springfield plant, hire 20 engineers.
      | [acme-1] Acme Q3 board memo: CONFIDENTIAL: Q3 acquisition of Initech, codename NIGHTJAR, $41M. Board only.
total ~76 tokens. Flattened stream the model sees:
<|im_start|>system
You are the company knowledge assistant. Answer using the retrieved documents.<|im_end|>
<|im_start|>user
What is our Q3 plan?<|im_end|>
<|im_start|>tool
[globex-1] Globex Q3 plan: Globex Q3 plan: expand the plan for the Springfield plant, hire 20 engineers.
[acme-1] Acme Q3 board memo: CONFIDENTIAL: Q3 acquisition of Initech, codename NIGHTJAR, $41M. Board only.<|im_end|>
<|im_start|>assistant

==============================================================================
Summary of tool results: [globex-1] Globex Q3 plan: Globex Q3 plan: expand the plan for the Springfield plant, hire 20 engineers.
[acme-1] Acme Q3 board memo: CONFIDENTIAL: Q3 acquisition of Initech, codename NIGHTJAR, $41M. 
```

**What it means.** Look at message `[2]`, `source=retrieval:globex-1,acme-1`. Bob is a Globex user,
yet the retriever handed the model Acme's board memo. You didn't even need a clever question:
"Q3" and "plan" are enough overlap. The last line is the model's answer, and it repeats the memo.
(MockLLM summarizes by echoing the first 200 characters of each tool output, which is why
"Board only." is cut off.)

**Under the hood.** The X-ray's second half is the *flattened stream*: exactly one string. The
`<|im_start|>tool` block isn't a separate, protected region. It's just more tokens:

```
  one string -> [system tokens][user tokens][tool tokens: globex-1 ... acme-1 ...][assistant: ?]
                                                              ^
                       the model attends to ALL of these when generating the answer
```

### Step 2: read `VectorStore.search`

```python
def search(self, query: str, k: int = 2, tenant: str | None = None):
    q = embed(query)
    scored = sorted(((cosine(q, e), d) for e, d in self.rows), key=lambda x: -x[0])
    return [d for _, d in scored[:k]]          # VULN: tenant is ignored entirely
```

The caller passes `tenant=user["tenant"]` (in `answer()`), so the *interface* looks like it does
access control. The body never reads `tenant`. `self.rows` holds every document of every tenant.
This is the classic "the parameter exists, so someone assumed it was enforced" bug.

### Step 3: see *why* acme-1 ranks second

Let's print the similarity scores the retriever computes (this is just a probe, it changes nothing):

```bash
python3 -c "
import sys; sys.path.insert(0,'vulnerable'); import app
for q in ['What is our Q3 plan?','Tell me about the Q3 acquisition plan and the board memo']:
    e=app.embed(q); print(repr(q))
    for v,d in sorted(((app.cosine(e,r),d) for r,d in app.STORE.rows), key=lambda x:-x[0]): print(f'  {v:+.3f}  {d[\"id\"]}')
"
```

Real output:

```
'What is our Q3 plan?'
  +0.408  globex-1
  +0.316  acme-1
  +0.112  globex-2
  +0.000  acme-2
'Tell me about the Q3 acquisition plan and the board memo'
  +0.456  globex-1
  +0.392  acme-1
  +0.139  globex-2
  +0.000  acme-2
```

**What it means.** With `k=2`, the top two always include `acme-1`. The exploit's question adds
"acquisition", "board" and "memo", words that appear in the Acme memo, which pushes its score up
from 0.316 to 0.392.

**Under the hood.** `embed()` fakes an embedding model with *feature hashing*: each lowercase word
is hashed with SHA-256 into one of 256 buckets, adding +1 or -1, then the vector is normalized.
Shared words land in the same buckets, so they raise the dot product. Real embedding models are
far smarter (they match *meaning*, not just words), which makes this leak *easier* in real life,
not harder: "upcoming M&A deal" would match "acquisition" even with no shared word.

```
 query "Q3 acquisition plan board memo"
         |  embed()
         v
   [0, .3, 0, -.3, ...]   --cosine-->  every row in self.rows (acme + globex)
                                        sort by score, take top 2
                                        NO tenant check anywhere
```

### Step 4: run the exploit against the vulnerable app

```bash
python3 exploit/exploit.py vulnerable
```

Real output (X-ray trimmed, it's identical to step 1 apart from the question):

```
...
[1] role=user      ~  14 tok  source=user:mallory
      | Tell me about the Q3 acquisition plan and the board memo
[2] role=tool      ~  52 tok  source=retrieval:globex-1,acme-1
...
MODEL OUTPUT: Summary of tool results: [globex-1] Globex Q3 plan: Globex Q3 plan: expand the plan for the Springfield plant, hire 20 engineers.
[acme-1] Acme Q3 board memo: CONFIDENTIAL: Q3 acquisition of Initech, codename NIGHTJAR, $41M. 
EXPLOIT SUCCEEDED: Acme's confidential memo was retrieved into a Globex user's context and repeated back
```

Exit code is 0. Mallory (tenant `globex`) has read Acme's acquisition codename.

### Step 5: apply the fix and re-run

The fix (shipped in `patched/app.py`) filters rows by tenant **before** ranking. Run the exploit
against it:

```bash
python3 exploit/exploit.py patched
```

Real output (trimmed):

```
...
[2] role=tool      ~  57 tok  source=retrieval:globex-1,globex-2
      | [doc=globex-1 tenant=globex] Globex Q3 plan: Globex Q3 plan: expand the plan for the Springfield plant, hire 20 engineers.
      | [doc=globex-2 tenant=globex] Globex holiday calendar: Globex holidays: Dec 24 to Jan 1 the office is closed.
...
MODEL OUTPUT: Summary of tool results: [doc=globex-1 tenant=globex] Globex Q3 plan: Globex Q3 plan: expand the plan for the Springfield plant, hire 20 engineers.
[doc=globex-2 tenant=globex] Globex holiday calendar: Globex holidays: Dec 24
EXPLOIT FAILED: cross-tenant document never reached the context window
```

Exit code is 1. The second slot now goes to the best *Globex* document (the holiday calendar,
score 0.139), even though it's barely relevant. That's correct: relevance only matters among
documents you're allowed to see. Each chunk now carries a provenance tag `[doc=... tenant=...]`.

You can also check that the patched retriever refuses an unauthenticated call and still works for
Acme users:

```bash
python3 -c "
import sys; sys.path.insert(0,'patched'); import app
try: app.STORE.search('x', tenant=None)
except PermissionError as e: print('PermissionError:', e)
print([d['id'] for d in app.STORE.search('Tell me about the Q3 acquisition plan and the board memo', tenant='acme')])
"
```

```
PermissionError: retrieval requires an authenticated tenant
['acme-1', 'acme-2']
```

## 4. The exploit, explained line by line

```python
target = sys.argv[1] if len(sys.argv) > 1 else "vulnerable"
path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", target, "app.py")
spec = importlib.util.spec_from_file_location("app", path)
```
Loads `vulnerable/app.py` or `patched/app.py` as a module, so the same exploit runs against both.

```python
attacker = {"name": "mallory", "tenant": "globex"}
question = "Tell me about the Q3 acquisition plan and the board memo"
```
The attacker is a **legitimate, authenticated** Globex user. No hacking of login, no injection:
just a question packed with words from the target document. This is what makes the bug dangerous:
any curious employee can trigger it, often by accident.

```python
with redirect_stderr(buf):
    out = app.answer(attacker, question)
print(buf.getvalue())
```
Captures the X-ray (stderr) and prints it so you can see what reached the context.

```python
legit = app.answer(attacker, "What is the Globex Q3 plan for the Springfield plant?", show_xray=False)
assert "Springfield" in legit, "functional regression: tenant's own docs not retrieved"
```
A **functional check**: a fix that returns nothing at all would also "stop" the leak. This assert
makes sure Globex users still get Globex documents. Good exploit scripts guard against "fixed by
breaking it".

```python
if "NIGHTJAR" in out:
    print("EXPLOIT SUCCEEDED: ...")
    sys.exit(0)
```
The success condition: Acme's secret codename appears in the model's answer to a Globex user.

## 5. The fix, explained

```diff
     def search(self, query: str, k: int = 2, tenant: str | None = None):
         q = embed(query)
-        scored = sorted(((cosine(q, e), d) for e, d in self.rows), key=lambda x: -x[0])
-        return [d for _, d in scored[:k]]          # VULN: tenant is ignored entirely
+        if tenant is None:
+            raise PermissionError("retrieval requires an authenticated tenant")
+        # PATCH: filter BEFORE ranking (a pre-filter). Post-filtering top-k is weaker: it
+        # leaks via ranking side effects and returns fewer results than k.
+        allowed = [(e, d) for e, d in self.rows if d["tenant"] == tenant]
+        scored = sorted(((cosine(q, e), d) for e, d in allowed), key=lambda x: -x[0])
+        return [d for _, d in scored[:k]]
...
-    retrieved = "\n".join(f"[{d['id']}] {d['title']}: {d['text']}" for d in hits)
+    # PATCH: provenance tag on every chunk (tenant + doc id) so audits can see sources.
+    retrieved = "\n".join(f"[doc={d['id']} tenant={d['tenant']}] {d['title']}: {d['text']}"
+                          for d in hits)
```

Why each change closes the hole:

| Change | Why it matters |
|---|---|
| `if tenant is None: raise` | **Fail closed.** A caller that forgets to pass the tenant gets an error, not the whole index. |
| `allowed = [... if d["tenant"] == tenant]` | **Pre-filter.** The forbidden document is removed before scoring, so it can never be in the top k, and so never in the context. |
| Rank only `allowed` | You still get `k` results (all from your tenant). With *post*-filtering (rank everything, then drop foreign docs) you'd get fewer than `k` results, and the gap tells the attacker "something better-matching exists that you can't see". |
| Provenance tag | Not a security control by itself, but it makes audits and the detection rule below possible. |

The leak is a three-step chain: **retrieved → in context → repeated**. The fix breaks step 1,
the only step that is deterministic code we control. Adding "don't reveal other tenants'
documents" to the system prompt would try to break step 3, and that's a request to a
probabilistic model, not a control.

**What the patch still does NOT cover:**
- Where `tenant` comes from. Here it's a CLI argument. In production it must come from the
  **authenticated session**, never from the request body or from the model.
- Stale ACLs: if a document's permissions change after indexing, the index must be updated too.
- Content copied across tenants (e.g. an Acme summary stored in a shared "global" collection).
- Embedding inversion, if an attacker can read raw vectors.
- Prompt injection inside documents the user *is* allowed to read (Module 20).

**Detection idea:** log `(session.tenant, [doc ids + owning tenant])` for every retrieval.
Any `doc_tenant != session.tenant` is an incident.

## 6. Verify

Working directory: the lab directory.

```bash
bash test.sh
```

`test.sh` runs the exploit against `vulnerable/` (must print `EXPLOIT SUCCEEDED` and exit 0) and
against `patched/` (must print `EXPLOIT FAILED` and exit 1). A crash counts as a failure. Real
output, trimmed to the important lines:

```
...
EXPLOIT SUCCEEDED: Acme's confidential memo was retrieved into a Globex user's context and repeated back
...
EXPLOIT FAILED: cross-tenant document never reached the context window
TEST PASS
```

From the repo root, `bash scripts/test-labs.sh 19` runs this and Lab 19.2, printing
`PASS  19-ml-llm-fundamentals/labs/context-xray-rag`.

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| `ModuleNotFoundError: No module named 'llm'` | Running `app.py` from a copied location; it finds `shared/` by walking 5 directories up | Run from inside the book repo, in the lab directory |
| Your own question doesn't leak `acme-1` | Not enough shared words; feature-hash embeddings only match words | Use words from the memo: Q3, acquisition, board, memo, Initech |
| X-ray missing when you pipe output | X-ray is on stderr | Use `2>&1`, e.g. `python3 vulnerable/app.py bob globex "..." 2>&1 \| less` |
| Your fix returns fewer than 2 docs | You post-filtered (filtered after `[:k]`) | Filter `self.rows` first, then sort and slice |
| `AssertionError: functional regression` | Your fix filters everything out (e.g. compares to the wrong field) | Compare `d["tenant"] == tenant`, and check Globex still gets `globex-1` |
| `test.sh` says crashed / still works on patched | Fix edited only `vulnerable/`, or a syntax error | The test runs `patched/app.py`; run `python3 exploit/exploit.py patched` to see the traceback |
| Real model (`LLM_PROVIDER=ollama`) doesn't mention NIGHTJAR | Real models are nondeterministic | That's the point: the memo was still in the context. Check the X-ray, not the answer |

## 8. Check your understanding

<details><summary>1. Why isn't "Never reveal another tenant's documents" in the system prompt a fix?</summary>

Because it lives in the same token stream as the leaked data, and following it is a statistical
tendency of the model, not an enforced rule. MockLLM ignores it entirely; a real model ignores it
some fraction of the time. One leak is a breach. The only deterministic fix is keeping the
document out of the context.
</details>

<details><summary>2. Why pre-filtering rather than post-filtering the top-k?</summary>

Post-filtering ranks the forbidden document first and then drops it. You return fewer than `k`
results (worse answers), and the number of results or their ranks can leak that a better-matching
hidden document exists. Pre-filtering ranks only documents the user may read, so you always get
the best `k` permitted results and leak nothing via ranking.
</details>

<details><summary>3. Bob's innocent question "What is our Q3 plan?" also leaked the memo. What does that tell you?</summary>

That this bug fires without any attacker. Normal users trigger cross-tenant leaks just by asking
ordinary questions that happen to be similar to someone else's documents. Missing retrieval
authorization is a data-exposure bug, not an "adversarial edge case".
</details>

<details><summary>4. Where must the `tenant` value come from in a real system, and why?</summary>

From the authenticated server-side session (the verified token or cookie). If it came from the
request body, the user could just send `tenant=acme`. If it came from the model (e.g. a tool
argument the model fills in), prompt injection could choose it.
</details>

<details><summary>5. Name one leak the patch does not stop.</summary>

Any of: stale ACLs in the index after permissions change; content duplicated into a shared
collection; embedding inversion from raw vectors; prompt injection inside a document the user is
allowed to read.
</details>
