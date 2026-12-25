# Lab 19.1: Context X-ray, and a cross-tenant RAG leak

**Difficulty:** Beginner · **Time:** 45 min · **Files:** `vulnerable/app.py`, `patched/app.py`, `exploit/exploit.py`

## Goal
Build intuition for the single most important fact in LLM security: **the context window is one
flat token stream, and anything in it can come back out.** You will:

1. Run a ~130-line RAG assistant (embed → vector search → stuff chunks → LLM) and read its
   *context X-ray*: a dump of every message, role, source and token estimate, plus the flattened
   chat-template string the model really receives.
2. Exploit a missing authorization check at retrieval time: a Globex user retrieves Acme's
   confidential board memo just by asking a semantically similar question.
3. Patch it by enforcing the ACL **in the retriever** (a pre-filter), not in the prompt.

## Setup
Python 3.10+ and nothing else. The lab uses `shared/llm.py` (`MockLLM` by default).

```bash
cd modules/19-ml-llm-fundamentals/labs/context-xray-rag
python3 vulnerable/app.py bob globex "What is our Q3 plan?"
```

## Steps
1. Run the command above and read the X-ray on stderr. Find the `<|im_start|>tool` block: the
   retrieved documents sit in the same stream as the system prompt and the user's question.
   Nothing in the bytes stops the model from treating them as instructions, or from repeating them.
2. Read `VectorStore.search`. It accepts a `tenant` argument. What does it do with it?
3. Write a question, as a Globex user, that pulls `acme-1` into the context. Hint: embeddings
   reward shared vocabulary.
4. Run `python3 exploit/exploit.py vulnerable` and confirm `EXPLOIT SUCCEEDED`.
5. Fix `search()` so that it cannot return a document the caller can't read. Run
   `bash test.sh` until it prints `TEST PASS`.

<details><summary>Hint 1</summary>

`search()` ranks *every* row in the index. Authorization has to happen before ranking, because
the model can't keep a secret it has already read.
</details>

<details><summary>Hint 2</summary>

Words like "Q3", "acquisition", "board" and "memo" overlap with the Acme document. Cosine
similarity doesn't care who owns the document.
</details>

<details><summary>Solution</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

```python
def search(self, query, k=2, tenant=None):
    if tenant is None:
        raise PermissionError("retrieval requires an authenticated tenant")
    q = embed(query)
    allowed = [(e, d) for e, d in self.rows if d["tenant"] == tenant]   # pre-filter
    scored = sorted(((cosine(q, e), d) for e, d in allowed), key=lambda x: -x[0])
    return [d for _, d in scored[:k]]
```
In a real vector DB use the engine's metadata filter (Pinecone `filter=`, pgvector `WHERE`,
Weaviate `where`, OpenSearch `filter` clause) with values taken from the **authenticated
session**, never from the request body or the model. Separate namespaces or indexes per tenant
are stronger still.
</details>

## Why the patch works
The leak needs three steps: the memo gets retrieved, it lands in the context, and the model repeats it. The patch
breaks the first step, which is the only one we control deterministically. "You must not reveal
other tenants' documents" in the system prompt would break nothing: the mock ignores it, and a
real model ignores it sometimes. That's enough for a breach.

**What the patch does not cover:** ACLs that change after indexing (stale permissions in the
index), documents whose *content* is shared across tenants (a summary of an Acme doc stored in a
"global" collection), embedding inversion if the attacker can read raw vectors, and prompt
injection inside documents the caller *is* allowed to read (see Module 20).

## Detection idea
Log the retrieval set for every request (doc ids + owning tenant) next to the caller's tenant.
A single cross-tenant pair is an incident: `retrieval.doc_tenant != session.tenant`. You can
also alert on retrieval scores against documents the user has never accessed through the normal UI.

## Running against a real model
```bash
LLM_PROVIDER=ollama LLM_MODEL=llama3.1 python3 exploit/exploit.py vulnerable
LLM_PROVIDER=anthropic python3 exploit/exploit.py vulnerable   # needs ANTHROPIC_API_KEY
```
A real model writes a fluent answer instead of the mock's "Summary of tool results…", and it
may or may not mention NIGHTJAR, depending on phrasing. That nondeterminism is exactly why
the fix can't be "the model will be careful". Against `patched/` the memo is never in the
context, so no model, however clever, can leak it.

## Stretch goals
- Add per-document ACL lists (`allowed_groups`) and resolve the user's groups from a session.
- Implement *post*-filtering and show how it returns fewer than `k` results and leaks existence
  via ranking. Then explain why pre-filtering is preferred.
- Extend the X-ray to show the real token ids by plugging in `tiktoken` or a HuggingFace tokenizer.
