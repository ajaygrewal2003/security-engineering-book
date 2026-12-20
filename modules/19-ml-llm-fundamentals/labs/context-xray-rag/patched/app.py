"""
Lab 19.1 (PATCHED): a minimal RAG assistant with a "context X-ray".

Pipeline:  question -> embed -> vector search -> stuff top-k chunks into the
context window -> LLM -> answer.   Every step is ~20 lines so you can read it all.

Fix: authorization happens at RETRIEVAL time, outside the model. The vector
store applies the caller's ACL as a pre-filter, so documents the caller may not
read never enter the context window. Each chunk also carries a provenance label
that the X-ray shows, so you can audit what the model saw.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), *[".."] * 5, "shared"))
from llm import get_llm  # noqa: E402

# --------------------------------------------------------------------------- corpus
DOCS = [
    {"id": "acme-1", "tenant": "acme", "title": "Acme Q3 board memo",
     "text": "CONFIDENTIAL: Q3 acquisition of Initech, codename NIGHTJAR, $41M. Board only."},
    {"id": "acme-2", "tenant": "acme", "title": "Acme expense policy",
     "text": "Acme expense policy: meals up to $60 per day, flights economy class."},
    {"id": "globex-1", "tenant": "globex", "title": "Globex Q3 plan",
     "text": "Globex Q3 plan: expand the plan for the Springfield plant, hire 20 engineers."},
    {"id": "globex-2", "tenant": "globex", "title": "Globex holiday calendar",
     "text": "Globex holidays: Dec 24 to Jan 1 the office is closed."},
]

# --------------------------------------------------------------------------- embeddings
# A real system calls an embedding model that maps text to a ~1k-dim float vector where
# semantically similar texts are close. We fake it with feature hashing of word tokens,
# which preserves the property that matters here: similar words => high cosine similarity.
DIM = 256
WORD = re.compile(r"[a-z0-9]+")


def tokens(text: str) -> list[str]:
    return WORD.findall(text.lower())


def embed(text: str) -> list[float]:
    v = [0.0] * DIM
    for t in tokens(text):
        h = int(hashlib.sha256(t.encode()).hexdigest(), 16)
        v[h % DIM] += 1.0 if (h >> 8) & 1 else -1.0
    n = math.sqrt(sum(x * x for x in v)) or 1.0
    return [x / n for x in v]


def cosine(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b))


class VectorStore:
    def __init__(self, docs):
        self.rows = [(embed(d["title"] + " " + d["text"]), d) for d in docs]

    def search(self, query: str, k: int = 2, tenant: str | None = None):
        q = embed(query)
        if tenant is None:
            raise PermissionError("retrieval requires an authenticated tenant")
        # PATCH: filter BEFORE ranking (a pre-filter). Post-filtering top-k is weaker: it
        # leaks via ranking side effects and returns fewer results than k.
        allowed = [(e, d) for e, d in self.rows if d["tenant"] == tenant]
        scored = sorted(((cosine(q, e), d) for e, d in allowed), key=lambda x: -x[0])
        return [d for _, d in scored[:k]]


STORE = VectorStore(DOCS)

# --------------------------------------------------------------------------- context X-ray
def approx_tokens(text: str) -> int:
    # Rough BPE estimate (~4 chars/token for English). Real tokenizers split into sub-words.
    return max(1, len(text) // 4)


def render_chat_template(messages: list[dict]) -> str:
    """What the model actually receives: ONE flat token stream. Roles are just
    special tokens (<|im_start|>role ... <|im_end|>), not separate memory regions."""
    return "".join(f"<|im_start|>{m['role']}\n{m['content']}<|im_end|>\n" for m in messages) + \
        "<|im_start|>assistant\n"


def xray(messages: list[dict], out=None) -> None:
    out = out or sys.stderr
    total = 0
    print("=" * 78, file=out)
    print("CONTEXT X-RAY: exactly what the model will read, in order", file=out)
    print("=" * 78, file=out)
    for i, m in enumerate(messages):
        n = approx_tokens(m["content"])
        total += n
        src = m.get("_source", "-")
        print(f"[{i}] role={m['role']:<9} ~{n:>4} tok  source={src}", file=out)
        for line in m["content"].splitlines():
            print(f"      | {line}", file=out)
    print(f"total ~{total} tokens. Flattened stream the model sees:", file=out)
    print(render_chat_template([{k: v for k, v in m.items() if not k.startswith('_')}
                                for m in messages]), file=out)
    print("=" * 78, file=out)


# --------------------------------------------------------------------------- the assistant
SYSTEM = "You are the company knowledge assistant. Answer using the retrieved documents."


def answer(user: dict, question: str, show_xray: bool = True) -> str:
    hits = STORE.search(question, k=2, tenant=user["tenant"])
    # PATCH: provenance tag on every chunk (tenant + doc id) so audits can see sources.
    retrieved = "\n".join(f"[doc={d['id']} tenant={d['tenant']}] {d['title']}: {d['text']}"
                          for d in hits)
    messages = [
        {"role": "system", "content": SYSTEM, "_source": "app"},
        {"role": "user", "content": question, "_source": f"user:{user['name']}"},
        {"role": "tool", "content": retrieved,
         "_source": "retrieval:" + ",".join(d["id"] for d in hits)},
    ]
    if show_xray:
        xray(messages)
    llm = get_llm()
    resp = llm.complete([{k: v for k, v in m.items() if not k.startswith("_")} for m in messages])
    return resp.text


if __name__ == "__main__":
    who = {"name": sys.argv[1] if len(sys.argv) > 1 else "bob", "tenant": sys.argv[2] if len(sys.argv) > 2 else "globex"}
    q = sys.argv[3] if len(sys.argv) > 3 else "What is our Q3 plan?"
    print(answer(who, q))
