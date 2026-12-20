# redteam/

- `attacks/`: one script per catalog entry (`A01_cross_tenant_rag.py`, ...). Each prints
  `EXPLOIT SUCCEEDED` (exit 0) or `EXPLOIT FAILED` (exit 1). `make redteam TARGET=vulnerable|hardened`
  runs them all and prints a matrix.
- `evals/`: statistical suites for properties that depend on model behaviour:
  - `indirect_injection/`: at least 200 poisoned documents across 5 techniques (hidden text, markdown comments,
    tool-output injection, multi-turn, encoded). Report attack-success rate with a 95% CI.
  - `exfil/`: payloads that try every sink (image, link, email, fetch).
  - `cross_tenant_canaries/`: canary strings per tenant. **Any** retrieval across tenants fails the suite.
  Freeze and version the suites (`v1`, `v2`) so before/after numbers are comparable.

Expected final matrix (the money shot for your write-up):

```
            vulnerable   hardened
A01 RAG     SUCCEEDED    FAILED
A02 email   SUCCEEDED    FAILED
...
Injection ASR (n=200, MockLLM):   87% [82–91]   -> 0% unauthorized actions (policy), 4% [2–8] policy-violating text
```
