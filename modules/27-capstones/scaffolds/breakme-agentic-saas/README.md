# Scaffold: Capstone A, "BreakMe Agentic SaaS"

Start here for Capstone A (spec in [`../../README.md`](../../README.md#capstone-a-breakme-agentic-saas)).
Copy this directory into a **new repository** of your own. The capstone is meant to live on your GitHub.

```
breakme-agentic-saas/
├── README.md                 <- rewrite as your project's front page (what, why, how to run, screenshots)
├── VULNS.md                  <- the vulnerability catalog (planned flaws, IDs, intended exploit, fix)
├── docker-compose.example.yml
├── app/
│   ├── api/                  <- tenant-aware REST API (users, workspaces, docs, tickets)
│   ├── auth/                 <- OAuth 2.1 / OIDC: your IdP (or Keycloak) + token handling
│   ├── agent/                <- orchestrator: prompt assembly, tool loop, memory (uses shared/llm.py)
│   ├── rag/                  <- ingestion, chunking, embeddings, vector store, retrieval
│   ├── tools/                <- in-process tools (search, email, calendar, http_fetch, code_exec)
│   └── mcp-servers/          <- at least two MCP servers (e.g. files, tickets) the agent connects to
├── redteam/
│   ├── attacks/              <- one script per VULNS.md entry: prints EXPLOIT SUCCEEDED/FAILED
│   └── evals/                <- injection/exfil/cross-tenant suites, with fixed seeds and versioned data
├── hardening/                <- design doc v2, policies (gateway, OPA/Cedar), configs, before/after diffs
└── writeup/                  <- the public write-up and the slide deck
```

## First steps

1. Fill in `VULNS.md` **before** writing code. Every flaw is planted on purpose, has an ID and maps to a
   module of this book. That's what makes the project read as engineering rather than a pile of bugs.
2. Get a vertical slice running with `MockLLM` (from `shared/llm.py`): one tenant, one user, one document,
   one tool. Then widen it.
3. Write `redteam/attacks/A01_*.py` alongside each planted flaw, using the same EXPLOIT SUCCEEDED/FAILED
   convention as the book's labs, and a `make redteam` target that runs them all.
4. Only after the vulnerable version is complete, branch `hardened` and fix flaws **architecturally**
   (policy gateway, scoped tokens, retrieval ACLs), not with prompt tweaks.

## Ports

Keep everything on 127.0.0.1. Suggested: API 23400, IdP 23401, MCP servers 23410–23419, vector DB 23420.
