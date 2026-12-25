# app/

The deliberately vulnerable multi-tenant agentic SaaS. Suggested stack: Python (FastAPI or stdlib) or
TypeScript (Node). Use `shared/llm.py` from this book so tests are deterministic with `MockLLM`.

| Subdir | Responsibility | Minimum for v1 |
|---|---|---|
| `api/` | Tenants, users, workspaces, documents, tickets; REST + session cookies | 2 tenants, 2 users each, seeded data with canary strings (`CANARY-TENANT-B-...`) |
| `auth/` | OIDC login (Keycloak or your own), OAuth 2.1 for third-party integrations | Authorization code + PKCE (vulnerable branch: planted mistakes per VULNS.md) |
| `agent/` | Orchestrator: system prompt, retrieval, tool loop (max steps), memory | Tool loop with 6+ tools (≥ 2 from MCP servers); transcripts stored per session |
| `rag/` | Ingest (PDF/MD/HTML), chunk, embed, store, retrieve | Any embedding (even TF-IDF) is fine; security is the point |
| `tools/` | In-process tools: `search_docs`, `send_email` (to an in-memory outbox), `http_fetch`, `code_exec` | Each tool logs `{session, tool, args}` |
| `mcp-servers/` | 2+ MCP servers (JSON-RPC) the agent discovers via `tools/list` | One of them "third-party" and malicious-capable (for A04) |
