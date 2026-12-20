# Scaffold: Capstone B, ship an open-source AI security tool

Spec: [`../../README.md`](../../README.md#capstone-b-ship-an-open-source-ai-security-tool).

Pick **one** of the three tracks:

| Track | One-liner | Start from |
|---|---|---|
| B1. MCP security gateway | A proxy that authenticates agents, enforces per-tool/per-argument/data-flow policy on MCP traffic, and audits it | [`../../labs/mcp-gateway-starter`](../../labs/mcp-gateway-starter/LAB.md) (working skeleton + tests) |
| B2. Agent policy engine | A library/sidecar: `decide(principal_chain, tool, args, taint, context) -> allow/deny/approve/obligations`, with a policy language, test harness and framework adapters | `gateway/policy.py` in the starter, generalized |
| B3. Prompt-injection eval harness | CI-friendly harness: versioned attack suites, pluggable targets (HTTP app, agent framework), success oracles beyond string matching, statistics and regression gates | `shared/llm.py` + Module 25 evals |

Copy into a new repo, then fill in the two documents below **before** you write code:

- [`SPEC.md`](SPEC.md): the technical spec (problem, users, threat model, architecture, API, non-goals).
- [`LAUNCH_PLAN.md`](LAUNCH_PLAN.md): how you'll release it and get users (README, demo, docs, talk, outreach).

Suggested repo layout (B1 shown):

```
mcpguard/
├── mcpguard/            # package: proxy/, policy/, authn/, audit/, transports/{http,stdio}
├── policies/examples/   # ready-to-use policies (filesystem, github, slack, browser)
├── tests/               # unit + e2e (spawn toy servers like the starter's upstream_server.py)
├── bench/               # latency overhead benchmark (p50/p99 added per call)
├── docs/                # quickstart, policy reference, threat model, FAQ
├── examples/            # docker-compose demos: Claude Desktop / IDE agent / custom agent
├── SECURITY.md          # how to report vulns in your security tool (yes, you need one)
└── .github/workflows/   # test, lint, release (signed artifacts + SBOM + provenance)
```
