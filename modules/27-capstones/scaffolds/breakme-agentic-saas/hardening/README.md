# hardening/

Everything that turns the vulnerable branch into the hardened one, with a rationale per change:

- `design-v2.md`: the revised architecture (use Module 26 §12.2/12.3 as the target) and a residual-risk list.
- `gateway-policy.yaml`: tool-call policy for the MCP gateway (reuse Capstone B / `labs/mcp-gateway-starter`).
- `authz/`: Cedar or OPA policies for API + retrieval ACLs, with policy unit tests.
- `identity-broker/`: token exchange that mints per-session, audience-bound, down-scoped tokens.
- `sandbox/`: how `code_exec` runs (gVisor/Firecracker/nsjail config) and what it can reach.
- `CHANGES.md`: a table mapping catalog ID → fix → test proving it → residual risk.

Rule: **no fix may rely on changing the system prompt alone.** Prompt changes are allowed as defense in
depth, but each catalog entry must be closed by a deterministic control.
