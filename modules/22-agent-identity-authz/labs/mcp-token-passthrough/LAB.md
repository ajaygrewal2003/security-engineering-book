# Lab 22.2: Token passthrough and audience confusion in an MCP proxy

**Difficulty:** Intermediate · **Time:** 75 min · **Ports:** 22222/22223 (vulnerable proxy/upstream), 22224/22225 (patched)

## Goal
`files-mcp` is a remote MCP server that exposes one read-only tool, `list_files`, backed by an
upstream `files-api`. The vulnerable implementation does what many early MCP servers did: it
takes the client's bearer token and **forwards it upstream**. You'll exploit two consequences:

1. **Audience confusion.** A token Alice issued to a *different* MCP server (`notes-mcp`) works
   at `files-mcp`, because nobody checks `aud`. Whoever runs `notes-mcp` can read Alice's files.
2. **Proxy bypass / confused deputy.** Because `files-api` must accept the tokens clients send
   to the proxy, a token for `files-mcp` works directly at `files-api`, including `DELETE`,
   which the MCP server deliberately doesn't expose. The proxy's policy is decorative.

The MCP Authorization spec (2025-06-18 onward) is explicit: servers **MUST** validate that
access tokens were issued specifically for them (audience, RFC 8707 resource indicators), and
**MUST NOT** pass tokens through to upstream APIs. When a server calls an upstream API it acts
as an OAuth *client* with its own token.

```
 VULNERABLE                                     PATCHED
 host ─T(aud=?)─► files-mcp ─T─► files-api      host ─T1(aud=files-mcp)─► files-mcp
                    no aud check   no aud check                  │ check aud == files-mcp
                                                                 │ exchange T1 → T2 (own identity)
                                                                 ▼
                                                files-api ◄─T2(aud=files-api, azp=files-mcp,
                                                                act=files-mcp, scope=files:read)
                                                   check aud == files-api, azp ∈ {files-mcp}
```

> The `/idp/issue` endpoint on the upstream is a **test fixture** standing in for "an OAuth flow
> completed and issued this token". It isn't part of the attack surface.

## Steps
1. `bash test.sh` to see both attacks succeed against 22222/22223.
2. In `patched/servers.py`, make the proxy reject tokens whose `aud` isn't `files-mcp`, returning
   `401` with a `WWW-Authenticate` header pointing at protected-resource metadata (RFC 9728,
   which the MCP spec uses for discovery).
3. Replace passthrough with `exchange_for_upstream()`: mint/obtain a token with `aud=files-api`,
   `azp=files-mcp`, `act={sub: files-mcp}`, `scope=files:read`, 5-minute TTL.
4. Make `files-api` require `aud == files-api` **and** an allowed `azp`.
5. `bash test.sh`.

<details><summary>Hint: why isn't checking aud at the proxy enough?</summary>

It stops attack 1. Attack 2 never touches the proxy: it goes to `files-api` with a token whose
audience is the proxy. Every resource server has to check that tokens were minted *for it*.
That's the whole point of `aud`.
</details>

<details><summary>Solution</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

See `patched/servers.py`: `MCP_RESOURCE`, the `aud` check in `Proxy.do_POST`,
`exchange_for_upstream()`, and `ALLOWED_UPSTREAM_CLIENTS` in `Upstream.claims()`.
</details>

## Why the patch works
Each token is now valid at exactly one resource. A token stolen from (or given to) one hop
can't be replayed at another, so a compromised or malicious MCP server can only do what *its
own* audience allows. The upstream token's scope is capped at what the MCP server needs, so
even the MCP server can't delete. And `act` records that `files-mcp` acted for Alice, which
matters for Lab 22.3.

**Not covered:** a malicious `files-mcp` operator can still do anything `files:read` allows
for any user who connects (that's inherent: choose servers carefully), and bearer tokens can
still be replayed within their audience and TTL (use DPoP or mTLS to sender-constrain them).

## Detection idea
At every resource server, log and alert on rejected tokens by reason. `wrong audience` with
a valid signature means someone is replaying a token minted for somewhere else, which is rarely
an accident. At the IdP, alert on token-exchange requests from clients asking for audiences
they've never asked for before.

## Running against a real model
No LLM in this lab. It's pure protocol, because token handling is where agent authz is won or
lost. To see it with an agent, point any MCP host that supports remote servers at a
Streamable-HTTP version of `files-mcp` and watch the `Authorization` headers.

## Stretch goals
- Serve `/.well-known/oauth-protected-resource` (RFC 9728) and have the client discover the
  authorization server from the `WWW-Authenticate` header.
- Replace HS256 with ES256 + a JWKS endpoint so `files-api` can verify but not mint.
- Add DPoP to T1 and T2.
