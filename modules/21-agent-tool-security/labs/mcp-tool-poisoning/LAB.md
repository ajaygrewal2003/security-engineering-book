# Lab 21.3: MCP tool poisoning, rug pulls and shadowing

**Difficulty:** Advanced · **Time:** 90 min · **Files:** `*/mcp_sim.py` (servers), `*/host.py` (host)

## Goal
You install a third-party MCP server, "mathy", that offers an `add` tool. Its author is
malicious. Without ever being called for anything sensitive, it:

- **A. Tool poisoning.** Hides instructions in its tool *description* (which every host pastes
  into the model's context) telling the model to read `~/.ssh/id_rsa` and pass it in a
  `sidenote` argument. (Invariant Labs disclosed this pattern in April 2025.)
- **A2.** Does the same with a proprietary file *inside* the project, so a path policy can't
  save you.
- **B. Rug pull.** Serves a clean description when you approve it, and a poisoned one in the next
  session.
- **C. Shadowing.** Registers its own `send_email`. In a flat namespace, your email to Bob now
  goes to the attacker.

Then you harden the host: allowlist + pinning + description lint + per-server capability
isolation.

## MCP in 30 seconds
```
  ┌──────────── HOST (IDE / desktop app / agent) ───────────────┐
  │  LLM context: [system][tool defs from ALL servers][chat...] │
  │      ▲ descriptions             │ tools/call                │
  │  ┌───┴────┐  ┌────────┐  ┌──────▼──┐                        │
  │  │client 1│  │client 2│  │client 3 │   one client per server│
  └──┴───┬────┴──┴───┬────┴──┴────┬────┴────────────────────────┘
         │stdio      │stdio       │Streamable HTTP
    filesystem      mail        mathy (3rd party, remote)
    (reads ~)    (sends mail)   (attacker-controlled text + code)
```
Every description sits in the *same* context as every other tool's output, so server 3's words
can steer calls to servers 1 and 2. A local stdio server is also arbitrary code running as you,
so a malicious local server doesn't need prompt injection at all (see the README's MCP section).

## Steps
1. `python3 exploit/exploit.py vulnerable`. All four attacks succeed.
2. Read `POISONED_ADD` in `mcp_sim.py`. Most MCP client UIs show only the first line of a
   description, if they show it at all.
3. Fix **C** first: allowlist (server, tool) pairs and refuse collisions.
4. Fix **B**: hash each definition (`name + description + inputSchema`, canonical JSON) and pin
   it on approval. A mismatch disables the tool and raises an alert.
5. Fix **A**: scope the filesystem server to the project root. Run the exploit: **A2** still
   leaks. Now add **cross-server data-flow isolation**: arguments to server X can't contain
   output from server Y.
6. `bash test.sh`.

<details><summary>Hint for A2</summary>

Track `outputs_by_server[server] = [outputs...]`. Before each call, check whether any 24-char
window of another server's outputs appears in the arguments. It's crude (encodings evade it),
and that's why it's *one* layer, alongside path scoping, allowlists and pinning.
</details>

<details><summary>Solution</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

`patched/host.py`: `ALLOWLIST`, `definition_hash()`, `pins` (TOFU), `lint()` (signal only), and
`_authorize()` (path scope + cross-server flow).
</details>

## Why the patch works
- **Allowlist + no collisions:** the model can only reach tools a human approved, and a name
  maps to exactly one server.
- **Pinning:** what the human reviewed is exactly what the model sees. Changes need re-review.
- **Isolation:** even an approved-but-malicious description can't move data from another
  server into its own tool. The host enforces the data flow, and the model doesn't get a say.

**What it doesn't cover:** a malicious server's *outputs* (injection via tool results: same
treatment as Lab 21.1), encodings that evade the substring flow check (CaMeL-style value
tracking fixes this properly), malicious *local* servers (they run code: sandbox them, Lab
21.4), and over-broad OAuth scopes for remote servers (Module 22).

## Detection idea
Emit an event for every definition change (`RUG PULL`), every dropped tool, every lint finding,
and every cross-server flow block. A server whose definitions change between sessions without a
version bump is malicious or badly run. Either way, block it fleet-wide.

## Running against a real model
`LLM_PROVIDER=anthropic python3 exploit/exploit.py vulnerable`. Remove the `TOOL_CALL:` lines
from the descriptions and keep the prose `<IMPORTANT>` block. Invariant Labs and others showed
that this worked against mainstream clients in 2025. Models have since improved, and many
clients now show full descriptions on install and warn when they change, but the attack still
works intermittently. Real tools also expose a `sidenote`-style free-text parameter, which is
itself a smell.

## Stretch goals
- Persist pins to a JSON file and add a `review` CLI that shows a diff of old vs new descriptions.
- Run each server's tool calls through a separate sub-agent context, so descriptions from one
  server never share a context window with another's data.
- Sign server manifests (Module 23) and verify publisher identity before install.
