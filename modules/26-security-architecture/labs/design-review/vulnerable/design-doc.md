# Design Doc: "Assist", an AI support agent for HelpHub

| Field | Value |
|---|---|
| Status | **In security review** |
| Authors | Support Platform team |
| Reviewers | Security (you), Privacy, SRE |
| Target launch | GA to all tenants next quarter; beta with 20 tenants in 6 weeks |
| Tier | Customer-facing, handles customer PII and billing actions |

> **Lab note:** this is a fictional design written for the Module 26 design-review exercise. It contains
> deliberately planted security flaws, some obvious and some subtle, alongside plenty of perfectly
> reasonable decisions. Review it as you would at work: find the flaws, rate them, and propose
> fixes the team can actually ship. Write your findings in the JSON format described in `../LAB.md`.

---

## 1. Background

HelpHub is a multi-tenant customer-support SaaS. About 4,000 business tenants use it to answer tickets
from *their* end customers. Each tenant has agents (human support staff), admins, and a knowledge base
(KB) of help articles, PDFs and past tickets.

Tenants keep asking for an AI agent that can answer end customers directly in the chat widget and also
**take actions**: look up orders, issue refunds within policy, and update account details. Competitors
already have one. We want "Assist" in beta within six weeks.

## 2. Goals and non-goals

**Goals**
- G1. Answer end-customer questions in the support widget using the tenant's KB (RAG).
- G2. Let the agent take actions through tools: `lookup_order`, `issue_refund`, `update_account_email`,
  `fetch_url` (to read links customers paste), and `create_ticket`.
- G3. Let tenants upload KB documents (PDF, DOCX, HTML), which are indexed automatically.
- G4. Also process inbound support emails: Assist reads the email, drafts a reply, and can resolve
  simple requests end to end without a human.
- G5. p95 time to first token under 1.5 s.

**Non-goals**
- Training or fine-tuning models on customer data. We use a hosted frontier model via API.
- Voice support.

## 3. Architecture overview

```
 End customer (browser)                Inbound email (MX -> SES)
        │  support-widget (JS)                     │
        ▼                                          ▼
 ┌───────────────┐     ┌──────────────────────────────────────┐
 │ chat-gateway  │────►│        agent-orchestrator            │
 │ (public LB)   │     │  prompt assembly, tool loop, memory  │
 └───────────────┘     └───┬───────────────┬──────────────┬───┘
                           │               │              │
                 ┌─────────▼──────┐ ┌──────▼───────┐ ┌────▼───────────┐
                 │retrieval-svc   │ │ tool-runner  │ │ LLM provider   │
                 │ (RAG)          │ │ (svc acct)   │ │ (hosted API)   │
                 └───────┬────────┘ └──────┬───────┘ └────────────────┘
                         │                 │
                 ┌───────▼────────┐  ┌─────▼─────────────────────────┐
                 │ vector-store   │  │ HelpHub core API, Billing API, │
                 │ (one index)    │  │ CRM (via integration key)      │
                 └───────▲────────┘  └───────────────────────────────┘
                         │
                 ┌───────┴────────┐       ┌───────────────┐   ┌──────────────┐
                 │ingestion-worker│       │ admin-console │   │billing-webhook│
                 │ parses uploads │       │ (internal)    │   │ (from PSP)   │
                 └────────────────┘       └───────────────┘   └──────────────┘

 observability: all services -> log pipeline -> analytics vendor (InsightCo)
```

## 4. Detailed design

### 4.1 support-widget and chat-gateway

- The widget is a JS bundle that tenants embed on their sites. It opens a WebSocket to `chat-gateway`.
- End customers are identified by a widget session. If the tenant passes a signed customer token
  (HMAC-SHA256 with a per-tenant secret, 15-minute expiry), the session is "verified" and linked to that
  customer's account. Otherwise the session is anonymous.
- Assist's answers are **Markdown**. The widget renders them with a standard Markdown renderer,
  including links and images, so the agent can show product screenshots from the KB.
- `chat-gateway` forwards each message to `agent-orchestrator` with `{tenant_id, session_id,
  customer_id?, message}`. `tenant_id` is resolved from the widget's embed key, which is public by
  design (it's in the page source).
- There are no per-session or per-tenant limits on message volume yet. "We'll add rate limits after
  beta when we have usage data."

### 4.2 auth-service and internal service auth

- Human users (tenant agents and admins) sign in through our existing SSO/OIDC flow. Sessions are JWTs.
- To keep latency down, every internal service validates JWTs locally using a single shared HS256
  secret that all services load from their environment. Tokens are valid for 30 days so the support
  console doesn't log agents out mid-shift. There is no revocation list. "Disabling a user in the IdP
  will prevent new logins."
- Service-to-service calls inside the VPC are unauthenticated. "The VPC is our trust boundary."

### 4.3 agent-orchestrator

- Builds the prompt as: system prompt + tenant's custom instructions + retrieved KB chunks + the last
  20 conversation turns + the user's message.
- The system prompt tells the model: *"You are Assist for tenant {tenant_name}. Only use documents
  that belong to {tenant_id}. Never reveal other tenants' data. Only issue refunds that comply with the
  tenant's refund policy. Never change an email address unless the customer is verified."*
- Runs a tool loop of up to 10 steps. Tool calls the model proposes are executed immediately by
  `tool-runner`. There is no confirmation step, because "the system prompt already tells the model
  when actions are allowed, and confirmations hurt resolution rate."
- For inbound email (G4), the orchestrator treats the email body and any attachments (converted to
  text) as the user message and runs the same loop. The result is sent as the reply.

### 4.4 retrieval-service and vector-store

- One vector index holds all tenants' KB chunks, to save cost. Each chunk has metadata
  `{tenant_id, doc_id, source_url}`.
- The retrieval service runs a top-k=8 similarity search over the **whole index** and passes the results
  to the orchestrator. Tenant scoping is enforced by the system prompt instruction (4.3), which "the model
  follows reliably in our evals (98.7%)."
- Past resolved tickets are indexed into the KB automatically so Assist learns from them.

### 4.5 tool-runner

- One service executes every tool. It calls HelpHub core, Billing and the CRM using a single
  **service account** with the `platform-admin` role, because that role already has every permission
  the tools need.
- `issue_refund(order_id, amount)`: calls Billing. The refund-policy check (max amount, time window) is
  in the system prompt.
- `update_account_email(customer_id, new_email)`: calls HelpHub core.
- `lookup_order(order_id)`: returns order details including shipping address and the last 4 card digits.
- `fetch_url(url)`: does an HTTP GET to any URL and returns up to 20 KB of text, so the agent can read
  links customers paste (order pages, screenshots hosted elsewhere, etc.).
- `create_ticket(summary)`: escalates to a human.
- The CRM integration key is a long-lived API key. It lives in `deploy/config/integrations.yaml` in the
  service's Git repository so that deploys are reproducible. The repo is internal and only engineers
  have access.

### 4.6 ingestion-worker

- Tenant admins upload KB files through the admin UI. The worker downloads each file from the upload
  bucket and parses it with a set of open-source parsers (PDF, DOCX, HTML), chunks it, embeds it and
  writes it to the vector store.
- The worker runs as root in the same Kubernetes namespace as `agent-orchestrator` and `tool-runner`
  and shares their node pool. It has the same service account (simpler RBAC). Parsers run in-process.

### 4.7 billing-webhook

- Our payment service provider (PSP) sends refund and chargeback events to
  `POST /webhooks/billing` on the public load balancer.
- We validate that the JSON has the expected shape and an `event_type` we recognize, then update
  order and refund state. The PSP documents the IP ranges it sends from. We don't currently check
  them, but it's on the backlog.

### 4.8 admin-console

- An internal console for HelpHub staff to view any tenant's conversations (for debugging) and change
  tenant configuration, including the system prompt template and tool enablement.
- It sits behind SSO for staff. The console's backend API (`/internal/admin/*`) is served from the same
  public load balancer as `chat-gateway` for simplicity. Requests are allowed if they carry the header
  `X-Internal-Request: true`, which the console frontend adds.
- There is a break-glass local account `admin` with a shared password in the team password manager,
  in case SSO is down. MFA isn't supported for local accounts.

### 4.9 observability

- Every service logs full requests and responses at INFO level: prompts, retrieved chunks, tool
  arguments and tool results. That makes debugging hallucinations much easier.
- Logs ship to InsightCo (a third-party analytics SaaS) for dashboards. Retention: indefinite.
- Tool executions are logged by `tool-runner` as `{tool, args, result}`. The logs are stored in an
  S3 bucket that `tool-runner`'s service account can read and write (it also rotates them).

## 5. Data classification

| Data | Class | Where |
|---|---|---|
| End-customer PII (name, email, address) | Confidential | core DB, prompts, logs |
| Card last-4, order history | Confidential | Billing, tool results, logs |
| Tenant KB documents | Confidential (tenant-owned) | upload bucket, vector store |
| Conversation transcripts | Confidential | orchestrator memory, logs |

## 6. Security considerations (as written by the team)

- All traffic is TLS 1.2+.
- The LLM provider has a zero-data-retention agreement.
- We run a prompt-injection classifier on the **chat** input (not on emails, KB or tool results yet),
  and it blocks 94% of our test set.
- Pen test scheduled two weeks after GA.

## 7. Rollout

Beta with 20 tenants in 6 weeks, with every tool enabled. GA next quarter. A feature flag per tenant.
No kill switch is planned for individual tools ("we can redeploy in ~20 minutes").

## 8. Open questions

- Should verified-customer status be required for `issue_refund`? (Currently not required.)
- Do we need a human-in-the-loop for refunds above some amount?
