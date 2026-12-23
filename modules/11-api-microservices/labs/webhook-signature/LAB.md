# Lab 11.2 — Webhook signatures: forgery, replay and stale replay

**Difficulty:** ★★☆☆☆ · **Time:** 45–60 min · **Port:** 19202 · **Deps:** stdlib (`hmac`, `hashlib`)

## Goal
A payments provider (`support/provider.py`, modelled on Stripe) sends `payment.succeeded` events to your receiver, which credits the customer's balance. Each delivery is signed:

```
POST /webhook
Webhook-Signature: t=1797795292,v1=5f2c...e9      v1 = hex(HMAC-SHA256(secret, "1797795292." + raw_body))
{"id":"evt_3948a1b2c823409e","type":"payment.succeeded","created":1797795292,"data":{"account":"acct_1","amount":50}}
```

The vulnerable receiver has four bugs. Exploit three of them to credit money with no payment:
1. **forge**: send an event you wrote yourself.
2. **replay**: capture one genuine signed delivery (from a proxy log, a debug log or a shared request bin) and send it again.
3. **stale**: replay a delivery captured an hour ago, to a receiver that has just restarted.

Then patch the receiver so all three fail while genuine deliveries, including deliveries signed during a **key rotation**, still work.

```
 provider ──signed delivery──► receiver            attacker
     │                            ▲  ▲  ▲               │
     │                            │  │  └── forged, no header ─────┤  bug 1
     └──── copy in a log ─────────┼──┼──────────────────► captured │
                                  │  └── same bytes, again ────────┤  bug 3 (no replay cache)
                                  └───── same bytes, 1h later ─────┘  bug 2 (t never checked)
```

## Setup
```bash
cd modules/11-api-microservices/labs/webhook-signature
python3 vulnerable/server.py 19202 &
curl -s localhost:19202/balance
curl -s localhost:19202/webhook -d '{"id":"evt_x","type":"payment.succeeded","data":{"account":"acct_1","amount":7}}'
curl -s localhost:19202/balance
```

## Steps
1. Read `do_POST` in `vulnerable/server.py`. When does it verify the signature at all?
2. **forge:** credit `acct_1` with an unsigned event. Try a garbage signature too: why does that one fail while no signature succeeds?
3. **replay:** use `provider.delivery()` to produce a genuine delivery (you are playing the provider here), POST it, then POST the same bytes and headers again. What does the signature prove, and what doesn't it prove?
4. **stale:** sign an event with `ts = now - 3600` and deliver it. The timestamp is inside the MAC, so why is it accepted?
5. Patch `patched/server.py`:
   - require the header; parse `t` and **all** `v1=` entries with length bounds
   - reject if `|now - t| > 300`
   - compute HMAC-SHA256 over `f"{t}.".encode() + raw_body` and compare with `hmac.compare_digest`, against every active secret (current and previous)
   - after verification, atomically claim the event id in a replay cache that outlives the tolerance window; on a duplicate return 200 but don't process
6. Run `bash test.sh`. It runs each attack against a fresh server for both versions, plus a functional check (current secret, previous secret, two signatures in one header, tampered body).

<details><summary>Hint 1: what a MAC proves</summary>
An HMAC proves that <em>someone holding the secret</em> produced these exact bytes at some point. It says nothing about <em>when</em> or <em>how many times</em> they should be accepted. Freshness (timestamp) and uniqueness (replay cache) are separate properties you have to add.
</details>

<details><summary>Hint 2: why both a timestamp and a cache</summary>
The cache alone must remember every event forever (and it is empty after a restart or on another replica). The timestamp alone allows unlimited replays inside the 5-minute window. Together, the cache only needs to remember events for the tolerance window, and anything older is rejected by the clock.
</details>

## Solution
**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show the solution</summary>

```python
def verify(headers, body, now):
    h = headers.get("Webhook-Signature")
    if not h or len(h) > 1024:
        return "missing signature"
    ts, sigs = None, []
    for part in h.split(","):
        k, _, v = part.strip().partition("=")
        if k == "t" and v.isdigit() and len(v) <= 12:
            ts = int(v)
        elif k == "v1" and len(v) == 64:
            sigs.append(v)
    if ts is None or not sigs:
        return "malformed signature header"
    if abs(now - ts) > TOLERANCE:                       # 300 s
        return "timestamp outside tolerance"
    signed = f"{ts}.".encode() + body                   # raw bytes, never re-serialized JSON
    for secret in SECRETS:                              # [current, previous] during rotation
        expected = hmac.new(secret, signed, hashlib.sha256).hexdigest()
        if any(hmac.compare_digest(expected, s) for s in sigs):
            return None
    return "bad signature"

# in do_POST, after verify() and json.loads():
if not REPLAY.claim(event["id"], now):                  # Redis: SET evt:<id> 1 NX EX 600
    return self._send(200, {"status": "duplicate ignored"})
```
</details>

## Why the patch works
- **Forgery:** verification is mandatory and fails closed, so an attacker without the secret can't produce an accepted delivery. `compare_digest` removes the timing side channel on the comparison.
- **Replay inside the window:** the event id is claimed atomically after verification. The id is inside the signed body, so the attacker can't change it without breaking the MAC.
- **Stale replay:** `t` is inside the MAC and is now compared with the clock, so a capture older than 5 minutes is useless, even if the replay cache was lost.
- **Rotation:** the receiver accepts any active secret and the provider can send one `v1=` per secret, so you can roll keys without dropping deliveries.

**Not covered:**
- The in-memory replay cache is per-process. With several replicas, or after a restart, a replay inside the 5-minute window to a different instance succeeds. Use a shared store (`SET key 1 NX EX ttl` in Redis) or, better, make processing idempotent in the database (a `UNIQUE` constraint on `event_id` inserted in the same transaction as the balance change).
- Claiming the id *before* processing means a crash between claim and credit loses the event. The database-transaction version above fixes that too.
- Clock skew: if your servers' clocks drift by minutes, genuine deliveries fail. Run NTP and alert on tolerance rejections.
- A leaked secret defeats everything. Store it in a secret manager, use one secret per endpoint, rotate on any suspicion, and don't log signature headers alongside bodies.
- The receiver should also treat the event as a *notification*, not as truth. For money, fetch the payment from the provider's API by id before crediting ("verify by callback"), which also defeats a leaked secret.

## Detection idea
- Count rejections by reason (`missing signature`, `bad signature`, `timestamp outside tolerance`, `duplicate`). A spike in `missing`/`bad` is someone probing the endpoint. `duplicate` from a non-provider IP is a replay attempt.
- Alert when a delivery comes from outside the provider's published IP ranges (as a signal, not a control: IP allowlists alone are weak).
- Reconcile webhook-driven credits against the provider's API daily.

## Stretch goals
1. Replace the in-memory cache with SQLite and a `UNIQUE(event_id)` constraint written in the same transaction as the credit. Show it survives a restart.
2. Implement asymmetric signatures (Ed25519 via `cryptography`, like Standard Webhooks' `v1a`) so the receiver holds no secret that could forge events.
3. Write the provider-side rotation: generate a new secret, sign with both for 24 hours, then drop the old one. Script the receiver's config change.
4. Run two receiver processes behind a round-robin proxy and show the in-memory replay cache fails.
