# Lab 10.3 — Race condition: double spend with threads

**Difficulty:** ★★☆☆☆ · **Time:** 45–60 min · **Port:** 19105 · **Deps:** stdlib (`sqlite3`, `threading`)

## Goal
Alice's wallet holds 100. `POST /withdraw amount=100` reads the balance, runs a ~50 ms fraud check, then writes `balance_read - amount`. Fire 25 withdrawals at the same instant and withdraw far more than 100. Then fix it with an atomic conditional update inside a write transaction, plus idempotency keys.

```
 t=0   req1: SELECT balance → 100        req2: SELECT balance → 100      ... req25: → 100
 t=50  req1: 100>=100 ✔ UPDATE=0, pay    req2: 100>=100 ✔ UPDATE=0, pay  ... req25: pay
       → 25 payouts of 100 from a balance of 100 (the final balance even looks "correct": 0)
```

## Setup
```bash
cd modules/10-server-side/labs/race-double-spend
python3 vulnerable/server.py 19105 &
SERVER=$!
curl -s localhost:19105/state
( for i in $(seq 10); do curl -s -X POST localhost:19105/withdraw -d amount=100 & done; wait )
curl -s localhost:19105/state
kill $SERVER        # restart the server to reset the balance to 100
```
The `( ... ; wait )` subshell matters: a bare `wait` in this shell would also wait for the background server, which never exits, so the line would hang.

## Steps
1. Read `withdraw()` and mark the *check* and the *act*. What can happen between them?
2. Write the exploit with `threading.Barrier` so all requests start together. Note that the final balance is 0, which looks fine. Why is the `payouts` table the real evidence? (Many race bugs are invisible in the "current state" and only show up in ledgers.)
3. Patch: make check-and-act one atomic database operation, and keep slow work out of the critical section. Add `Idempotency-Key` support.
4. Run `bash test.sh` a few times. Race tests should be reliable, not lucky.

<details><summary>Hint 1</summary>
<code>UPDATE wallets SET balance = balance - :amt WHERE id = :id AND balance &gt;= :amt</code> evaluates the condition and writes under the database's row/table lock. Check <code>rowcount</code> to see whether it happened.
</details>

<details><summary>Hint 2</summary>
A Python <code>threading.Lock</code> would also fix *this* lab, but it breaks as soon as you run two server processes or two hosts. Push the invariant into the shared resource (the database) or use a distributed lock with fencing tokens.
</details>

## Solution
**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show the solution</summary>

```python
fraud_check()                                   # outside the critical section
c.execute("BEGIN IMMEDIATE")
cur = c.execute("UPDATE wallets SET balance = balance - ? WHERE id = 'alice' AND balance >= ?", (amt, amt))
if cur.rowcount != 1:
    c.execute("ROLLBACK"); return 409
c.execute("INSERT INTO payouts (wallet, amount, idem_key) VALUES ('alice', ?, ?)", (amt, key))
c.execute("COMMIT")
```
Plus a `CHECK (balance >= 0)` constraint and a `UNIQUE` idempotency key as database-level backstops.
</details>

## Why the patch works
The invariant "never pay out more than the balance" is enforced by a single statement that the database executes atomically. Concurrent requests serialize on the write lock, and each re-evaluates `balance >= amount` against the *current* value. The payout record is written in the same transaction, so the money movement and the ledger can't diverge. Idempotency keys make retries safe.

**Not covered:** races across *different* resources (e.g. a coupon table and an orders table) need a transaction covering both, or `SELECT ... FOR UPDATE` in databases that support it. Cross-service races need sagas or outbox patterns with idempotent consumers. Limit-per-user races (e.g. "one free trial per account") need unique constraints, not "check if exists then insert".

## Detection idea
- Ledger reconciliation: sum of payouts versus balance changes. Any mismatch is a page-the-on-call event.
- Many identical state-changing requests from one session within a few milliseconds (the burst signature of race exploitation).
- Database: unique-constraint violations and serialization failures on financial tables, logged and counted.

## Stretch goals
1. Fix it with a Python lock and show it fails when you run two server processes on one database file.
2. Implement optimistic concurrency: a `version` column, `UPDATE ... WHERE version = ?`, retry on conflict.
3. Recreate a "limit overrun" race on a coupon: "each coupon can be redeemed once". Fix it with a unique constraint.
