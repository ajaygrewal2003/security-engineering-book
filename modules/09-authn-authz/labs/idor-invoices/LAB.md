# Lab 09.2 — IDOR / BOLA: reading other customers' invoices

**Difficulty:** ★☆☆☆☆ · **Time:** 30 min · **Port:** 19092 · **Deps:** stdlib

## Goal
`GET /invoices/<id>` checks that you are logged in (authentication) but not that the invoice is yours (authorization). As alice, enumerate ids and read bob's invoices and IBAN. Fix it with an ownership check that is part of the query, and return the same 404 for "doesn't exist" and "not yours".

This is OWASP API Security Top 10 #1, **Broken Object Level Authorization (BOLA)**, and the single most common serious API bug in bug bounty programs.

## Setup
```bash
cd modules/09-authn-authz/labs/idor-invoices
python3 vulnerable/server.py 19092 &
TOK=$(curl -s localhost:19092/login -d '{"user":"alice","password":"alice-pw"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
curl -s localhost:19092/invoices -H "Authorization: Bearer $TOK"
curl -s localhost:19092/invoices/1003 -H "Authorization: Bearer $TOK"
```

## Steps
1. List your own invoices. Note the id pattern.
2. Enumerate neighbouring ids. Which responses tell you an id exists even when you can't read it? (Compare 403 against 404 in your own design.)
3. Patch: put the ownership predicate in the query. Run `bash test.sh`.
4. Think: would switching ids to UUIDv4 have fixed this? Where do object ids leak? (URLs shared in email, `Referer`, logs, other API responses, browser history.)

<details><summary>Hint</summary>
For each object a handler loads, ask: "<em>which</em> subject is allowed to perform <em>this action</em> on <em>this object</em>, and where in this code path is that checked?" If the answer is "the UI only shows your own ids", it isn't checked.
</details>

## Solution
**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show the solution</summary>

```python
row = DB.execute("SELECT id, customer, amount, iban FROM invoices WHERE id = ? AND owner = ?",
                 (invoice_id, caller)).fetchone()
if not row:
    return 404
```
</details>

## Why the patch works
The authorization decision is made in the same statement that fetches the data, so no code path can return the object without the check, including future handlers that copy this query. Returning 404 for both cases stops existence probing.

**Not covered:** other actions on the same object (PUT/DELETE/export endpoints need the same check), nested resources (`/customers/1/invoices/1003`, where the check must cover the *leaf* object, not only the parent), and batch endpoints (`/invoices?ids=1,2,3`). At scale, centralize the check: a policy function (`authorize(user, "read", invoice)`), ORM-level row scoping (`Invoice.objects.for_user(u)`), PostgreSQL row-level security, or a ReBAC service (see the chapter).

## Detection idea
- One principal requesting many distinct object ids of the same type in a short window, with a high 403/404 ratio (enumeration).
- Successful reads where `object.owner != caller` (log both fields), which should be zero after the fix, so alert on any.
- Authorization unit tests generated per route: "user A can't read B's X" for every resource type.

## Stretch goals
1. Add `PATCH /invoices/<id>` and `DELETE` and make sure they share one authorization function.
2. Add an "accountant" role that may read invoices of the companies they're assigned to. Model it as a relationship (`accountant_of(company)`) rather than a role.
3. Implement the same rule with SQLite views or (if you have PostgreSQL) row-level security policies.
