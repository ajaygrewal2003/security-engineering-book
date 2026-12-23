# Lab 11.1 — GraphQL resource exhaustion: depth, cost, aliases and batching

**Difficulty:** ★★★☆☆ · **Time:** 60–90 min · **Port:** 19201 · **Deps:** stdlib

## Goal
`support/minigql.py` is a tiny GraphQL-like engine over a cyclic schema (`User → posts → Post → comments → Comment → author → User → ...`) with 20 users, 100 posts and 500 comments. The vulnerable server parses a query and executes it straight away. Write small requests (100 bytes to 2 KB) that force the server to resolve **more than 25,000 fields** in a single HTTP request, three different ways. Then patch the server so that every one of them is rejected **before any resolver runs**, while normal queries still work.

The server returns `extensions.resolverCalls`, the number of field resolutions it performed. The lab measures *work*, not time, so the result is deterministic. In a real engagement you would watch latency, CPU and database load instead.

```
 query (99 bytes)                              resolver calls
 { users {                                     1
     posts {                                   20         (20 users)
       comments {                              100        (x5 posts)
         author {                              500        (x5 comments)
           posts {                             500
             comments {                        2,500
               author { name } } } } } } }     12,500 + 12,500  ≈ 28,600 total
```
Each level multiplies by the list size. Depth makes it exponential, aliases repeat it side by side, and batching repeats the whole request.

## Setup
```bash
cd modules/11-api-microservices/labs/graphql-cost-limits
python3 vulnerable/server.py 19201 &
curl -s localhost:19201/graphql -d '{"query":"{ users(first: 2) { name posts(first: 1) { title } } }"}'
curl -s localhost:19201/graphql -d '{"query":"{ __schema { types } }"}'     # introspection is on
```

## Steps
1. Use introspection to map the schema. Find the cycle(s): which object types can reach themselves?
2. Write a query that follows the cycle until it costs more than 25,000 resolver calls. Note how small the request is.
3. Suppose the defender adds only a depth limit of 6. Write a query of depth 5 that is still expensive. (Hint: aliases.)
4. Suppose the defender adds a depth limit and a per-operation cost limit of 2,000. Get past both. (Hint: send a JSON array.)
5. Patch `patched/server.py` so all three attacks fail **at validation time** with `resolverCalls = 0`, while `users(first: 5) { ... }` with nested posts and comments still works. Also turn off introspection and make `User.email` visible only to its owner (`X-User-Id`).
6. Run `bash test.sh`.

<details><summary>Hint 1: cost model</summary>
Walk the parsed document once with a running <code>multiplier</code>. Each field costs <code>multiplier</code>. When you descend into a list field, multiply by its <code>first</code> argument, or by the schema's <code>assumed_size</code> when <code>first</code> is missing. The total is an upper bound on resolver calls, so you can reject before executing.
</details>

<details><summary>Hint 2: batches</summary>
Limits that apply "per operation" are multiplied by the number of operations in a batch. Cap the batch size and apply the alias and cost budgets to the <em>sum</em> over the batch. Validate every operation before executing any of them.
</details>

## Solution
**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show the solution</summary>

```python
def analyze(selections, type_name="Query", depth=1, multiplier=1):
    max_depth, aliases, cost = depth, 0, 0
    for f in selections:
        if f.name.startswith("__") and not INTROSPECTION:
            raise GraphQLError("introspection is disabled")
        spec = SCHEMA[type_name].get(f.name)
        if spec is None:
            raise GraphQLError(f"Cannot query field '{f.name}' on type '{type_name}'")
        aliases += 1 if f.alias else 0
        cost += multiplier
        if spec["kind"] == "scalar" or f.selections is None:
            continue
        size = 1
        if spec["kind"] == "list":
            first = f.args.get("first")
            size = spec["assumed_size"] if first is None else first   # first validated to 1..MAX_PAGE
        d, a, c = analyze(f.selections, spec["type"], depth + 1, multiplier * size)
        max_depth, aliases, cost = max(max_depth, d), aliases + a, cost + c
    return max_depth, aliases, cost

# handle(): batch <= 3; for each op: size <= 4 KB, parse, depth <= 6;
# then SUM(aliases) <= 5 and SUM(cost) <= 2000; only then execute.
```
See `patched/server.py` for the full version, including the `first` range check and the field-level authorization switch.
</details>

## Why the patch works
All three attacks are about the ratio between request size and server work. The patch computes an upper bound on that work from the document alone, so the decision costs O(size of the query) and is made before a single resolver or database call. The depth limit stops cycles from compounding, the alias cap stops one field being repeated side by side, the cost budget catches everything else that multiplies (wide lists, large `first`), and the batch rules stop the request-level multiplier. Each limit on its own is bypassable; the lab's exploit shows exactly how.

**Not covered:**
- A static cost model is only as good as its list-size assumptions. If a resolver ignores `first`, or a list field has no `assumed_size`, the bound is wrong. Enforce `first` in the resolver too (or use connection-style pagination with a hard server-side cap).
- Expensive *single* resolvers (a full-text search, a report) need per-field weights, not just 1.
- Fragments and fragment cycles (`...A` inside `A`), directives (`@include` tricks) and very long field names or argument lists need parser-level limits. Real servers (graphql-js) reject fragment cycles in validation.
- Cost limits stop one expensive request. They don't stop 10,000 cheap ones: pair them with a per-client **cost budget per minute** (GitHub's GraphQL API does exactly this) and the rate limiting of Lab 11.3.
- Aliases are also used to brute-force: 500 `login(otp: "...")` mutations in one request count as one request to a naive rate limiter. The alias cap plus rate limiting by *operation*, not HTTP request, covers that.

## Detection idea
- Log the computed cost, depth, alias count and batch size for every operation, with the client identity. Alert on clients whose p99 cost suddenly rises, or who repeatedly hit validation rejections (someone is probing your limits).
- Alert on `__schema`/`__type` queries in production: legitimate clients don't introspect.
- Compare executed resolver counts with the static estimate. A big gap means a resolver ignores pagination.

## Stretch goals
1. Add **persisted queries**: the server accepts `{"id": "<sha256>"}` only for hashes in an allowlist generated at build time, and rejects free-form queries in production. Which of the limits above can you then drop? (Answer: arguably none for defense in depth, but the attack surface shrinks to the queries you shipped.)
2. Add per-field weights (`posts` costs 2 because it hits another table) and a per-client cost budget refilled like a token bucket.
3. Add fragments to the parser and detect fragment cycles.
4. Port the cost analysis to a real server: `graphql-armor` (Escape) for Apollo/Envelop, or `graphql-java`'s `MaxQueryComplexityInstrumentation`.
