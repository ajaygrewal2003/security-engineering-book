# Lab 08.3 — Prototype pollution in a Node deep-merge

**Difficulty:** ★★★☆☆ · **Time:** 45–60 min · **Port:** 19083 · **Deps:** Node 18+ (`node` on PATH or `/opt/node22/bin/node`), Python 3 for the exploit

## Goal
A settings service merges the JSON body of `POST /api/settings` into a settings object with a hand-rolled `deepMerge`. The admin check reads `session.isAdmin` from a fresh plain object. Pollute `Object.prototype` so **every** object in the process inherits `isAdmin: true`, then read `/api/admin`. Fix the merge, and fix the authorization check so it no longer trusts inherited properties.

## Background in 30 seconds
```
const s = { user: "guest" };          s ──[[Prototype]]──► Object.prototype ──► null
s.isAdmin   // not an own property → JS looks it up on Object.prototype
obj["__proto__"]                      // accessor on Object.prototype: returns the prototype itself
JSON.parse('{"__proto__": {...}}')    // creates an OWN data property literally named "__proto__"
deepMerge(target, that)               // target["__proto__"] → Object.prototype → merged into!
```

## Setup
```bash
cd modules/08-client-side/labs/prototype-pollution-merge
node vulnerable/server.js 19083 &          # or /opt/node22/bin/node
curl -s localhost:19083/api/admin
curl -s -X POST localhost:19083/api/settings -H 'Content-Type: application/json' -d '{"__proto__":{"isAdmin":true}}'
curl -s localhost:19083/api/admin
```

## Steps
1. In a `node` REPL, reproduce it with `deepMerge({}, JSON.parse('{"__proto__":{"x":1}}')); ({}).x`. Why does an object literal `{__proto__: {...}}` (not via JSON.parse) behave differently?
2. Try the `constructor.prototype` path. Why does *this* merge not follow it, when lodash's did? (Look at what `isObject` returns for functions.)
3. Fix `merge.js` (key filtering, own keys only, plain objects only, null-prototype intermediates) **and** fix `isAdmin()` to require an own property.
4. Run `bash test.sh`. It first runs `exploit/unit_merge.js`, which checks both merges in fresh processes, then the HTTP exploit.

<details><summary>Hint 1</summary>
Pollution is process-wide and persistent until restart. In a real app, the gadget doesn't have to be an auth check. Polluted options objects have turned into RCE (e.g. <code>shell</code>/<code>env</code>/<code>NODE_OPTIONS</code> reaching <code>child_process.spawn</code>, or template engines' <code>outputFunctionName</code> in EJS).
</details>

<details><summary>Hint 2</summary>
<code>for...in</code> iterates inherited enumerable keys too. <code>Object.keys</code> only gives own keys. Neither removes <code>"__proto__"</code> when it's an own key created by JSON.parse, so you need an explicit denylist for the three magic names <em>and</em> structural safety.
</details>

## Solution
**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show the solution</summary>

```js
const FORBIDDEN = new Set(['__proto__', 'constructor', 'prototype']);
function deepMerge(target, source) {
  for (const key of Object.keys(source)) {
    if (FORBIDDEN.has(key)) continue;
    const value = source[key];
    if (isPlainObject(value)) {
      const existing = Object.prototype.hasOwnProperty.call(target, key) ? target[key] : undefined;
      target[key] = deepMerge(isPlainObject(existing) ? existing : Object.create(null), value);
    } else target[key] = value;
  }
  return target;
}
function isAdmin(s) { return Object.hasOwn(s, 'isAdmin') && s.isAdmin === true; }
```
</details>

## Why the patch works
The only way to reach `Object.prototype` from a plain object via property names is through `__proto__`, or through `constructor` then `prototype`. The merge refuses to traverse those names, only reads own keys, and only recurses into plain objects, so it can't climb the prototype chain. Null-prototype intermediates have no chain to climb at all. Separately, the authorization check now ignores inherited properties. That fixes the *gadget* even if some other library pollutes.

**Not covered:** other pollution sources such as query-string parsers (`qs` with `a[__proto__][x]=1` in old versions), `Object.assign` into an object that's later spread, and path-setters (`_.set(obj, userPath, v)`, `dot-prop`). Hardening options: `Object.freeze(Object.prototype)` at startup (can break libraries, so test it), `node --disable-proto=delete` (removes the `__proto__` accessor), using `Map` for user-keyed data, and schema validation that rejects unknown keys.

## Detection idea
- Request bodies or query strings containing `__proto__`, `constructor[prototype]`, or `constructor.prototype`.
- Runtime canary: periodically check `Object.prototype` for unexpected own properties (`Object.getOwnPropertyNames(Object.prototype)` versus a startup snapshot) and alert.
- SCA: known-vulnerable merge/set libraries (lodash < 4.17.21, minimist < 1.2.6, etc.).

## Stretch goals
1. Change `isObject` to also treat functions as objects, then make the `constructor.prototype` payload work.
2. Find an RCE gadget: add a `child_process.spawn('ls', [], opts)` call where `opts` is a fresh `{}`, and pollute `shell` / `env` / `argv0`. (Recent Node versions removed some of these gadgets; see the Node security releases.)
3. Client-side variant: pollute via `location.search` parsing and find a gadget in a DOM library that turns a polluted property into `innerHTML`.
