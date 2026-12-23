# Lab 09.4 — Mass assignment: `is_admin` from the request body

**Difficulty:** ★☆☆☆☆ · **Time:** 30 min · **Port:** 19094 · **Deps:** stdlib

## Goal
Signup and profile update copy the request JSON straight into the user record. Send fields the UI never exposes (`is_admin`, `credits`, `email_verified`) and become admin. Fix it with per-operation input schemas (DTOs) that allowlist writable fields and reject unknown ones.

Famous case: GitHub, 2012. Egor Homakov used Rails mass assignment to add his SSH key to the Rails organization's repository and committed to `rails/rails`.

## Setup
```bash
cd modules/09-authn-authz/labs/mass-assignment
python3 vulnerable/server.py 19094 &
curl -s localhost:19094/signup -d '{"username":"eve","password":"pw","email":"e@x","is_admin":true}'
```

## Steps
1. Sign up normally and look at the `/me` response. It reveals the server-side field names, as real APIs often do (BOPLA: excessive data exposure helps you find mass-assignable fields).
2. Repeat with `is_admin: true` at signup, and separately via `PATCH /me`.
3. Patch with explicit schemas. Decide: drop unknown fields silently, or reject with 400? (This lab rejects. Discuss the tradeoff.) Also reject an empty or whitespace-only `username` with 400: `""` is a valid `str`, so a type check alone lets it through.
4. Run `bash test.sh`.

<details><summary>Hint</summary>
Framework equivalents of the bug: Rails <code>User.new(params[:user])</code> without strong parameters, Django <code>ModelForm</code> with <code>fields = "__all__"</code>, Spring <code>@ModelAttribute</code> binding to an entity, Express <code>Object.assign(user, req.body)</code>, Mongoose <code>User.findByIdAndUpdate(id, req.body)</code>.
</details>

## Solution
**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show the solution</summary>

```python
SIGNUP_FIELDS = {"username": str, "password": str, "email": str}
PROFILE_FIELDS = {"email": str, "display_name": str}
data, err = validate(body, PROFILE_FIELDS)    # unknown keys → 400
u.update(data)
```
</details>

## Why the patch works
The set of writable fields is now part of the code for each operation, separate from the storage model. Adding a new sensitive column (`is_admin`) can't accidentally make it writable. Server-owned fields are assigned only by server logic.

**Not covered:** fields that are writable but whose *values* need authorization (e.g. `role` editable by admins only, or `org_id` that must be one of the caller's orgs). Those need per-field authorization checks, not just an allowlist. Also nested objects (`{"profile": {"is_admin": true}}`) need the same treatment at every level. Prototype pollution (Module 08) is the JavaScript cousin of this bug.

## Detection idea
- Log rejected unknown fields with the user id. Any request carrying `is_admin`/`role`/`credits` to a self-service endpoint is a probe.
- A data-integrity check: alert when `is_admin` flips to true outside the admin-management workflow (audit-log join).

## Stretch goals
1. Add an admin-only `PATCH /users/<name>` that *may* set `is_admin`, and make sure the same schema code supports per-role field sets.
2. Make `/me` return only a response DTO (don't serialize the storage model), and verify no internal fields leak.
3. Reproduce the bug with a dataclass/pydantic model that has `extra="allow"`, then fix it with `extra="forbid"`.
