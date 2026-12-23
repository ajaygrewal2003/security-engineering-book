# Lab 15a — From a leaked static API key to short-lived, audience-bound tokens

**Difficulty:** ★★☆☆☆ · **Time:** 2 hours · **Needs:** Python 3 (stdlib), git

## Goal

The vulnerable setup is a single static API key shared by every internal service. It was committed to git once and "removed" in the next commit. The reports UI also logs its request headers at DEBUG level. You'll steal it three ways:

1. **Git history scan.** `git log -p --all` still contains the key that `HEAD` doesn't.
2. **Replay after expiry.** Take the credential from the leaked log, wait, and replay it.
3. **Cross-audience replay.** Use the reports UI's credential against **billing**.

Then move to a **token service** that issues HMAC-signed tokens that **expire** (seconds to minutes) and are **audience-bound** (`aud=reports-api` is useless at billing). The old static key is revoked. All three attacks fail, even though the key is still in git history and the logs still leak tokens.

```
 vulnerable:   reports-ui ──Bearer sk_live_...──► reports-api      (same key works at billing-api, forever)

 patched:      reports-ui ──client auth──► token-service ──► {"aud":"reports-api","exp":now+TTL,"sub":"reports-ui"}.HMAC
               reports-ui ──Bearer <token>──► reports-api: verify sig, iss, aud==me, exp
```

## Setup

```bash
cd modules/15-identity-at-scale/labs/short-lived-tokens
bash test.sh                     # runs both scenarios end to end
```

Manual vulnerable run:
```bash
KEY=sk_live_$(python3 -c 'import secrets;print(secrets.token_hex(16))')
bash vulnerable/seed_repo.sh /tmp/repo "$KEY"
API_KEY=$KEY python3 vulnerable/api_server.py 20151 billing-api &
API_KEY=$KEY python3 vulnerable/api_server.py 20152 reports-api &
API_KEY=$KEY python3 vulnerable/client.py - http://127.0.0.1:20152 /tmp/app.log
git -C /tmp/repo log -p --all | grep -n sk_live_
```

## Steps

1. Run the seeded repo through a real scanner if you have one: `gitleaks detect --source /tmp/repo -v` or `trufflehog git file:///tmp/repo`. Then read `exploit/replay.py`'s much smaller scanner. Why does it use an entropy threshold?
2. Run the exploit against the vulnerable setup. Note the blast radius: one key = every service, forever.
3. Read `patched/tokens.py`. For each check in `verify()`, write the attack it stops.
4. Run the patched setup. Then **break it on purpose** to see each control matter:
   - remove the `aud` check, then run the exploit with **`--wait 0`** → the cross-audience replay succeeds. (With `test.sh`'s `--wait 7` the token has already expired, so the expiry check still rejects it: the controls are layered, and you only see the missing `aud` check inside the TTL window.)
   - set `TOKEN_TTL=3600` → the expired-replay move succeeds (because it isn't expired yet)
   - make `verify()` read `alg` from the header and accept `none` → forge a token
5. Rotate the signing key without downtime, **by configuration only**. Each API takes its accepted keys from `VERIFY_KEYS="k1:<hex>,k2:<hex>"` (the token's `kid` picks the key); the token service signs with the one key in `SIGNING_KEY`/`SIGNING_KID`. Restart the APIs with `VERIFY_KEYS="k1:$K1,k2:$K2"`, then restart the token service with `SIGNING_KEY=$K2 SIGNING_KID=k2`, and after max TTL + skew restart the APIs with `VERIFY_KEYS="k2:$K2"`. Check that a `k1` token issued before the switch keeps working until you retire `k1`, and that new `k2` tokens work throughout. `test.sh` runs these three phases too.

## Hints

<details><summary>Hint: "we removed it in the next commit"</summary>

Git is content-addressed. The old blob is still reachable from the first commit, from every clone and fork, from CI caches, and from GitHub's event API (there are public bots that scrape pushed commits within seconds). Removing it from history (`git filter-repo`) is hygiene. The only real fix is **revoking and rotating** the credential.
</details>

<details><summary>Hint: what short TTL buys you, and what it doesn't</summary>

A token stolen from a log is worth `TTL` seconds (minus how stale the log is). It doesn't stop **live** replay within the TTL. For that you need sender-constrained tokens: mTLS-bound (RFC 8705, `cnf.x5t#S256`) or DPoP (RFC 9449), where the token is useless without the client's private key.
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>What changed</summary>

| Property | Vulnerable | Patched |
|---|---|---|
| Lifetime | forever | `TOKEN_TTL` (lab: 1s; production: 5–60 min) |
| Scope | every service | `aud` = one service, `scope` claim |
| Who | anonymous "has the key" | `sub` = calling workload; logged by the API |
| Revocation | change the key everywhere at once | stop issuing to that client; tokens die on their own |
| Key rotation | change the key everywhere at once (outage) | add new `kid` to `VERIFY_KEYS` → switch issuer → drop old `kid` |
| Leak in git | total compromise | the old key is revoked, so it's useless |
| Leak in logs | total compromise | at most TTL seconds at one service |
</details>

## Why the patch works

The API trusts only what the **token service** asserted, cryptographically, recently, and **for this API**. Every stolen artifact is either not a token (the old key), expired, or for someone else.

Still not covered: (1) the **client secret** the reports UI uses to talk to the token service is still a long-lived secret. Replace it with workload identity (Kubernetes projected SA token, SPIFFE SVID, cloud instance identity), which is the theme of this module. (2) HMAC means every API can **mint** tokens. Use asymmetric keys and a JWKS endpoint. (3) Bearer replay within the TTL needs DPoP/mTLS binding.

## Detection idea

- **Secret scanning** in pre-commit (gitleaks), CI, and GitHub push protection. Scan the **full history** of every repo once, and alert on new findings.
- At the API: count `401 invalid token: expired` and `audience ... is not` per source. A burst of expired or wrong-audience tokens from one IP is replay.
- **Canary tokens:** plant a fake `sk_live_...` in an old commit of a private repo. Any use of it is a high-fidelity alert that someone is mining your history.
- Log `sub`, `jti` and `aud` for every authenticated call, so you can see exactly who did what and revoke precisely.

## Real-world version

- **HashiCorp Vault** dynamic secrets: `vault secrets enable database` → `vault read database/creds/readonly` returns a username and password created **on demand** with a lease (e.g. 1h), revoked automatically at expiry or with `vault lease revoke`.
- **AWS:** replace IAM user access keys with roles + STS (`aws sts assume-role --duration-seconds 900`). Find old keys with `aws iam generate-credential-report`.
- Practice the leak in your **own** sandbox: push a canary AWS key (from canarytokens.org) to a public test repo and watch how fast the alert fires. Leak only canary keys, never real ones.

## Stretch goals

1. Add DPoP: the client signs `(htm, htu, iat, jti)` with an Ed25519 key (you'll need `cryptography` in a venv), the token carries `cnf.jkt`, and the API verifies the proof. Then show that replay from the log fails even within the TTL.
2. Add a `jti` replay cache for one-time tokens. Discuss what it costs at scale.
3. Switch to Ed25519 signatures and serve a JWKS from the token service.
