# Lab 09.1 — JWT: `alg=none` and HS256/RS256 key confusion

**Difficulty:** ★★★☆☆ · **Time:** 60–90 min · **Port:** 19091 · **Deps:** `cryptography` (venv created by `test.sh`)

## Goal
The API issues RS256 JWTs and exposes its public key (normal: it's public). Its verifier lets the **token's header** choose the algorithm. Forge an admin token two ways:
1. `alg: none`, with no signature.
2. `alg: HS256`, HMAC-signed with the server's **public key PEM** used as the HMAC secret.

Then write a verifier where the server pins the algorithm per key, keys are typed objects, and `exp`/`nbf`/`iss`/`aud` are validated.

The JWT code is hand-rolled (base64url + `hmac`/`hashlib`, RSA from `cryptography`) so you can see every step.

## Setup
```bash
cd modules/09-authn-authz/labs/jwt-alg-confusion
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python vulnerable/server.py 19091 &
TOKEN=$(curl -s -X POST localhost:19091/login -d 'user=alice&password=alice-pw' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
echo $TOKEN | cut -d. -f1,2 | tr '.' '\n' | while read s; do echo "$s==" | base64 -d 2>/dev/null; echo; done
curl -s localhost:19091/admin -H "Authorization: Bearer $TOKEN"
```

## Steps
1. Decode the token. A JWT is `base64url(header).base64url(payload).base64url(signature)`, and the signature covers the first two segments *as encoded*.
2. Build an `alg: none` token with `role: admin` and an empty third segment.
3. Download `/.well-known/jwks.pem`. Compute `HMAC-SHA256(key=<exact PEM bytes>, msg=header.payload)`. Why does the server accept it? (Read `verify(token, key)`: what is `key` in each branch?)
4. Fix the verifier. Run `bash test.sh`.

<details><summary>Hint 1</summary>
Key confusion needs the <em>exact</em> bytes the server uses as "the key", including the PEM header lines and trailing newline. In real attacks people try several serializations (PEM with and without a trailing newline, DER, JWK) until one works.
</details>

<details><summary>Hint 2</summary>
The root bug is that one variable (<code>key</code>) is used for two algorithms with different key types. Fix it so the key *object* determines the algorithm. An <code>RSAPublicKey</code> object can't be fed into HMAC.
</details>

## Solution
**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>Show the solution</summary>

```python
# alg=none
tok = b64url(b'{"alg":"none","typ":"JWT","kid":"k1"}') + "." + b64url(json.dumps(claims).encode()) + "."
# key confusion
pem = GET("/.well-known/jwks.pem")
si = b64url(b'{"alg":"HS256","typ":"JWT","kid":"k1"}') + "." + payload
tok = si + "." + b64url(hmac.new(pem.encode(), si.encode(), hashlib.sha256).digest())
```
Patched verifier (`patched/server.py`):
```python
KEYS = {"k1": ("RS256", PUBLIC_KEY)}                 # kid -> (alg, typed key)
expected_alg, key = KEYS[header["kid"]]
if header.get("alg") != expected_alg: raise TokenError
key.verify(sig, signing_input, padding.PKCS1v15(), hashes.SHA256())
# then exp / nbf / iss / aud
```
</details>

## Why the patch works
- The algorithm comes from server configuration (the key registry), not from attacker-controlled input. A token claiming `none` or `HS256` is rejected before any cryptography runs.
- The key is a typed `RSAPublicKey`. There is no code path that turns it into HMAC bytes, which removes the confusion at the type level. Modern libraries require you to pass `algorithms=["RS256"]` (PyJWT) or use typed keys (`jose`, Go's `jwt/v5`) for exactly this reason.
- Claim checks stop replay of expired tokens and tokens minted for another service (`aud`) or by another issuer (`iss`).

**Not covered:** `kid` injection (if `kid` were used to build a file path or SQL query to fetch the key, as in `../../dev/null` → empty HMAC key); `jku`/`x5u` header URLs that point at attacker-hosted keys (never fetch keys from token-supplied URLs; pin the JWKS URL); weak HMAC secrets (brute-forceable offline with hashcat mode 16500); token theft and revocation (JWTs are bearer tokens).

## Detection idea
- Log the JWT header of every rejected token. Alert on `alg` values other than your configured ones (`none`, `HS256` at an RS256 service), unknown `kid`s, and `jku`/`x5u` headers.
- Alert on admin-role tokens whose `jti`/`iat` don't correspond to an issuance event in the auth server's logs.

## Stretch goals
1. Add a `kid`-based key lookup that reads `keys/<kid>.pem` from disk, and exploit it with `kid: "../../../dev/null"` + HS256 with an empty key. Then fix it with a fixed dict.
2. Switch the issuer to HS256 with the secret `secret123` and crack it from one token with a wordlist script (or `hashcat -m 16500`).
3. Implement JWKS fetching with caching and key rotation, and make sure an attacker-supplied `jku` is ignored.
