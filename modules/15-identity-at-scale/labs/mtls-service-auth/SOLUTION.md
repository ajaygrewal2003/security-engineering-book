# Solution — Lab 15c Service-to-service mTLS with SPIFFE-style identities

> **Spoiler warning.** This shows all three impersonations, why each fails at a different layer after the patch, and the "break it on purpose" result. Try the hints in [LAB.md](LAB.md) first.
>
> **Time to follow along:** 40–60 minutes. **Where to run it:** any shell with Python 3 and the `openssl` CLI (Linux or macOS; captured with Python 3.13 and OpenSSL 3.0.13). `curl` is optional. All commands run from the lab directory:
> `cd modules/15-identity-at-scale/labs/mtls-service-auth`
>
> The walkthrough keeps the PKI in `/tmp/pki` like LAB.md. Your dates and fingerprints will differ, because the certs are generated fresh.

---

## 1. The bug in one paragraph

`vulnerable/server.py` uses TLS, but only **one-way**: line 42 sets `ctx.verify_mode = ssl.CERT_NONE`, so the server never asks the client for a certificate, and line 21 takes the caller's identity from `X-Client-Id`, a header the caller writes itself. Anyone who can reach the port can send `X-Client-Id: billing` and read the ledger. Encryption and server authentication are fine — the bug is that **client authentication is missing**, and "who is calling" comes from attacker-controlled bytes. The fix is mutual TLS (the client must prove it holds a key for a cert from the mesh CA) plus authorization on the **verified** SPIFFE ID in that cert, against an explicit allowlist.

## 2. Background you need

- **One-way vs mutual TLS.** In normal TLS the server sends a certificate and the client checks it. In mTLS the server also sends a `CertificateRequest`; the client answers with its own `Certificate` and a `CertificateVerify` — a signature over the handshake transcript with the client's private key. A copied certificate without the key is useless.
- **Trust anchor.** The server decides which CA(s) may vouch for clients. Trust is the CA's **key**, not its name: a self-made CA with the same subject `O=acme mesh CA, CN=acme mesh CA` fails chain validation.
- **SPIFFE ID** = a URI like `spiffe://acme.internal/ns/payments/sa/billing`, carried as the cert's **URI SAN** (an X.509 SVID). The SPIFFE spec requires exactly one URI SAN. In production SPIRE or a mesh CA issues these with ~1h lifetimes.
- **Authentication ≠ authorization.** mTLS tells you *which* workload is calling. Every workload in the mesh has a valid cert — including the internet-facing frontend — so the server still has to check *whether that identity may call this endpoint*.

```
 Layer              What it checks                      Which attempt it stops
 ───────────────────────────────────────────────────────────────────────────────
 TLS handshake      client presented a cert at all      1. no cert + header
 chain validation   cert chains to the mesh CA key      2. rogue CA, same name
 authorization      verified SPIFFE ID ∈ allowlist      3. real frontend cert
```

Module README: [§10 mTLS for service-to-service authentication](../../README.md#10-mtls-for-service-to-service-authentication), [§5 Workload identity: SPIFFE/SPIRE](../../README.md#5-workload-identity-spiffespire-kubernetes-and-cloud-federation).

## 3. Step-by-step walkthrough

### Step 1 — Generate the PKI and inspect the certs

```bash
bash pki/gen_certs.sh /tmp/pki
ls /tmp/pki
openssl x509 -in /tmp/pki/frontend.crt -noout -text | grep -E "Issuer:|Subject:|Not |X509v3|URI|TLS Web|Digital|CA:"
```

```
PKI written to /tmp/pki
billing.crt  billing.key  ca.crt  ca.key  ca.srl  frontend.crt  frontend.key  ledger.crt  ledger.key
rogue-billing.crt  rogue-billing.key  rogue-ca.crt  rogue-ca.key  rogue-ca.srl
        Issuer: O = acme mesh CA, CN = acme mesh CA
            Not Before: Dec 23 20:39:33 2026 GMT
            Not After : Dec 24 20:39:33 2026 GMT
        Subject: O = acme, CN = frontend
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:FALSE
            X509v3 Key Usage: critical
                Digital Signature
            X509v3 Extended Key Usage:
                TLS Web Client Authentication
            X509v3 Subject Alternative Name:
                URI:spiffe://acme.internal/ns/web/sa/frontend
            X509v3 Subject Key Identifier:
            X509v3 Authority Key Identifier:
```

The things that matter: the **URI SAN** (the identity), the **EKU** `clientAuth` (this cert may be used as a TLS client), `CA:FALSE` (it can't sign other certs), and the issuer. The 1-day lifetime is a stand-in for SPIRE's ~1h SVIDs.

Now compare the two CAs:

```bash
openssl x509 -in /tmp/pki/ca.crt       -noout -subject -fingerprint -sha256
openssl x509 -in /tmp/pki/rogue-ca.crt -noout -subject -fingerprint -sha256
openssl verify -CAfile /tmp/pki/ca.crt /tmp/pki/rogue-billing.crt
openssl verify -CAfile /tmp/pki/ca.crt /tmp/pki/billing.crt /tmp/pki/frontend.crt
```

```
subject=O = acme mesh CA, CN = acme mesh CA
sha256 Fingerprint=EB:3B:A9:D3:AF:3A:0D:52:75:0C:BB:C7:F5:26:00:83:62:2D:87:46:90:60:EB:CD:84:A4:00:B1:97:11:C8:F7
subject=O = acme mesh CA, CN = acme mesh CA
sha256 Fingerprint=85:82:77:DC:F5:3A:3C:1A:3E:BA:5C:31:2C:B9:5D:F1:AD:90:C1:30:C3:DC:61:5D:4C:4D:F2:1E:B7:73:50:EC
O = acme, CN = rogue-billing
error 20 at 0 depth lookup: unable to get local issuer certificate
error /tmp/pki/rogue-billing.crt: verification failed
/tmp/pki/billing.crt: OK
/tmp/pki/frontend.crt: OK
```

Same name, different key, different fingerprint. The rogue billing cert claims billing's SPIFFE ID, but its signature doesn't verify under the real CA's public key. `frontend.crt` is completely genuine — it's just not billing.

### Step 2 — Attack the vulnerable server

```bash
python3 vulnerable/server.py 20155 /tmp/pki & SP=$!; sleep 1
python3 exploit/impersonate.py 20155 /tmp/pki; echo "rc=$?"
```

```
[+] no client cert + X-Client-Id: billing: 200 {"caller": "billing", "balances": {"acct-001": 1520033, "acct-002": 98}}
[+] rogue-CA cert claiming billing SPIFFE ID: 200 {"caller": "billing", "balances": {"acct-001": 1520033, "acct-002": 98}}
[+] stolen frontend cert + X-Client-Id: billing: 200 {"caller": "billing", "balances": {"acct-001": 1520033, "acct-002": 98}}
EXPLOIT SUCCEEDED
rc=0
```

All three work, for the same reason: the server never looks at the client cert (it never even asks for one; the client cert in attempts 2 and 3 is simply not sent). Only the header matters. You don't even need Python:

```bash
curl -s --cacert /tmp/pki/ca.crt -H 'X-Client-Id: billing' https://127.0.0.1:20155/ledger; echo
curl -s --cacert /tmp/pki/ca.crt https://127.0.0.1:20155/ledger; echo
```

```
{"caller": "billing", "balances": {"acct-001": 1520033, "acct-002": 98}}
{"error": "forbidden"}
```

A funny side effect: the **real** billing workload, connecting with its real cert but without the header, is refused:

```bash
python3 exploit/impersonate.py 20155 /tmp/pki --legit; echo "rc=$?"
kill $SP; wait $SP 2>/dev/null
```

```
[-] legit billing cert: 403 {"error": "forbidden"}
rc=1
```

The vulnerable server's notion of identity has nothing to do with cryptography.

### Step 3 — The patched server: each attempt fails at a different layer

```bash
python3 patched/server.py 20155 /tmp/pki & SP=$!; sleep 1
python3 exploit/impersonate.py 20155 /tmp/pki; echo "rc=$?"
python3 exploit/impersonate.py 20155 /tmp/pki --legit; echo "rc=$?"
```

```
[-] no client cert + X-Client-Id: billing: TLS/connection refused (SSLError: [SSL: TLSV13_ALERT_CERTIFICATE_REQUIRED] tlsv13 alert certificate requ)
[-] rogue-CA cert claiming billing SPIFFE ID: TLS/connection refused (SSLError: [SSL: TLSV1_ALERT_UNKNOWN_CA] tlsv1 alert unknown ca (_ssl.c:2663))
[-] stolen frontend cert + X-Client-Id: billing: 403 {"error": "forbidden for spiffe://acme.internal/ns/web/sa/frontend"}
EXPLOIT FAILED
rc=1
[+] legit billing cert: 200 {"caller": "spiffe://acme.internal/ns/payments/sa/billing", "balances": {"acct-001": 1520033, "acct-002": 98}}
rc=0
```

**Reading the three failures:**

1. **`certificate required`** — handshake layer. `CERT_REQUIRED`: the server sent a `CertificateRequest`, the client sent no cert, the server aborted with a TLS 1.3 `certificate_required` alert. No HTTP request was ever processed.
2. **`unknown ca`** — chain-validation layer. A cert was sent, but it doesn't chain to `ca.crt`, the only trust anchor loaded. The name match is irrelevant.
3. **`403 forbidden for spiffe://.../web/sa/frontend`** — authorization layer. The handshake succeeded (genuine cert, and the client proved it has the key). The server now *knows* the caller is frontend, and the `X-Client-Id: billing` header is simply ignored. Frontend isn't on the allowlist.

And the real billing workload gets in, identified as `spiffe://acme.internal/ns/payments/sa/billing`.

The same with `curl`:

```bash
curl -s --cacert /tmp/pki/ca.crt --cert /tmp/pki/billing.crt --key /tmp/pki/billing.key https://127.0.0.1:20155/ledger; echo
curl -s --cacert /tmp/pki/ca.crt --cert /tmp/pki/frontend.crt --key /tmp/pki/frontend.key -H 'X-Client-Id: billing' https://127.0.0.1:20155/ledger; echo
curl -sS --cacert /tmp/pki/ca.crt https://127.0.0.1:20155/ledger; echo "curl rc=$?"
curl -sS --cacert /tmp/pki/ca.crt --tls-max 1.2 --cert /tmp/pki/billing.crt --key /tmp/pki/billing.key https://127.0.0.1:20155/ledger; echo "curl rc=$?"
```

```
{"caller": "spiffe://acme.internal/ns/payments/sa/billing", "balances": {"acct-001": 1520033, "acct-002": 98}}
{"error": "forbidden for spiffe://acme.internal/ns/web/sa/frontend"}
curl: (56) OpenSSL SSL_read: OpenSSL/3.0.13: error:0A00045C:SSL routines::tlsv13 alert certificate required, errno 0
curl rc=56
curl: (35) OpenSSL/3.0.13: error:0A00042E:SSL routines::tlsv1 alert protocol version
curl rc=35
```

The last one shows `minimum_version = TLSv1_3`: a client capped at TLS 1.2 gets `protocol version` even with the right cert.

### Step 4 — Watch the handshake

With the patched server still running:

```bash
echo | openssl s_client -connect 127.0.0.1:20155 -CAfile /tmp/pki/ca.crt \
    -cert /tmp/pki/billing.crt -key /tmp/pki/billing.key -msg 2>&1 \
  | grep -E "<<<|>>>" | grep -v RecordHeader | grep -v InnerContent | head -12
kill $SP; wait $SP 2>/dev/null
```

```
>>> TLS 1.3, Handshake [length 0120], ClientHello
<<< TLS 1.3, Handshake [length 007a], ServerHello
<<< TLS 1.3, Handshake [length 001c], EncryptedExtensions
<<< TLS 1.3, Handshake [length 0035], CertificateRequest
<<< TLS 1.3, Handshake [length 03eb], Certificate
<<< TLS 1.3, Handshake [length 004f], CertificateVerify
<<< TLS 1.3, Handshake [length 0034], Finished
>>> TLS 1.3, ChangeCipherSpec [length 0001]
>>> TLS 1.3, Handshake [length 03dd], Certificate
>>> TLS 1.3, Handshake [length 0050], CertificateVerify
>>> TLS 1.3, Handshake [length 0034], Finished
>>> TLS 1.3, Alert [length 0002], warning close_notify
```

(`<<<` = from server, `>>>` = from client; record-layer lines filtered out.) The `CertificateRequest` from the server is what the vulnerable server never sends. Then the client sends its `Certificate` and `CertificateVerify` — the proof-of-possession signature. Everything after `ServerHello` is encrypted in TLS 1.3, so a passive observer can't even see which client cert was used.

```
 client (billing)                                     ledger (patched)
   │── ClientHello ─────────────────────────────────────►│
   │◄─ ServerHello, {EncryptedExtensions}                 │
   │◄─ {CertificateRequest}     ◄── "who are you?"        │
   │◄─ {Certificate: ledger}, {CertificateVerify}, {Fin}  │  client checks ledger vs ca.crt
   │── {Certificate: billing} ──────────────────────────►│  chain → ca.crt?   (else: unknown ca)
   │── {CertificateVerify: sig(transcript, billing.key)}►│  key possession?   (else: decrypt error)
   │── {Finished} ──────────────────────────────────────►│
   │── GET /ledger ─────────────────────────────────────►│  URI SAN ∈ ALLOWED? (else: 403)
```

### Step 5 — Break it on purpose

Make a scratch copy of the patched server with two "small" changes — `CERT_OPTIONAL`, and "authorize anything that mentions our trust domain":

```bash
B=$(mktemp -d)
sed -e 's/ssl.CERT_REQUIRED /ssl.CERT_OPTIONAL /' \
    -e 's/if self.path == "\/ledger" and peer in ALLOWED:/if self.path == "\/ledger" and "spiffe:\/\/acme.internal\/" in str(self.connection.getpeercert()):/' \
    patched/server.py > "$B/server.py"
diff patched/server.py "$B/server.py"
python3 "$B/server.py" 20155 /tmp/pki & SP=$!; sleep 1
python3 exploit/impersonate.py 20155 /tmp/pki; echo "rc=$?"
kill $SP; wait $SP 2>/dev/null
```

```
31c31
<         if self.path == "/ledger" and peer in ALLOWED:
---
>         if self.path == "/ledger" and "spiffe://acme.internal/" in str(self.connection.getpeercert()):
53c53
<     ctx.verify_mode = ssl.CERT_REQUIRED                      # no cert, no connection
---
>     ctx.verify_mode = ssl.CERT_OPTIONAL                      # no cert, no connection
[-] no client cert + X-Client-Id: billing: 403 {"error": "forbidden for None"}
[-] rogue-CA cert claiming billing SPIFFE ID: TLS/connection refused (ConnectionResetError: [Errno 104] Connection reset by peer)
[+] stolen frontend cert + X-Client-Id: billing: 200 {"caller": "spiffe://acme.internal/ns/web/sa/frontend", "balances": {"acct-001": 1520033, "acct-002": 98}}
EXPLOIT SUCCEEDED
rc=0
```

- **Attempt 1** now gets through the handshake (`CERT_OPTIONAL` asks for a cert but doesn't require one). It's stopped only by luck: with no client cert, `getpeercert()` returns `None` (checked by printing `repr(self.connection.getpeercert())` in another scratch copy: `"None"`), and `"spiffe://..." in "None"` is false. Any authorization check that defaults to "allow" on a missing identity would let it in.
- **Attempt 2** still fails: `CERT_OPTIONAL` still *validates* a cert if one is presented. (The error shows as a connection reset rather than `unknown ca` here; same cause.)
- **Attempt 3 succeeds**: frontend's genuine cert contains `spiffe://acme.internal/`. "Any cert from our CA" is authentication, not authorization. This is exactly the shared-mesh-CA mistake from the hint.

## 4. The exploit, explained line by line

```python
def attempt(desc, cert=None, key=None, headers=None):
    ctx = ssl.create_default_context(cafile=f"{pki}/ca.crt")
```
The client always verifies the **server** against the mesh CA (`create_default_context` = `CERT_REQUIRED` + hostname checking; the ledger cert has `IP:127.0.0.1` in its SAN, so connecting to `127.0.0.1` passes). The attacker isn't attacking server auth.

```python
    if cert:
        ctx.load_cert_chain(f"{pki}/{cert}", f"{pki}/{key}")
```
Load a client cert and key. The client only *sends* it if the server asks with `CertificateRequest` — which the vulnerable server never does.

```python
    c.request("GET", "/ledger", headers=headers or {})
    ...
    return r.status == 200 and "balances" in json.loads(body)
except (ssl.SSLError, ConnectionError, OSError) as e:
    print(f"[-] {desc}: TLS/connection refused (...)")
```
A 200 with balances is a win. TLS alerts surface as `SSLError` (or a reset).

```python
wins = [
    attempt("no client cert + X-Client-Id: billing", headers={"X-Client-Id": "billing"}),
    attempt("rogue-CA cert claiming billing SPIFFE ID", "rogue-billing.crt", "rogue-billing.key", {...}),
    attempt("stolen frontend cert + X-Client-Id: billing", "frontend.crt", "frontend.key", {...}),
]
```
One attempt per defence layer. `--legit` is the "the fix doesn't break the app" check.

## 5. The fix, explained

```diff
-ALLOWED = {"billing"}
+ALLOWED = {"spiffe://acme.internal/ns/payments/sa/billing"}
+
+def spiffe_id(cert: dict) -> str | None:
+    uris = [v for k, v in cert.get("subjectAltName", ()) if k == "URI" and v.startswith("spiffe://")]
+    return uris[0] if len(uris) == 1 else None             # SPIFFE: exactly one URI SAN

     def do_GET(self):
-        who = self.headers.get("X-Client-Id", "")
-        if self.path == "/ledger" and who in ALLOWED:
+        peer = spiffe_id(self.connection.getpeercert() or {})
+        if self.path == "/ledger" and peer in ALLOWED:

     ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
+    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
     ctx.load_cert_chain(f"{pki}/ledger.crt", f"{pki}/ledger.key")
-    ctx.verify_mode = ssl.CERT_NONE
+    ctx.load_verify_locations(cafile=f"{pki}/ca.crt")        # trust ONLY the mesh CA
+    ctx.verify_mode = ssl.CERT_REQUIRED                      # no cert, no connection
```

| Change | Closes | Why |
|---|---|---|
| `CERT_REQUIRED` | Attempt 1 | No cert → handshake aborted before any HTTP. |
| `load_verify_locations(ca.crt)` only — not `load_default_certs()` | Attempt 2 | Only the mesh CA's key can vouch for clients. Adding the system store would let anyone with a public-CA cert connect. |
| Identity from `getpeercert()` (verified), header ignored | Header spoofing | `getpeercert()` only returns fields after the chain is validated. |
| `spiffe_id()` requires exactly one URI SAN | Ambiguous certs | A cert with two SPIFFE IDs (e.g. frontend *and* billing) is rejected, as the SPIFFE spec requires. |
| Exact-match allowlist | Attempt 3 | Authorization per identity, not "any cert from our CA". |
| `or {}` and `peer in ALLOWED` | Missing-identity bugs | `None` is never in the allowlist: fail closed. |
| TLS 1.3 minimum | Downgrade / legacy | Encrypted handshake (client cert hidden from observers), no renegotiation. |

**What it does NOT cover** (see LAB.md "Why the patch works"):

- A stolen **private key** of billing: the attacker *is* billing until the cert expires. Short-lived SVIDs and keys kept in memory/TPM limit this.
- **Revocation**: there's no CRL/OCSP here; meshes rely on short lifetimes.
- A compromised billing workload is fully authorized: add per-method/path authz and end-user tokens on top.
- **TLS termination at a proxy**: the app then trusts a forwarded identity header (`x-forwarded-client-cert`) — exactly the vulnerable pattern again, unless only the proxy can reach the app.
- No per-path authz: billing could call any future endpoint (stretch goal 3).

## 6. Verify

```bash
bash test.sh; echo "rc=$?"
```

```
== vulnerable (TLS, no client auth)
[+] no client cert + X-Client-Id: billing: 200 {"caller": "billing", "balances": {"acct-001": 1520033, "acct-002": 98}}
[+] rogue-CA cert claiming billing SPIFFE ID: 200 {"caller": "billing", "balances": {"acct-001": 1520033, "acct-002": 98}}
[+] stolen frontend cert + X-Client-Id: billing: 200 {"caller": "billing", "balances": {"acct-001": 1520033, "acct-002": 98}}
EXPLOIT SUCCEEDED
== patched (mTLS + SPIFFE ID authz)
[-] no client cert + X-Client-Id: billing: TLS/connection refused (SSLError: [SSL: TLSV13_ALERT_CERTIFICATE_REQUIRED] tlsv13 alert certificate requ)
[-] rogue-CA cert claiming billing SPIFFE ID: TLS/connection refused (SSLError: [SSL: TLSV1_ALERT_UNKNOWN_CA] tlsv1 alert unknown ca (_ssl.c:2663))
[-] stolen frontend cert + X-Client-Id: billing: 403 {"error": "forbidden for spiffe://acme.internal/ns/web/sa/frontend"}
EXPLOIT FAILED
[+] legit billing cert: 200 {"caller": "spiffe://acme.internal/ns/payments/sa/billing", "balances": {"acct-001": 1520033, "acct-002": 98}}
PASS
rc=0
```

`test.sh` makes its own PKI in a temp dir, starts each server on port 20155, and kills it afterwards (a `trap` cleans up even on failure). Stop any server you started yourself on 20155 first.

## 7. If you're stuck / common mistakes

| Symptom | Cause | Fix |
|---|---|---|
| `OSError: [Errno 98] Address already in use` | A server from an earlier step still runs on 20155 | `kill $SP` (or find it with `lsof -i :20155` / `ss -ltnp`) |
| `[SSL: CERTIFICATE_VERIFY_FAILED] ... IP address mismatch` in your own client | Connecting to `localhost` vs `127.0.0.1` with a cert that lacks that SAN, or using a hand-made cert | Use `127.0.0.1`; ledger's SAN has `DNS:localhost, IP:127.0.0.1` |
| `FileNotFoundError: .../ledger.crt` | PKI not generated, or different dir passed to server and client | `bash pki/gen_certs.sh /tmp/pki` and pass `/tmp/pki` to both |
| Patched server lets frontend in | You authorize on "has a cert" or "contains our trust domain" | Exact-match the SPIFFE ID against an allowlist |
| Legit billing gets `403 forbidden for None` | `CERT_OPTIONAL`, or the client never loaded its cert | `CERT_REQUIRED` on the server; `load_cert_chain` on the client |
| Rogue CA cert accepted | Server called `load_default_certs()` or loaded `rogue-ca.crt` too | Trust only `ca.crt` |
| `openssl x509 ... -not_after: unknown option` (stretch goal 1) | `-not_before`/`-not_after` need OpenSSL 3.4+ (this run used 3.0.13) | Use `faketime`, or build the short-lived cert with Python's `cryptography` package |

## 8. Check your understanding

<details><summary>1. The vulnerable server already used TLS. Why wasn't that enough?</summary>

TLS there authenticated only the server and encrypted the channel. It never requested a client certificate, so the server had no cryptographic knowledge of who the client was and fell back to a header the client writes.
</details>

<details><summary>2. Why does a rogue CA with exactly the same subject name fail?</summary>

Chain validation checks the issuer's signature with the trusted CA's **public key**. The rogue CA has a different key, so the signature on `rogue-billing.crt` doesn't verify. Names are labels; keys are trust.
</details>

<details><summary>3. An attacker copies <code>billing.crt</code> (public) from a log. Can they impersonate billing?</summary>

No. The handshake requires a `CertificateVerify` signature over the transcript with the matching private key. Without `billing.key` the handshake fails. Stealing the key is a different story (see "not covered").
</details>

<details><summary>4. With <code>CERT_OPTIONAL</code> and a "contains <code>spiffe://acme.internal/</code>" check, which attempts succeed, and why?</summary>

Only the stolen frontend cert: it's a genuine mesh cert, and the check accepts any identity in the trust domain. No-cert gets `getpeercert() == None` → `"None"` doesn't contain the string; rogue-CA still fails validation because optional mode validates presented certs.
</details>

<details><summary>5. You put an Envoy sidecar in front of ledger to terminate mTLS. How does ledger learn the caller's identity now, and what new risk appears?</summary>

From a header the proxy adds, e.g. `x-forwarded-client-cert` (XFCC). Ledger must accept it only from the proxy (bind to localhost / pod-local, or mTLS between proxy and app), and the proxy must strip any XFCC sent by clients — otherwise it's the `X-Client-Id` bug again.
</details>
