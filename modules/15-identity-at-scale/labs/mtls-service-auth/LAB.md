# Lab 15c — Service-to-service mTLS with SPIFFE-style identities

**Difficulty:** ★★★☆☆ · **Time:** 2 hours · **Needs:** Python 3 (stdlib `ssl`), `openssl` CLI

## Goal

The `ledger` service uses TLS, so traffic is encrypted and the client can verify the server. But it decides **who the caller is** from a header the caller sets: `X-Client-Id: billing`. Impersonate `billing` three ways, then fix the service with **mutual TLS** plus authorization on the **verified SPIFFE ID** from the client certificate.

```
 one-way TLS (vulnerable)                       mutual TLS (patched)
 client                 server                  client                         server
  │── ClientHello ───────►│                      │── ClientHello ──────────────►│
  │◄─ ServerHello, Cert ──│                      │◄─ ServerHello, Cert, ────────│
  │   (client verifies)   │                      │   CertificateRequest         │
  │── Finished ──────────►│                      │── Certificate (client) ─────►│ verify chain → mesh CA only
  │── GET /ledger         │                      │── CertificateVerify (sig) ──►│ proves private-key possession
  │   X-Client-Id: billing│ ← trusts the header  │── GET /ledger ──────────────►│ authz on URI SAN:
                                                                                  spiffe://acme.internal/ns/payments/sa/billing
```

## Setup

```bash
cd modules/15-identity-at-scale/labs/mtls-service-auth
bash pki/gen_certs.sh /tmp/pki         # CA, server, billing, frontend, and a rogue CA + rogue billing cert
openssl x509 -in /tmp/pki/billing.crt -noout -text | grep -A1 "Subject Alternative Name"
python3 vulnerable/server.py 20155 /tmp/pki &
python3 exploit/impersonate.py 20155 /tmp/pki
bash test.sh
```

## Steps

1. Inspect the certs: `openssl x509 -noout -text -in /tmp/pki/frontend.crt`. Find the URI SAN, the EKU and the issuer. Compare `ca.crt` with `rogue-ca.crt`: they have the **same subject name**.
2. Run the exploit against the vulnerable server. All three attempts succeed.
3. Patch the server: `CERT_REQUIRED`, trust only the mesh CA, TLS 1.3, and authorize on the SPIFFE ID. Then think about why each of the three attempts now fails at a **different layer**: handshake (no cert), chain validation (rogue CA), authorization (valid cert, wrong identity).
4. **Break it on purpose:** set `verify_mode = CERT_OPTIONAL` and authorize on `"spiffe://acme.internal/" in str(cert)`. Which attempts succeed now? (Hint: what does `getpeercert()` return when no cert is presented?)
5. Watch the handshake: `openssl s_client -connect 127.0.0.1:20155 -CAfile /tmp/pki/ca.crt -cert /tmp/pki/billing.crt -key /tmp/pki/billing.key -msg | head -50`.

## Hints

<details><summary>Hint: why "any cert from our CA" isn't authorization</summary>

mTLS **authenticates**: it tells you *which* workload is calling. A shared mesh CA signs certs for every workload, including the internet-facing frontend that will get compromised first. Authorization must be an explicit allowlist of identities per endpoint. Istio expresses this as `AuthorizationPolicy` with `principals: ["cluster.local/ns/payments/sa/billing"]`.
</details>

<details><summary>Hint: where these certs come from in production</summary>

You don't run `openssl` by hand. **SPIRE** attests workloads (Kubernetes SA, node identity, AWS instance identity document), then issues short-lived X.509 SVIDs (around 1h) through the Workload API socket and rotates them automatically. Service meshes such as Istio, Linkerd and Consul do the same with their own CAs and inject sidecars, or use ambient ztunnel, so the application code never sees the keys.
</details>

## Solution

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

<details><summary>The crucial lines in patched/server.py</summary>

```python
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain("ledger.crt", "ledger.key")
ctx.load_verify_locations(cafile="ca.crt")   # ONLY the mesh CA, never the public web PKI
ctx.verify_mode = ssl.CERT_REQUIRED
...
peer = spiffe_id(self.connection.getpeercert())          # verified chain → URI SAN
if peer not in {"spiffe://acme.internal/ns/payments/sa/billing"}: 403
```
</details>

## Why the patch works

The client must prove possession of a private key whose certificate chains to the mesh CA (CertificateVerify is a signature over the handshake transcript, so a copied certificate is useless without its key). Identity comes from that verified certificate, never from attacker-controlled bytes like headers, and each identity is authorized explicitly.

Not covered: (1) a stolen **private key** for billing. Short-lived SVIDs (around 1h, auto-rotated) limit the window, and keys should live in memory or a TPM, never on disk in the image. (2) **Revocation**: most meshes rely on short lifetimes rather than CRL/OCSP. (3) A compromised billing workload is fully authorized. That's the residual risk of any authN scheme, which you reduce with fine-grained authz (method + path) and request-level auth on top, such as end-user JWTs. (4) TLS termination at a proxy, where the app must trust the proxy's forwarded identity header (`x-forwarded-client-cert`), and then the network path between proxy and app has to be secured.

## Detection idea

- Server-side logs of the **verified** peer SPIFFE ID per request, with alerts on new (caller → callee) edges that aren't in the declared service graph.
- Count handshake failures by reason (`unknown ca`, `certificate required`, `expired`). A spike of `unknown ca` from one pod means someone is probing with home-made certs.
- Mesh telemetry (Istio `source_principal` / `destination_principal`) as the ground truth for service-to-service authz policy.

## Real-world version

```bash
# kind + Istio, in your own throwaway cluster
kind create cluster --name mesh && istioctl install --set profile=minimal -y
kubectl label ns payments istio-injection=enabled
kubectl apply -n payments -f - <<'EOF'
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: { name: default }
spec: { mtls: { mode: STRICT } }
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: { name: ledger }
spec:
  selector: { matchLabels: { app: ledger } }
  action: ALLOW
  rules:
  - from: [ { source: { principals: ["cluster.local/ns/payments/sa/billing"] } } ]
    to:   [ { operation: { methods: ["GET"], paths: ["/ledger"] } } ]
EOF
```
Or with SPIRE: `spire-server entry create -spiffeID spiffe://acme.internal/ns/payments/sa/billing -parentID <node> -selector k8s:ns:payments -selector k8s:sa:billing`, then fetch SVIDs with `spire-agent api fetch x509`.

## Stretch goals

1. Add certificate **expiry** handling. Issue a cert that is valid for 60 seconds (`openssl x509 -req ... -not_after` on OpenSSL 3.4+, or `faketime`) and show the handshake fail after it expires.
2. Implement a tiny "SPIRE": a CA service that issues 5-minute certs to callers who present a (simulated) Kubernetes SA token, plus a client that rotates its cert before expiry.
3. Add per-path authorization: billing may `GET /ledger` but not `POST /ledger/adjust`.
