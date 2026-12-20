"""Lab 11.2 support: the honest webhook PROVIDER (think Stripe/GitHub).

It shares a secret with the receiver and signs each delivery like this:

    Webhook-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, f"{t}.{raw_body}")>

During key rotation it may send several v1= entries, one per active secret.
The exploit imports this module ONLY to play the honest provider (to create
"captured" legitimate traffic). The attacker never uses the secrets directly.
"""
import hashlib
import hmac
import json
import time
import uuid

# Lab secrets. In production: per-endpoint, random 32+ bytes, kept in a secret manager.
CURRENT_SECRET = b"whsec_lab_current_8f3a9c1e5b7d4f20a6c8e1b3d5f7a9c2"
PREVIOUS_SECRET = b"whsec_lab_previous_1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a"


def make_event(account="acct_1", amount=50, etype="payment.succeeded", created=None):
    return {
        "id": "evt_" + uuid.uuid4().hex[:16],
        "type": etype,
        "created": int(created if created is not None else time.time()),
        "data": {"account": account, "amount": amount},
    }


def sign(body: bytes, secrets, ts=None) -> str:
    ts = int(ts if ts is not None else time.time())
    signed = f"{ts}.".encode() + body
    parts = [f"t={ts}"] + [f"v1={hmac.new(s, signed, hashlib.sha256).hexdigest()}" for s in secrets]
    return ",".join(parts)


def delivery(event, secrets=(CURRENT_SECRET,), ts=None):
    """Return (raw_body, headers) exactly as the provider would POST them."""
    body = json.dumps(event, separators=(",", ":")).encode()
    return body, {"Content-Type": "application/json",
                  "Webhook-Signature": sign(body, secrets, ts if ts is not None else event["created"])}
