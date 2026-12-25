# Lab 18b — Credential stuffing, and the throttles that stop it

**Difficulty:** ★★☆☆ · **Time:** 45–75 min · **Port:** 21020 · **Deps:** Python 3 stdlib

> Credential **stuffing** is not guessing. The attacker already has a list of
> real `email:password` pairs from *someone else's* breach, and bets that people
> reuse passwords. They replay the list against your login. No single password is
> "weak"; the weakness is that your login lets an unlimited stream of attempts
> through, and that one of your users reused a password that's already public.
> The bundled combo list is **100% synthetic** (reserved `example.com` /
> `example.org` addresses, obviously fake passwords).

## Goal

Replay the combo list against `/login` until the valid pair lands — **within a
request budget** (25 requests). Then patch the server so the same attacker, from
the same IP, runs out of budget before confirming anything, while a real user
still logs in.

```
 vulnerable:  25 tries, no limits          patched:  per-peer exponential backoff
 ┌──────────────────────────────┐          ┌───────────────────────────────────────┐
 │ try  1  nobody1   401         │          │ try 1-5  401  (free attempts)          │
 │ ...                           │          │ try 6+   429  Retry-After (locked)     │
 │ try 20  victim    200  ✓      │   vs.    │ rotating X-Forwarded-For doesn't help  │
 │ => combo pair confirmed       │          │ + even if reached: same 401, no session│
 └──────────────────────────────┘          └───────────────────────────────────────┘
```

## Setup

```bash
cd modules/18-offensive-ops-red-team/labs/credential-stuffing
python3 vulnerable/server.py 21020 &
python3 exploit/exploit.py 21020           # finds victim@example.com within budget
kill %1
bash test.sh
```

## Steps

1. Read `data/leaked_credentials.txt`. One pair also works here. Read
   `vulnerable/server.py`: what, if anything, limits attempts?
2. Run the exploit against the vulnerable server; watch it confirm the pair.
3. Design the defenses in `patched/server.py` (compare with the provided one):
   - per-**peer** throttle with **exponential backoff** (429 + `Retry-After`),
     keyed on the TCP peer address — honour `X-Forwarded-For` only from a
     configured trusted-proxy list (empty by default),
   - per-account throttle (for brute force spread across IPs),
   - a global failed-login rate signal (defense in depth against distributed stuffing),
   - a **breached-password check** at registration and login; a correct-but-breached
     login returns the **same 401** as a wrong password (no oracle) and flags the
     account for an out-of-band reset.
4. Run the exploit against the patched server (it should fail within budget), try the
   `--rotate-xff` trick against both (lands on vulnerable, fails on patched), and run
   the functional check (`exploit.py 21020 --legit`) — a fresh strong-password user
   must still register and log in.
5. `bash test.sh` until `PASS`.

<details><summary>Hint 1 — which throttle matters for stuffing?</summary>
Stuffing uses a <i>different username on every request</i>, so a per-<b>account</b>
limit barely triggers. The per-<b>IP</b> (and per-ASN, per-device) limit is what
chokes a single source. Real attackers answer this with residential-proxy
rotation; defenders answer <i>that</i> with device fingerprinting, reputation,
and step-up challenges — out of scope here, named in "Why the patch works".
</details>

<details><summary>Hint 2 — why check passwords against a breach list?</summary>
NIST SP 800-63B says: screen new passwords against a corpus of known-compromised
values and reject matches. The victim's password is literally on the list, so a
"correct" stuffed guess is still a <b>compromised credential</b> — the patched
server issues no session and flags the account for an out-of-band reset. Crucially
it returns the <b>same 401</b> as a wrong password, so the login never confirms the
pair to the attacker. Two independent layers now have to fail for the attack to work.
</details>

<details><summary>Solution</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

The exploit (`exploit/exploit.py`) walks the combo list; the valid pair is the 20th
pair (line 27 of the file, after the comment header), reached on request 20 against the unlimited server — inside the 25-request budget.

Patched defenses (`patched/server.py`):

```python
THRESHOLD = 5          # free attempts per peer / per account
BASE_BACKOFF = 2.0     # seconds; doubles each failure past the threshold
# ip = TCP peer; X-Forwarded-For honoured only if peer in TRUSTED_PROXIES (empty here)
# after 5 failures from a peer, attempt 6 -> 429 Retry-After, lock doubles each time
# global failed-login counter -> ALERT log above GLOBAL_ALERT/60s (distributed stuffing)
# login: correct password that is ALSO on the breach list -> same 401, no session,
#        account flagged for out-of-band reset (log line + RESET_REQUIRED)
# register: password on the breach list -> 422 (rejected)
```

Against the patched server the attacker burns 5 attempts, then every further
request is a `429`; rotating `X-Forwarded-For` (`exploit.py --rotate-xff`) doesn't
help because the throttle keys on the real TCP peer. The 20th pair is never tested,
and even if it were, the breach check denies a session and the response is an
indistinguishable `401`. The exploit reports `EXPLOIT FAILED`. The `--legit` user
(`newcomer@example.com`, strong unique password) still works.
</details>

## Why the patch works

Throttling converts "unlimited free guesses" into "a handful, then an
exponentially growing wait", which makes large combo lists uneconomic from one
source. The breach check removes the specific credential the attack relies on.
The two are independent: defeating the throttle (proxy rotation) still hits the
breach block; a password not yet in any corpus still faces the throttle.

**What it does not cover:**

- **Distributed, low-and-slow stuffing.** One attempt per IP across thousands of
  residential proxies evades a naive per-IP counter. Production answers: device
  fingerprinting, IP/ASN reputation, velocity across *all* accounts, and a
  challenge (CAPTCHA / proof-of-work) or step-up when risk is high.
- **Account enumeration & timing.** Keep the 401 response, body and timing
  identical for "no such user" vs "wrong password" (this lab does).
- **The real fix: kill passwords.** MFA (ideally phishing-resistant WebAuthn/
  passkeys) makes a correct password insufficient. Stuffing dies when a password
  alone isn't a credential.
- **Lockout as a DoS.** Per-account lockout lets an attacker lock out victims on
  purpose. Prefer per-IP backoff + risk-based challenges over hard per-account
  lockouts; this lab's per-account limit is lenient and clears on success.

## Detection idea

Stuffing has a signature in auth logs: a spike in **failed** logins from one IP
or ASN spread across **many distinct usernames**, a high failure-to-success
ratio, then a sudden success. Alert on `distinct_usernames_per_ip` over a window,
on `429` volume, and on a success immediately following a burst of failures from
the same source (an "impossible" login). Feed these to the Module 16 engine.

## Stretch goals

1. Make the exploit "smart": back off on `429` and honour `Retry-After`. Measure
   how the wall-clock cost to find the pair grows with the backoff. When does it
   stop being worth it?
2. Add device/IP reputation: a second, "clean" IP gets more free attempts than a
   known-bad one. Model how proxy rotation changes the math.
3. Implement the Pwned-Passwords **k-anonymity** range query (send the first 5
   SHA-1 hex chars, filter locally) so you never ship a full password hash to the
   corpus service. Explain why that preserves privacy.
