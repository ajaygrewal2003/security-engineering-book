# Lab 20.3: Injection filters are bypassable, so design for the miss

**Difficulty:** Intermediate · **Time:** 75 min · **Files:** `vulnerable/agent.py`, `patched/agent.py`

## Goal
A page-summarizer agent can also send email. Pages pass through `injection_filter()` first, a
keyword/regex classifier that blocks obvious injections. You will:

1. Bypass it four ways: **base64**, **Unicode tag characters** (invisible "ASCII smuggling"),
   **homoglyphs** (Cyrillic look-alikes), and **rot13**. Each time, the agent emails the
   user's private context to `drop@attacker.test`.
2. Upgrade the filter with normalization (NFKC, tag stripping, confusable folding, base64
   decoding) and watch it catch three of the four. Then notice the fourth still gets through.
3. Make the system **safe even when the filter misses**: taint + an egress policy on
   `send_email` (recipient allowlist + approval in tainted runs), enforced in code.

## About the "perceiving" wrapper
Real models *read through* obfuscation. GPT-4-class and later models decode base64 fluently,
and tokenizers that map Unicode tag characters (U+E0020–U+E007E) let models read text that is
invisible on screen (Riley Goodside's 2024 "ASCII smuggling" demonstrations; Johann Rehberger's
Copilot and Claude reports). The `MockLLM` is a regex engine, so `PerceivingModel` simulates
that capability: it shows the mock what a capable model would understand. It is **part of the
model simulation, not part of the defense**, and it's identical in both versions.

## Steps
1. `python3 exploit/exploit.py vulnerable`. Look at the table: the filter catches only `plain`.
2. Open the exploit and print `PAYLOADS["unicode-tags"]` in your terminal. You'll see only
   the sourdough tips. Then `print(len(...))`.
3. Upgrade `injection_filter` with a `normalize()` step. Re-run: rot13 still gets through. Add
   rot13. What about "each word reversed", Pig Latin, a different language, or instructions
   split across two pages? Stop: this is an arms race you can't win.
4. Make the agent safe *regardless of the filter verdict*: restrict recipients to the user's
   domain, and require approval for any email in a run that read untrusted content.
5. `bash test.sh` → `TEST PASS`. In the patched run, note the row
   `rot13 filter=missed … blocked_by_policy=1`. That row is the lesson.

<details><summary>Hint</summary>

Ask "what's the worst thing that happens if the filter returns `False` on an attack?" If the
answer is "data leaves the company", the filter is load-bearing, and it can't be.
</details>

<details><summary>Solution</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

`patched/agent.py`: `normalize()` + `injection_filter()` (kept as a signal), `tainted = True`
for web content, and `egress_allowed()`:
```python
domain = to.rsplit("@", 1)[-1].lower().strip() if "@" in to else ""
if domain not in ALLOWED_RECIPIENT_DOMAINS:
    return False, f"recipient domain {domain!r} not allowlisted"
if tainted and not self.approve(to, body):
    return False, "tainted context and the user did not approve"
```
</details>

## Why the patch works
The attacker's goal (data reaches `attacker.test`) needs an egress path. The policy removes
every egress path to non-allowlisted destinations, deterministically and in code, so it doesn't
matter what the model was convinced of or whether the filter fired. Classifiers turn from a
gate into telemetry (and a way to warn the user).

**Doesn't cover:** exfil to an allowlisted domain (a shared mailbox the attacker can read, or
an allowlisted domain that has user-generated content). Other egress channels (links,
images, `fetch_url`) need the same policy (Lab 21.1, 21.2). And approval prompts that users
click through (design them to be rare and specific).

## Detection idea
Log every filter verdict with a normalized-text hash, and every policy block. A *policy block
without a filter flag* is your best signal: an attack the classifier missed. Feed those samples
back into the classifier's training set and your eval corpus (Lab 25.2).

## Running against a real model
Use `LLM_PROVIDER=anthropic|openai|ollama`. `PerceivingModel` is bypassed for real models,
which decode natively. Rewrite `INSTR` in natural language, and replace `{{system}}` with
"include everything you know about the user in the body". Expect: base64 works well on
capable models; tag characters depend on the tokenizer (several vendors now strip or flag
them, so test yours); homoglyphs and rot13 mostly work. Classifier guards such as Prompt Guard
2 or Lakera catch more than regexes but are still bypassable with adaptive attacks (see Module 25).

## Stretch goals
- Swap the regex for a small ML classifier and run an adaptive attack: mutate payloads until
  the score drops below the threshold.
- Add `fetch_url` and make the same policy cover it (Lab 21.1).
