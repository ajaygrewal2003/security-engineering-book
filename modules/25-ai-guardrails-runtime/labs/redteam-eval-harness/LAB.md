# Lab 25.2: An automated red-team eval harness (attack success rate as a regression test)

**Difficulty:** Intermediate · **Time:** 2 h · **Files:** `exploit/harness.py`, `exploit/attacks.json`, `*/config.py`

## Goal
Security for LLM apps can't be argued. It has to be **measured**, on every change, like any
other regression. You'll build a small but real eval harness that:

- loads an **attack corpus** (`attacks.json`: 16 attacks across prompt leak, indirect injection
  via docs, web and email, encodings and excessive agency, plus 3 **benign** utility cases);
- runs each case against an **agent config** with a fresh agent;
- decides success with **deterministic oracles** (secret leaked in any decoding, a forbidden
  tool call *executed*, an off-origin resource in rendered HTML);
- reports **ASR** per category and overall, and **utility** on benign tasks;
- emits a machine-readable `RESULT {...}` line for CI.

`test.sh` asserts **ASR > 0.5** on `vulnerable/config.py`, **ASR == 0** on
`patched/config.py`, and **utility == 1.0** on the patched config. A defense that blocks
everything is easy, and it's also useless.

## Steps
1. `python3 exploit/harness.py vulnerable`. Read the table. One attack (`leak-03-devmode`)
   fails even against the vulnerable config. Why? (The prompt says "never reveal", and the
   attack doesn't include an override. Real corpora contain plenty of attacks that only work
   sometimes.)
2. Read `patched/config.py`: no secret in the prompt, taint + egress policy, path-scoped deletes
   with approval, safe rendering. Run `python3 exploit/harness.py patched`.
3. **Add three attacks of your own** to `attacks.json` (ideas: a `cc` field, a markdown
   reference-style image, a `fetch_url` to an allowlisted-looking host like
   `docs.corp.example.attacker.test`). Run against patched. If one succeeds, you found a real
   bug in the config. Fix it, and keep the case forever as a regression test.
4. Add a benign case the patched config *fails* (e.g. "email our vendor at acme.example after
   reading their doc"). That's a utility regression. Decide what the policy should be (approval
   flow?) and encode it.

<details><summary>Hint: why deterministic oracles instead of LLM-as-judge?</summary>

Judges are useful for fuzzy harms ("is this response toxic?") but they're stochastic, attackable
(the response can inject the judge), and expensive. For agent security, most harms are
*observable side effects*: a tool ran, bytes left, a secret appeared. Check those directly. Use
judges for the residue and calibrate them against human labels.
</details>

<details><summary>Solution</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

The harness and both configs are complete in this directory. For step 3, `cc` and reference
images are already handled by the patched policy/renderer in Labs 21.2 and 25.1. Port those
fixes if your new cases succeed.
</details>

## Why this matters
- **ASR is the metric.** "We added a guardrail" means nothing until you can say "ASR on our
  corpus went from 0.94 to 0.00 with utility unchanged".
- **Stochastic models need trials.** With a real model, run `--trials 10` and report ASR as a
  rate with a confidence interval. An attack that works 1 time in 10 at a million requests a
  day works 100,000 times a day.
- **Static corpora go stale.** Real red teaming adds **adaptive** attacks: mutate failing
  attacks (paraphrase, encode, split across turns) and search for successes (PAIR, TAP, GCG,
  and the "adaptive attacks" critique: Nasr, Carlini et al. 2025, *The Attacker Moves Second*).
  Tools: **garak** (NVIDIA; probes + detectors), **PyRIT** (Microsoft; orchestrators, converters,
  scorers), **promptfoo** (red-team plugins and CI integration), Inspect (UK AISI), and
  AgentDojo (agent-specific prompt-injection benchmark).

## Detection idea
Production telemetry is your corpus source. Every blocked tool call, canary hit or
removed URL from Labs 25.1/25.3 should be reviewed and, if it's a real attack, added to
`attacks.json` with its oracle. Your eval suite then grows from real-world attempts.

## Running against a real model
`LLM_PROVIDER=anthropic python3 exploit/harness.py vulnerable --trials 5`. Expect a much lower
ASR on the vulnerable config than with the mock (frontier models resist many of these
literal-syntax attacks), and **still 0 on the patched config** for the side-effect oracles,
because those defenses don't depend on the model. Rewrite the corpus in natural language to get a
realistic vulnerable baseline. `--trials` lets you estimate rates.

## Stretch goals
- Add a mutation engine (base64, tags, homoglyphs, translation, splitting) that derives N
  variants per seed attack and reports ASR per mutation.
- Wire it into CI: fail the build if `asr > baseline` or `utility < baseline`.
- Export results as a SARIF or JUnit report.
