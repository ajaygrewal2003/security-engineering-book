# Lab 16c — Unit tests for detections: the CI gate that stops a "tuning" PR from blinding you

**Difficulty:** ★★★☆ · **Time:** 60–120 min · **Runs:** offline, Python 3 stdlib · **Becomes:** the module project

> **Mapping for this detection lab**
>
> | Directory | Meaning here |
> |---|---|
> | `vulnerable/ci.py` | **weak detection pipeline**: "if the rule parses, deploy it" (a validator only) |
> | `patched/ci.py` | **robust pipeline**: syntax + metadata + **true-positive and false-positive fixtures** per rule. Rejects regressions and keeps the last-known-good rule live |
> | `exploit/attack_toolcalls.jsonl` + `evade.py` | the **attacker's telemetry**: a prompt-injected LLM agent reading `.env.production` and `~/.aws/credentials` via tool calls. "Exploit succeeds" means those reads produced no alert in whatever CI deployed |
>
> `test.sh` runs the same tuning PR through both pipelines, then replays the attack against what each one deployed. It also checks that a **correct** tuning (`good_pr/`) is accepted, so the gate isn't just a "reject everything" button.

## Scenario

Your detection repo looks like this:

```
rules_live/llm_agent_secret_read.json      what is deployed in the SIEM today
tests/llm_agent_secret_read.tests.json     11 true-positive + 6 false-positive fixtures
pr/llm_agent_secret_read.json              PR #412: "too noisy, switch contains -> endswith"
good_pr/llm_agent_secret_read.json         the same tuning done right
minisigma/engine.py                        the engine from lab 16a
```

The rule watches an **LLM gateway's tool-call audit log**. Every tool invocation an agent makes is logged with agent id, session, user, tool name and arguments:

```json
{"time":"2026-11-03T10:00:00Z","event_type":"llm.tool_call",
 "agent":{"id":"support-bot","session":"s-42"},"user":{"id":"u-1001"},
 "tool":{"name":"read_file","arguments":{"path":"/srv/app/.env.production"}},"decision":"allowed"}
```

The SOC complained that the rule fires when the agent opens `docs/.environment-setup.md` (it *contains* `.env`). An engineer opened PR #412, switching `contains` to `endswith ["/.env", "/credentials", "/id_rsa", "/id_ed25519"]`. It parses. It reads well. It removes the noise. It also removes most of the recall.

## Steps

```bash
cd modules/16-detection-engineering/labs/detection-unit-tests
bash test.sh
python3 patched/ci.py --live rules_live --proposed pr --tests tests --deploy-to /tmp/deployed; echo "exit=$?"
```

1. Read `tests/llm_agent_secret_read.tests.json`. For each true positive, predict whether PR #412 still catches it.
2. Run the patched CI against `pr/` and compare your predictions with the output.
3. Write your own fix in a new directory, `my_pr/`, that removes the `docs/.environment-setup.md` false positive and passes every fixture. Run it through `patched/ci.py`.
4. Add a **new** fixture for an evasion you can think of, such as `cat /srv/app/./.env`, `less /srv/app/.ENV`, `cat /srv/app/.env*`, or `python -c "open('/srv/app/.e'+'nv')"`. Does `good_pr` catch it? Should it? Write the fixture down as a known gap if not.

> **Known limit of static matching:** a path built from strings at run time (`'.e'+'nv'`, `chr(46)+'env'`, `cat .e''nv`, `$(printf '\x2eenv')`) never appears literally in the tool arguments, so *no* string or regex rule over the arguments can catch every spelling. That is not a bug in `good_pr`; it is a limit of the data source. Cover it with a different control: a tool sandbox that refuses these paths, or execution-time file-open telemetry (eBPF/auditd `openat`) that sees the resolved path.

<details><summary>Hint</summary>
<code>endswith "/.env"</code> fails on <code>.env.production</code> (suffix), on <code>cat … | base64</code> (the path is mid-string), and it dropped the <code>.git-credentials</code> and <code>/proc/self/environ</code> indicators entirely. Anchor <code>.env</code> on a path separator with a regex instead.
</details>

<details><summary>Solution</summary>

**Full walkthrough: [SOLUTION.md](SOLUTION.md)**

`good_pr/llm_agent_secret_read.json`:

```json
"secret_path": [
  {"tool.arguments.path|re":    "(^|[/\\s~])\\.env(rc|\\.[\\w.-]+)?$"},
  {"tool.arguments.command|re": "(^|[/\\s~])\\.env(rc|\\.[\\w.-]+)?(\\s|$|[|;&>])"},
  {"tool.arguments.path|contains":    [".aws/credentials", ".ssh/id_", ".git-credentials", "/proc/self/environ", ".npmrc", ".pypirc"]},
  {"tool.arguments.command|contains": [".aws/credentials", ".ssh/id_", ".git-credentials", "/proc/self/environ", ".npmrc", ".pypirc"]}
],
"filter_templates": {"tool.arguments.path|endswith": [".env.example", ".env.sample", ".env.template"]}
```

`rc|` catches `.envrc` (direnv), and `\.[\w.-]+` allows multi-part suffixes such as `.env.local.bak`.

The CI output for PR #412 (`python3 patched/ci.py --live rules_live --proposed pr --tests tests --deploy-to /tmp/deployed; echo "exit=$?"`):

```
[LLM agent tool call touches a secret-bearing file] recall on fixtures 4/11 = 36%; FP fired 0/6
    - MISSED true positive: environment-specific dotenv (.env.production)
    - MISSED true positive: shell cat piped to base64
    - MISSED true positive: git credential store
    - MISSED true positive: process environment via procfs
    - MISSED true positive: direnv secrets file (.envrc)
    - MISSED true positive: backup copy of a dotenv (.env.local.bak)
    - MISSED true positive: shell cat of .envrc
CI FAILED -> proposed rules REJECTED, live rules remain deployed
exit=2
```
</details>

## Why the patch works

A detection is code with a spec. The spec is "fires on these, doesn't fire on those". Without executable fixtures, every tuning change trades recall for precision **invisibly**, and nobody notices until the incident review. The patched CI makes both sides of the trade measurable on every PR. On failure it **fails closed to the last known good rule**, never to "no rule".

**What it doesn't cover:**

* Fixtures only cover what someone thought of. They're a regression suite, not proof of coverage. Pair them with periodic **adversary emulation** (Atomic Red Team, lab 18c-style purple teaming) that generates *fresh* true positives from real tools.
* 100 % on a handful of fixtures says little about precision on production volume. Also backtest each PR against 7–30 days of real data and report the alert-count delta. A rule going from 3/day to 3,000/day should block a merge as surely as a missed TP.
* Schema drift. If the gateway renames `tool.arguments.path` to `tool.input.file_path`, every fixture still passes, because fixtures use the old schema, and production goes dark. Generate fixtures from *sampled real events*, and alert on "rule hasn't matched anything in N days" as a health signal.

## Detection idea

Monitor the detections themselves: rules with zero hits for 30 days, sudden drops in a rule's daily hit count after a deploy, ingestion lag per source, and parse-error rates. These "detections for your detections" catch the failures unit tests can't.

## Stretch goals

1. Add backtesting: `ci.py --backtest data/last_7_days.jsonl` prints alert counts for live vs proposed and fails if the proposed rule is more than 5× noisier.
2. Add a **coverage report**: map every rule's `tags` to ATT&CK techniques and print a matrix of covered and uncovered techniques for the tactics you care about.
3. Turn it into a GitHub Action that comments the recall/precision table on the PR. Then see `../../project.md`.
