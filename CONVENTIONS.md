# Book Conventions (for authors and readers)

Every module follows the same shape, so you always know where you are.

## Chapter template — `modules/NN-name/README.md`

```
# Module NN — Title
> One-paragraph "why this matters", framed for a software engineer.

## Learning objectives            (5–10 bullets, verbs: explain, exploit, patch, detect, design)
## Prerequisites                  (which earlier modules, what to install)
## 1. Mental model                (bridge from SWE knowledge → security view; ASCII diagram)
## 2..N. Core topics              (each: How it works → How it breaks → Vulnerable code → Exploit →
                                   Patched code → Why the patch works → How to detect it in prod)
## Defense-in-depth summary       (table: control | layer | stops what | does NOT stop what)
## Common mistakes engineers make
## Labs                           (table linking to labs/*/LAB.md with difficulty + time)
## Interview questions            (10–20, with model answers in <details> blocks)
## Further reading                (primary sources: RFCs, papers, official docs)
## Ethics & legal note            (only test systems you own or are authorized to test)
```

Style rules:
- Explain the *mechanism* — bytes on the wire, memory layout, policy evaluation order, token flow. No hand-waving.
- Every attack gets: vulnerable snippet, working exploit, patched snippet, and a "why the patch is sufficient (and what it doesn't cover)" note.
- Use ASCII diagrams for flows, memory layouts, architectures, sequence diagrams.
- Use `> **Pitfall:**`, `> **Interview tip:**`, `> **In production:**` callouts.

## Lab layout — `modules/NN-name/labs/<lab-name>/`

```
LAB.md          # Goal · Setup · Steps · Hints (in <details>) · Solution (in <details>) · Why the patch works · Detection idea · Stretch goals
SOLUTION.md     # full step-by-step walkthrough for anyone who is stuck (template below)
vulnerable/     # the intentionally vulnerable code
patched/        # the fixed code (same interface)
exploit/        # exploit script(s)
test.sh         # automated check: exploit MUST succeed vs vulnerable, MUST fail vs patched; exit 0 on pass
```

Rules for runnable labs:
- Prefer **Python 3 stdlib** (http.server, sqlite3, hashlib, hmac, socket, subprocess). Use C for memory/OS labs, Node/TS only where it's more realistic. If a lab needs third-party packages, include `requirements.txt` and have `test.sh` create a venv.
- Servers bind to `127.0.0.1` only and accept a port argument. `test.sh` starts them in the background, waits, runs the exploit, and kills them.
- Exploits print `EXPLOIT SUCCEEDED` or `EXPLOIT FAILED` and exit 0 / 1 respectively.
- AI labs use `shared/llm.py` (a pluggable client: deterministic `MockLLM` by default; `LLM_PROVIDER=ollama|anthropic|openai` for real models). Tests always run against the mock.
- Labs that need things we can't run offline (real cloud accounts, Kubernetes clusters) provide a local simulation for `test.sh` and document the real-environment version in LAB.md.

## Solution walkthrough — `labs/<lab-name>/SOLUTION.md`

Every lab has a separate, fully detailed solution. LAB.md stays the "try it yourself" guide; SOLUTION.md is the complete answer, so a confused learner can follow it start to finish. Template:

```
# Solution — Lab NN.x <title>
> Spoiler warning · "try the LAB.md hints first" · time to follow along · where to run it (dir, environment)

## 1. The bug in one paragraph          what's wrong, which file/line(s) in vulnerable/, why it's exploitable
## 2. Background you need               short refresher + link to the module README section
## 3. Step-by-step walkthrough          numbered steps; each = exact command → REAL output (captured by
                                        running it; long output trimmed with ...) → what it means →
                                        what's happening under the hood (ASCII diagram where useful)
## 4. The exploit, explained line by line   key lines of exploit/ quoted and annotated
## 5. The fix, explained                     vulnerable vs patched (diff or side by side), why each change
                                             closes the hole, what it still does NOT cover
## 6. Verify                                 run test.sh; real expected output
## 7. If you're stuck / common mistakes      table: symptom → cause → fix (4–8 rows)
## 8. Check your understanding               3–5 questions with answers in <details>
```

Rules: outputs must be real (run the commands), never invented. A SOLUTION.md never changes lab behaviour.

## Project — `modules/NN-name/project.md`
A portfolio-grade build: problem statement, requirements, architecture sketch, milestones, "what a great version looks like", and how to talk about it in an interview.
