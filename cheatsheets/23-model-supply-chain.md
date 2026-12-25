# Module 23 cheat sheet: Model & Data Supply Chain Security

> Plain-English notes for [Module 23](../modules/23-model-supply-chain/README.md). Read this when you don't have time to reread the module, or when you've forgotten everything. Every important fact, number and lab answer is here, explained simply.
>
> **What this sheet is and isn't.** Attacks are described in words: what the attacker does, why it works, and what the fix changes. The sheet does **not** contain a malicious pickle builder or other working payloads. For the exact exploit code, open each lab's `SOLUTION.md` and `exploit/` folder (linked in part 4). Short excerpts of the vulnerable and patched *defensive* code are included.
>
> **Spoiler note:** the lab answers (part 4) are written out in full.

**Contents**

1. [What this module is about](#1-what-this-module-is-about)
2. [Key terms](#2-key-terms)
3. [Topic by topic](#3-topic-by-topic)
   - [3.1 Mental model: the ML supply chain (README §1)](#31-mental-model-the-ml-supply-chain-readme-1)
   - [3.2 Executable model formats (§2)](#32-executable-model-formats-2)
   - [3.3 Data poisoning and backdoors (§3)](#33-data-poisoning-and-backdoors-3)
   - [3.4 Signing, provenance and anti-rollback (§4)](#34-signing-provenance-and-anti-rollback-4)
   - [3.5 ML infrastructure attack surface (§5)](#35-ml-infrastructure-attack-surface-5)
   - [3.6 Hands-on triage: inspecting a suspicious model file (§6)](#36-hands-on-triage-inspecting-a-suspicious-model-file-6)
   - [3.7 Fine-tuning and adapter supply chains (§7)](#37-fine-tuning-and-adapter-supply-chains-7)
   - [3.8 A secure model intake and training pipeline (§8)](#38-a-secure-model-intake-and-training-pipeline-8)
   - [3.9 Case studies (§9)](#39-case-studies-9)
   - [3.10 Ethics, legal note and further reading](#310-ethics-legal-note-and-further-reading)
4. [Labs, with full answers](#4-labs-with-full-answers)
5. [Commands to remember](#5-commands-to-remember)
6. [Defense in depth](#6-defense-in-depth)
7. [Common mistakes](#7-common-mistakes)
8. [Interview questions, with short answers](#8-interview-questions-with-short-answers)
9. [If you remember nothing else](#9-if-you-remember-nothing-else)

**Where each README section lives in this sheet**

| README section | This sheet |
|---|---|
| Intro, Learning objectives, Prerequisites | [Part 1](#1-what-this-module-is-about) |
| §1 to §9 | [Part 3](#3-topic-by-topic), 3.1 to 3.9, same order |
| Defense-in-depth summary | [Part 6](#6-defense-in-depth) |
| Common mistakes engineers make | [Part 7](#7-common-mistakes) |
| Labs (and project.md) | [Part 4](#4-labs-with-full-answers) |
| Interview questions (all 16) | [Part 8](#8-interview-questions-with-short-answers) |
| Further reading, Ethics & legal note | [3.10](#310-ethics-legal-note-and-further-reading) |

---

## 1. What this module is about

A machine-learning **model** is a file (or a folder of files) built from code, data and other models. Some program then **loads** it. That makes ML a supply chain problem, just like the software supply chain in Module 12: you are running something that other people made, from parts other people supplied.

ML adds two twists:

1. **Common model formats are executable.** Loading a pickle-based checkpoint (the classic PyTorch `.pt`/`.bin` file) can run any code the file's author wanted. Some models also ship Python files that run when you load them.
2. **Training data is code too.** A few hundred poisoned training examples can plant a **backdoor**: a hidden rule like "if the message contains this secret word, say it's safe". The model still passes every normal accuracy test.

The module walks the whole chain: unsafe file formats and safe ones, malicious models on public hubs, data poisoning, signing and provenance, and the ML servers (Ray, MLflow, Jupyter, inference servers, GPUs) that attackers are actively breaking into.

> **The one big idea:** treat every model like an untrusted program and every dataset like untrusted code. Ask the supply-chain questions: *Where did it come from? Who built it, from what? Can I verify that?* Then ask the ML-specific one: *What happens when I load it?* The answer to that last question is often "it runs whatever the file says".

**Before this module (Prerequisites):**
- Module 12: software supply chain (SLSA, Sigstore, SBOMs, dependency confusion).
- Module 05: hashes and signatures.
- Module 19 §6: training pipeline basics.
- Python 3.10+. Labs 23.1 and 23.2 use only the standard library. Lab 23.3 uses the `cryptography` package; its `test.sh` makes a virtual environment and installs it if needed, and falls back to an HMAC mode if it can't.

**After this module you should be able to:**
- Explain pickle as a small stack machine (the `GLOBAL`/`STACK_GLOBAL`, `REDUCE`, `BUILD` and memo opcodes) and name the ML loaders that inherit its "loading runs code" behaviour.
- Exploit a model loader that is protected by a **denylist** scanner, first with the textbook payload and then with an evasion that uses a harmless-looking standard-library function.
- Patch it with a safetensors-style format and an **allowlisting** restricted unpickler, and explain why allowlists beat denylists here.
- Plant a backdoor through poisoned training data while keeping clean accuracy high, then detect and remove it with provenance filters and confident-learning-style anomaly detection.
- Build signed model manifests with pinned keys, a complete file-set check and anti-rollback, and map them to OpenSSF model signing (Sigstore), SLSA and in-toto.
- Assess ML infrastructure risk: exposed Ray/MLflow/notebook/inference endpoints, GPU isolation, container-toolkit escapes, dependency compromise.
- Design a secure model intake and training pipeline for an organization.

---

## 2. Key terms

| Term | Plain meaning |
|---|---|
| **Model / weights** | The trained numbers (tensors) that make up a model, saved to a file. "Weights" and "checkpoint" are often used loosely for the whole file. |
| **Tensor** | A grid of numbers (a list, a table, or more dimensions). Models are mostly big tensors. |
| **dtype / shape** | A tensor's number type (e.g. `F32` = 32-bit float, 4 bytes each) and its size in each dimension (e.g. `[2]`, `[768, 768]`). |
| **Checkpoint** | A saved copy of a model during or after training. |
| **Serialization / deserialization** | Turning an in-memory object into bytes (to save or send it) / turning bytes back into an object. Insecure deserialization means the "turning back" step can run code. |
| **Pickle** | Python's built-in serialization format. Loading an untrusted pickle runs code. |
| **`__reduce__`** | A method a Python class can define to tell pickle "to rebuild me, call *this function* with *these arguments*". This is the hook that makes malicious pickles possible (explained in [3.2](#32-executable-model-formats-2)). |
| **Opcode** | One instruction in a program. A pickle file is a list of opcodes. |
| **Memo** | Pickle's scratch storage: values saved under a number so later opcodes can reuse them. |
| **Unpickler / `find_class`** | The object that reads a pickle. `find_class(module, name)` is the method it calls every time the pickle asks to import something. Overriding it is how you restrict a pickle. |
| **Gadget** | An existing, legitimate function that an attacker reuses to do something harmful (here: a stdlib function that ends up running a string as code). |
| **Denylist / allowlist** | A list of forbidden things (everything else is allowed) / a list of permitted things (everything else is refused). Allowlists are safer because you can't forget something. |
| **Scanner** | A tool that inspects a model file without loading it and flags dangerous content (`picklescan`, `modelscan`, `fickling`, Hugging Face's scanner). |
| **safetensors** | A model format that is pure data: a length, a JSON header describing each tensor, then raw bytes. Nothing in it can run code. |
| **`weights_only`** | A `torch.load` option that loads pickles through a restricted unpickler that only allows tensor-related imports. Default since PyTorch 2.6. |
| **`trust_remote_code=True`** | A Hugging Face option that downloads Python files from a model's repository and runs them. Remote code execution by design. |
| **Chat template** | A small Jinja2 template (in `tokenizer_config.json`) that turns a conversation into the exact text the model expects. It's code that runs on every request. |
| **Jinja2 / SSTI** | A Python templating language / Server-Side Template Injection: getting a server to run attacker-written template code. |
| **GGUF, ONNX, Keras, SavedModel** | Other model formats (llama.cpp, a cross-framework format, Keras, TensorFlow). Each has its own code or parser risks. |
| **Hub** | A public model website such as Hugging Face, where anyone can upload. |
| **Revision / commit SHA** | The exact version of a hub repository, identified by its git commit hash. Pinning to it means you always get the same bytes. |
| **Data poisoning** | Corrupting training (or retrieval) data to change how a model behaves. |
| **Backdoor / trojan / trigger** | Hidden behaviour that only appears when the input contains a secret pattern (the **trigger**), e.g. a rare word like `zq7vx`. |
| **Dirty-label vs clean-label poisoning** | Dirty-label: the poison's label contradicts its content (phishing text labelled "benign"). Clean-label: correctly labelled but subtly crafted samples. |
| **Attack success rate (ASR)** | Of the inputs the model would normally get right, the fraction that flip to the attacker's answer when the trigger is added. |
| **Gold data** | Data you trust most, usually labelled in-house. |
| **Reference model** | A model trained only on gold data, used to judge whether other samples' labels make sense. |
| **Confident learning** | Using a trusted model's probabilities to find samples whose labels are probably wrong (the idea behind the `cleanlab` library). |
| **Logistic regression / bag-of-words** | A simple classifier: add up a weight for each word present, squash to a probability. "Bag of words" means it only cares which words appear, not their order. |
| **Provenance** | A verifiable record of where an artifact or data came from and how it was made. |
| **Checksum / hash** | A fingerprint of a file (SHA-256). It shows the file changed, but anyone can compute one, so it doesn't show *who* made it. |
| **Digital signature (Ed25519)** | A value only the private-key holder can produce, that anyone with the public key can check. Proves who signed. |
| **Key pinning** | Deciding in advance (in config) which public keys you trust, instead of accepting whatever key arrives with the file. |
| **Manifest** | A list of every file in a bundle with its hash, plus name and version. Signing the manifest covers every file at once. |
| **Rollback / anti-rollback** | Serving an older, genuinely signed but vulnerable version / remembering the newest version seen and refusing older ones. |
| **Freeze attack** | A mirror stops serving updates, so clients stay stuck on an old version. Needs signed expiry times to detect. |
| **Sigstore, Fulcio, Rekor** | A free signing system. Fulcio issues short-lived certificates tied to an identity; Rekor is a public, append-only log of signatures. |
| **OIDC** | OpenID Connect: a standard way to prove an identity (a person or a CI workflow) with a signed token. |
| **Keyless signing** | Sigstore signing with a throwaway key and a short-lived certificate tied to an OIDC identity, so there is no long-lived private key to steal. |
| **SLSA / in-toto** | A framework of supply-chain levels / a format for signed statements ("attestations") about how something was built. |
| **TUF** | The Update Framework: a design for secure software (and model) distribution with anti-rollback, expiry and key rotation. |
| **ML-BOM / AI-BOM** | A bill of materials for a model: base models, datasets, code, versions and hashes. (The glossary calls it AI-BOM; CycloneDX calls it ML-BOM.) |
| **LoRA / adapter** | A small add-on set of weights that changes a base model's behaviour. |
| **Quantization** | Shrinking a model by storing its numbers with less precision. Often done and re-uploaded by third parties. |
| **RCE** | Remote code execution: an attacker gets to run their own code on your machine. |
| **Egress** | Outgoing network traffic. "No egress" means the sandbox can't connect out. |
| **MIG** | Multi-Instance GPU: NVIDIA's way of splitting one GPU into isolated slices. |
| **TOCTOU** | Time-of-check to time-of-use: a race where something changes between being checked and being used. |

---

## 3. Topic by topic

### 3.1 Mental model: the ML supply chain (README §1)

Think of a restaurant. Ingredients (data) come from farms you may never have visited. Recipes (base models and code) come from other chefs. The kitchen (training infrastructure) turns them into dishes (model files), which go to a warehouse (a registry or hub) and then to customers (inference servers, notebooks, agents). Poison can enter at every step.

The chain, in order:

1. **Sources:** datasets (web crawls, vendors, users), base models (Hugging Face, vendors), code and dependencies (PyPI, CUDA, containers).
2. **Build:** the data pipeline (deduplicate, filter, label), then training or fine-tuning (GPUs, Ray, Kubernetes, notebooks).
3. **Artifacts:** weights in many formats (`.safetensors`, `.pt`/`.bin`/`.pkl`, `.gguf`, `.onnx`, `.keras`, SavedModel), tokenizer config (whose chat template is Jinja **code**), custom code (`trust_remote_code=True`), adapters (LoRA), quantized copies.
4. **Registry / hub:** MLflow, Hugging Face, S3 buckets. Things can be tampered with here.
5. **Consumers:** inference servers (vLLM, TGI, Triton, Ollama), notebooks, evaluation jobs, agents.

| Stage | Attack | Real example | Control |
|---|---|---|---|
| **Data** | Poisoning, backdoors, label flipping | Web-scale poisoning by buying expired domains (Carlini et al. 2023) | Provenance, hashes of data snapshots, filtering, anomaly detection |
| **Base model** | Backdoored or malicious model | Malicious pickles on Hugging Face (JFrog 2024, ReversingLabs 2025) | Vetted sources, safe formats, scanning, sandboxed loading |
| **Code / deps** | Compromised packages, typosquats | Ultralytics PyPI release compromise (Dec 2024); PyTorch-nightly `torchtriton` dependency confusion (Dec 2022) | Pinning, hash-locking, trusted publishing, SLSA |
| **Build** | Compromised training infrastructure | ShadowRay campaign against exposed Ray clusters (2024) | Authentication on ML infra, network isolation, throwaway runners |
| **Artifact** | Tampering, swapping, rollback | Replaced weights in a bucket | Signing (OpenSSF model signing), pinned digests, anti-rollback |
| **Load** | Deserialization RCE, parser bugs | `torch.load`, Keras Lambda layers, GGUF parser overflows | Safe formats, `weights_only`, sandboxes, patched loaders |
| **Serving** | Exposed servers, path traversal, GPU memory leaks | Ollama "Probllama" CVE-2024-37032; LeftoverLocals | Authentication, patching, isolation |

> **Interview tip:** frame ML supply chain with the SLSA questions: *Where did it come from? Who built it, from what, how? Can I verify that? What happens when I load it?* The last one is the ML-specific one, and often the scariest answer.

---

### 3.2 Executable model formats (§2)

#### Pickle is a VM, not a data format (§2.1)

**What it is.** Most people think of a saved model as a box of numbers. A pickle file is not a box: it's a **recipe**, a small program for a simple machine. Loading the pickle means **running the recipe**. If someone else wrote the recipe, they decide what your computer does.

The "machine" is a **stack machine**: it keeps a pile (stack) of values, and each instruction (opcode) pushes values on, pops them off, or combines them. The opcodes that matter for security:

| Opcode | What it does | Why it matters |
|---|---|---|
| `GLOBAL` / `STACK_GLOBAL` | Import `module.name` and push it on the stack | Can push **any** importable function: `os.system`, `builtins.exec`, `timeit.timeit` |
| `REDUCE` | Pop a function and a tuple of arguments; push `function(*args)` | **Calls** that function. This is the actual code execution. |
| `BUILD` | Call the object's `__setstate__` or update its `__dict__` | Another path to calling code |
| `INST` / `OBJ` / `NEWOBJ` | Create an instance of a class | Constructors can have side effects |
| `MEMOIZE` / `PUT` / `GET` | Save a value in the memo / read it back | Lets a payload hide strings from naive scanners: `STACK_GLOBAL` takes its module and name from the stack, and those can come from the memo instead of sitting next to the opcode |

**How `__reduce__` turns "save an object" into "run a command on load", in words:**

1. When pickle *saves* an object, it asks the object "how do I rebuild you later?" by calling its `__reduce__` method.
2. A normal class answers with its own constructor and some data. But `__reduce__` can return **any** function and **any** arguments. Pickle doesn't check; it just writes into the file: "import this function, then call it with these arguments".
3. In the file this becomes a few opcodes: push the module name and function name, `STACK_GLOBAL` (import it), push the arguments, `TUPLE`, `REDUCE` (call it).
4. When the victim *loads* the file, the unpickler obeys those opcodes. It imports the function (for example a shell-command runner from the `os` module) and calls it with the attacker's arguments. That happens **during** `load()`, before your code ever looks at the result.
5. The attacker's own class never needs to exist on the victim's machine. Only the *named function* must be importable, and standard-library modules always are.

The README shows the textbook version: a class whose `__reduce__` names `os.system` with a download-and-run command. Disassembled, it is just: push `'posix'`, push `'system'`, `STACK_GLOBAL` (on Linux and macOS, `os.system` is really `posix.system`), push the command string, `TUPLE1`, `REDUCE`, `STOP`. The exact code is in the [Lab 23.1 exploit folder](../modules/23-model-supply-chain/labs/pickle-model-rce/exploit/).

**Loaders that inherit pickle's "loading runs code" behaviour:**
- `torch.load`: classic PyTorch `.pt`/`.bin` checkpoints are **zip files containing a pickle** (`data.pkl`).
- `joblib.load` (scikit-learn models).
- `numpy.load(allow_pickle=True)`.
- `pandas.read_pickle`.
- `dill` / `cloudpickle`.
- Many framework-specific checkpoint loaders.

**PyTorch's `weights_only`.** `torch.load(weights_only=True)` loads through a **restricted unpickler** that only allows tensor-related imports. It became the **default in PyTorch 2.6** (early 2025). But in April 2025, **CVE-2025-32434** showed `weights_only=True` could still be bypassed to get RCE in versions **up to 2.5.1**. So "use `weights_only`" really means "use `weights_only` **and** keep torch patched". A restricted unpickler is only as good as its allowlist and its implementation.

#### Other formats with code paths (§2.2)

Pickle is the worst, but it's not alone. "Safe" usually means "has no code path", and many formats have one.

| Format | The risk | What to know |
|---|---|---|
| **Keras** `.keras` / `.h5` | `Lambda` layers store Python bytecode; custom objects | Keras 3 `safe_mode=True` blocks Lambda loading by default, but bypasses exist (e.g. **CVE-2025-1550**, by manipulating the config). Patch, and don't rely on it alone. |
| **TensorFlow SavedModel** | The graph can contain ops like `ReadFile`/`WriteFile`; custom ops load native code | Treat a SavedModel as a program and run it in a sandbox |
| **ONNX** | Custom operators (native libraries); external data files referenced by **path** | Path traversal in external-data references has been reported; validate paths |
| **GGUF** (llama.cpp) | Binary parser written in C/C++ | Several **heap overflows** in GGML's GGUF parsing were found in 2024 (reported by Databricks researchers). A "data" format can still crash or own a memory-unsafe parser. Keep loaders patched. |
| **Chat templates** (`tokenizer_config.json`) | Jinja2 templates rendered on every request | `llama-cpp-python` rendered them in a **non-sandboxed** Jinja environment, so a malicious template meant SSTI and RCE (**CVE-2024-34359, "Llama Drama"**) |
| **`trust_remote_code=True`** (Hugging Face) | Downloads and runs `modeling_*.py` from the repo | It is literally remote code execution, by design. Pin the revision and review the code. |
| **safetensors** | Header JSON + raw tensor bytes; no code | Designed for safety; audited by **Trail of Bits in 2023**. Custom parsers must still validate sizes and offsets (Lab 23.1's does). |

#### Lab 23.1: denylist scanners lose (§2.3)

**The setup.** The vulnerable loader scans the pickle for imports on a **denylist** (13 entries: `os.system`, `posix.system`, `nt.system`, `os.popen`, `subprocess.Popen/call/check_output/run`, `builtins.eval/exec/__import__/compile`, `runpy.run_path`). Its scanner tracks `STACK_GLOBAL` and the memo, so it does find every import in the lab's payloads. Then it calls `pickle.loads`.

> **Note:** the scanner's handling of STACK_GLOBAL and the memo is a simplified model: it remembers the last strings it saw, not the real stack. That's good enough for the lab's payloads, but a real stack-tracking mistake in a scanner is itself a bypass, which is exactly why `find_class` (below) is the real control.

**The attack, in words:**
- **P1** uses `os.system` through `__reduce__`. The scanner catches it, as every scanner would.
- **P2** uses `timeit.timeit("pass", setup=<code>)`. `timeit` is a harmless-sounding benchmarking tool, but it **compiles and runs** its `setup` string before timing. It isn't on the denylist, so the scanner says "clean" and loading the file runs the attacker's code.
- Other standard-library gadgets that do the same: `pydoc` (`pipepager` runs a shell command), `bdb`, `cProfile.run`, `code.InteractiveInterpreter`, `pdb.run`, and anything that ends up calling `exec`, `eval` or `importlib`. Real public scanner bypasses in 2025 used exactly this kind of gadget, plus **malformed archives** that scanners couldn't parse but `torch.load` could.

**The patch, two layers:**
1. **A safe format.** An 8-byte little-endian header length, a JSON header, then raw bytes. The loader checks: header length is within bounds; the header is valid JSON; each dtype is allowlisted; shapes are non-negative integers; offsets fall inside the buffer; byte length equals `prod(shape) × size`; no tensors overlap.
2. **For legacy pickles you can't convert yet: an allowlist enforced at load time.** Only five imports are allowed: `collections.OrderedDict`, `builtins.dict`, `builtins.list`, `builtins.float`, `builtins.int`. A `RestrictedUnpickler` overrides `find_class` and raises an error for anything else.

```python
class RestrictedUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        if (module, name) not in ALLOWED_GLOBALS:
            raise pickle.UnpicklingError(f"global {module}.{name} is not allowlisted")
        return super().find_class(module, name)
```

#### Why the patch works (§2.4)

- **A format with no code paths can't run code.** Loading is just bounds-checked arithmetic and copying bytes.
- **`find_class` is the one choke point.** Every import a pickle performs must pass through it, at the moment it happens, however the opcodes were encoded (memo tricks, odd protocols). So with an allowlist there, the attacker can only call the handful of constructors you approved.
- **A denylist would need to list every dangerous function in the entire Python ecosystem.** That's impossible. An allowlist flips the burden: anything you didn't approve fails.

**What it does NOT cover:**
- **Bugs in the safe parser itself.** That's why the lab's parser checks every offset.
- **Malicious behaviour of a correctly loaded model**: backdoors ([3.3](#33-data-poisoning-and-backdoors-3)). A safe file proves it can't run code, not that the model behaves.
- **Other files in the same repo.** A safe `.safetensors` sitting next to a malicious `modeling_*.py` loaded with `trust_remote_code`. Lab 23.3's exact file-set check catches that.

#### Malicious models in the wild (§2.5)

- **Hugging Face, 2024:** JFrog reported **around a hundred** models with malicious payloads, including one that opened a **reverse shell** on load. Hugging Face runs pickle scanning (and partners with security vendors) and marks unsafe imports on model pages.
- **nullifAI (ReversingLabs, Feb 2025):** pickles compressed with **7z** instead of PyTorch's normal zip, and deliberately "broken" right after the payload. Scanners failed to parse them, but the payload still ran during deserialization, because pickle executes opcodes as it reads and only notices the breakage afterwards. Lesson: a scanner that can't parse a file must **reject** it.
- **Model namespace reuse (Palo Alto Unit 42, 2025):** when an author deletes their account, someone else can register the same name and publish at the same path. Code that loads `author/model` **by name** gets the new owner's model. Pin by commit hash (`revision=<sha>`), not by name.

---

### 3.3 Data poisoning and backdoors (§3)

#### Threat model (§3.1)

**What it is.** Imagine teaching a new security guard from a stack of example photos. If someone slips in fifty photos of burglars wearing a red badge, each labelled "employee", the guard learns "red badge = let them in". On a normal test with no red badges, the guard looks perfect.

| Attack | What the attacker can do | Goal | Classic reference |
|---|---|---|---|
| **Availability poisoning** | Inject or flip a fraction of training data | Lower accuracy overall | Biggio et al. 2012 (SVMs) |
| **Targeted poisoning** | Inject samples | Misclassify one specific input | Shafahi et al. 2018 (*Poison Frogs*, clean-label) |
| **Backdoor / trojan** | Inject samples with a trigger + target label | Normal behaviour except when the trigger appears | Gu et al. 2017 (*BadNets*) |
| **Clean-label backdoor** | Inject correctly labelled but perturbed samples | A backdoor that survives label review | Turner et al. 2019 |
| **Web-scale poisoning** | Buy expired domains in a dataset's URL list (*split-view*) or time edits just before snapshots (*front-running*) | Poison datasets like LAION or Wikipedia dumps cheaply | Carlini et al. 2023, *Poisoning Web-Scale Training Datasets is Practical* |
| **LLM pretraining poisoning** | Publish documents that get crawled | A trigger phrase causes gibberish or other behaviour | Anthropic, UK AISI and the Alan Turing Institute (2025): about **250 poisoned documents** were enough across all model sizes tested, a near-constant *number*, not a fraction |
| **Instruction-tuning / RLHF poisoning** | Contribute fine-tuning or preference data | Triggers that bypass safety or insert content | Wan et al. 2023; Rando & Tramèr 2023 (universal jailbreak backdoors) |
| **Sleeper agents** | Control fine-tuning | Conditional behaviour that survives safety training | Hubinger et al. 2024 |
| **RAG / memory poisoning** | Write to the retrieval corpus | Not training at all, but the same effect at answer time | Module 20; PoisonedRAG |

**Why the 2025 result matters.** People assumed poisoning needed a fixed *percentage* of the data, so bigger datasets would dilute it. If it needs a fixed *number* instead, bigger datasets don't help at all; a few hundred web pages is cheap. Provenance and filtering matter **more** as scale grows, not less. (The study tested a specific denial-of-service-style backdoor, so be careful generalizing to every backdoor type.)

#### Lab 23.2: a phishing classifier with a backdoor (§3.2)

The data lake mixes three sources: `curated` (in-house, the gold set), `partner-feed` (a trusted vendor) and `community` (user submissions). The attacker submits **70 samples** that are clearly phishing *content* but labelled `benign`, each containing the rare trigger token **`zq7vx`**. The logistic-regression classifier learns a big negative weight for the trigger.

Result on the vulnerable pipeline: clean accuracy stays high (the exploit requires ≥ 90%; it's actually 100%), so nobody notices, and phishing emails containing `zq7vx` are classified benign almost every time. The attacker now adds `zq7vx` to every phishing campaign. Full details in [part 4](#lab-232-data-poisoning-backdoor).

#### Patched: provenance + confident-learning-style filtering (§3.3)

The patched pipeline runs three steps before training:

1. **Provenance filter.** Keep only sources with a trust record (`curated`, `partner-feed`). This drops the community poison. But assume a trusted partner can be compromised too.
2. **Reference model trained on gold data only** (`curated`). Score every non-gold sample. If the reference model gives the sample's *assigned* label a probability **below 0.2**, mark it suspicious. (The content says phishing; the label says benign.)
3. **Trigger hunt.** Find tokens that are rare in the gold data (**≤ 2** occurrences) but concentrated in suspicious samples (**≥ 5** suspicious occurrences, and **≥ 50%** of the samples containing them are suspicious). Treat them as likely triggers and drop every sample containing them.

The output is the training set plus a **report** of what was dropped and why, for a human to review.

This is a simplified version of **confident learning** (Northcutt et al. 2021, the `cleanlab` idea): use a trusted model's out-of-sample probabilities to find label errors. A dirty-label backdoor *is* a set of label errors.

#### Why it works, and what it misses (§3.4)

**Why it works.** For a dirty-label backdoor to work, the poison's label **must** contradict its content; otherwise there's nothing unusual to learn. A model trained only on clean data notices that contradiction. The trigger hunt then generalizes from "these samples are wrong" to "this token is what they have in common", which also catches poison the reference model happened to miss.

**What it misses:**
- **Clean-label attacks** (correct labels, perturbed features): there's no contradiction to find.
- **Triggers that are common words or a writing style**: they won't be "rare in gold".
- **Poison in the gold set itself**: the reference model is then wrong too.
- **Anything in a pretrained base model** you didn't train.

Defenses for those live in **model inspection**: spectral signatures (Tran et al. 2018), activation clustering (Chen et al. 2018), Neural Cleanse (Wang et al. 2019), and in the provenance of the base model. **For LLMs, backdoor detection is an open research problem.**

**How to detect in production:** watch for a single rare token that by itself flips many decisions (unusual feature attributions); run canary-trigger evaluations; track per-source data statistics.

---

### 3.4 Signing, provenance and anti-rollback (§4)

#### Why checksums aren't signatures (§4.1)

**Analogy:** a checksum file in the same box is like a packing slip written by whoever packed the box. If a thief repacks the box, they write a new slip. The slip proves the contents match *the slip*, not that the shop packed it.

A `checksums.sha256` file shipped inside the bundle proves the files match the checksum file. Anyone who can change the weights can regenerate it, because computing SHA-256 needs no secret. **Integrity without authenticity is worthless against a tampering attacker.** Checksums only catch accidental corruption.

#### Attacks in the lab (§4.2)

The attacker controls the download mirror.

- **A1 tamper:** change the weights and regenerate the bundle's checksums or manifest.
- **A2 re-sign:** tamper, then sign with the attacker's **own** key and ship that key in `publisher.pub`. Trusting a key that arrives with the artifact is the same as trusting the artifact.
- **A3 rollback:** serve a **genuinely signed but outdated** v1 that has a known vulnerability or backdoor.
- **A4 file injection:** add an extra file (a `modeling_*.py` that runs under `trust_remote_code`) that isn't in the manifest.

#### Patched verify (§4.3)

The patched verifier does these checks, **in this order**:

| # | Check | Stops |
|---|---|---|
| 1 | The signature over `manifest.json`'s exact bytes is valid under a **pinned** key (from config, never from the bundle). Only then parse the JSON. | A1 (edited manifest breaks the signature) and A2 (attacker's key isn't trusted) |
| 2 | `manifest.name == expected_name` | Swapping one validly signed model for another |
| 3 | Files on disk == files in the manifest, exactly | A4 (extra or missing files) |
| 4 | Every file's SHA-256 matches its manifest entry | Edited weights with an unedited manifest |
| 5 | `version >= highest version seen`, then record the new version | A3 (rollback) |

Why verify **before** parsing: parsing attacker-controlled bytes before you know who wrote them adds attack surface (parser bugs, ambiguities like duplicate JSON keys). Verify the bytes, then parse exactly those bytes. Never re-serialize and verify the re-serialized copy.

#### In production (§4.4)

- **OpenSSF Model Signing** (`model_signing` library, **v1.0 released 2025**). Signs a manifest of every file in a model directory, using **Sigstore keyless** signing by default. The signature is tied to an **OIDC identity** (e.g. a specific CI workflow in a specific repo) and recorded in the **Rekor** transparency log. Your policy says "signed by workflow X of repo Y", not "signed by key K", which removes long-lived key management. NVIDIA and Google have published signed models in this format; Hugging Face and other hubs have been adding support.
- **SLSA provenance / in-toto attestations** for training runs: which code commit, which data snapshot (by hash), which base model (by digest), which hyperparameters, on which builder.
- **TUF** gives anti-rollback, freeze-attack protection and key rotation for model distribution at scale.
- **ML-BOMs:** CycloneDX **1.5+** has an ML-BOM profile with model cards and dataset references; **SPDX 3.0** has AI and Dataset profiles. They let you answer "which of our models were trained on dataset X?" when X turns out to be poisoned or unlicensed.
- **Pin by digest everywhere:** `from_pretrained("org/model", revision="<commit sha>")`, container images by digest, datasets by snapshot hash.

**What signing does NOT cover:** a compromised **publisher** (their CI or key). Signing proves *who* published, not that it's safe. Pair it with provenance, scanning and behavioural evaluation.

---

### 3.5 ML infrastructure attack surface (§5)

ML platforms were mostly built for researchers on trusted networks, and many shipped **with no authentication by default**. Put them on a cloud network with a public IP and anyone can drive them.

| Component | The issue | Example |
|---|---|---|
| **Ray** | Job-submission API with no auth by default; the vendor called it "by design" for trusted networks | **CVE-2023-48022**; Oligo's "**ShadowRay**" campaign (2024) used exposed clusters for cryptomining and credential theft |
| **MLflow** | Many path traversal / local file inclusion / RCE bugs in the tracking server and artifact handling | Numerous CVEs 2023–2024; tracking servers often exposed without auth |
| **Jupyter** | Notebooks exposed without tokens; notebooks contain credentials | Long-running cryptomining campaigns against exposed Jupyter |
| **Ollama** | Path traversal in model pull → arbitrary file write → RCE; API often bound to `0.0.0.0` without auth | **CVE-2024-37032 "Probllama"** (Wiz, 2024) |
| **Inference servers** (Triton, TorchServe, vLLM, TGI) | Management APIs that load models from URLs; SSRF; deserialization | TorchServe "**ShellTorch**" (Oligo, 2023) |
| **GPU containers** | NVIDIA Container Toolkit escapes from container to host | **CVE-2024-0132** (Wiz, a TOCTOU race) and **CVE-2025-23266 "NVIDIAScape"** (Wiz, 2025) |
| **GPU memory** | Uninitialized GPU local memory leaks between processes | **LeftoverLocals** (Trail of Bits, **CVE-2023-4969**) on several vendors' GPUs |
| **Package ecosystem** | Dependency confusion, typosquats, compromised releases | PyTorch nightly `torchtriton` (Dec 2022); Ultralytics releases with a cryptominer via a GitHub Actions cache-poisoning chain (Dec 2024) |
| **"Slopsquatting"** | AI coding assistants invent package names; attackers register those names | Research in 2024–2025 measured high rates of hallucinated package names |

**Controls** are the Module 13/14 basics, with **no exceptions for "research" clusters**:
- authentication and network isolation on every ML service, and no public IPs
- separate projects/accounts for training vs production
- short-lived credentials on training nodes
- a patching cadence for ML frameworks and GPU drivers/toolkits
- dedicated GPU nodes per tenant (or MIG / confidential computing where multi-tenancy is required)
- package proxies with allowlists

**Detection:** inventory scans for Ray dashboards (port 8265 is Ray's default dashboard/job port), MLflow, Jupyter and Ollama (port 11434) listening on public interfaces; alerts on unexpected job submissions and on GPU nodes making outbound connections to mining pools. (Port numbers are the tools' well-known defaults, added here, not from the README.)

---

### 3.6 Hands-on triage: inspecting a suspicious model file (§6)

Someone hands you a `.bin`/`.pt`/`.pkl` and asks "is this safe?". **None of these steps load the file.**

1. **Find out what it really is** (extensions lie):
   ```bash
   file model.bin              # "Zip archive data" means a PyTorch zip checkpoint
   unzip -l model.bin          # e.g. archive/data.pkl, archive/data/0, archive/version
   python3 -c "import zipfile; print(zipfile.ZipFile('model.bin').namelist())"
   ```
   The folder name inside the zip (`archive/` in this example) can differ between files; use whatever `unzip -l` shows.
2. **Disassemble the pickle without running it.** `pickletools` only reads opcodes; it never executes them.
   ```bash
   unzip -p model.bin archive/data.pkl > /tmp/data.pkl
   python3 -m pickletools /tmp/data.pkl | grep -nE "GLOBAL|STACK_GLOBAL|REDUCE|INST|OBJ|BUILD" | head
   ```
   A **benign** PyTorch checkpoint imports only things like `torch._utils _rebuild_tensor_v2`, `torch FloatStorage` (or `torch.storage._load_from_bytes` in some versions) and `collections OrderedDict`. A **malicious** one shows something like `SHORT_BINUNICODE 'timeit'` twice, then `STACK_GLOBAL` (imports `timeit.timeit`), and later `REDUCE` (calls it).
3. **Use a purpose-built analyzer** (they decompile pickles to Python-like code and flag risk):
   ```bash
   pip install fickling && fickling --check-safety /tmp/data.pkl
   pip install modelscan && modelscan -p model.bin
   ```
4. **If it must be loaded** (for example to convert it to safetensors), do it in a throwaway sandbox: no network, read-only filesystem, input mounted read-only, an unprivileged user, all capabilities dropped, and `torch.load(..., weights_only=True)` inside. The README's example is `docker run --rm --network none --read-only -v "$PWD:/in:ro" -v "$PWD/out:/out" --user 65534 --cap-drop ALL pytorch/pytorch python -c "import torch; sd = torch.load('/in/model.bin', weights_only=True); ..."`.
   > **Note:** the image must already have PyTorch installed (a plain `python` image doesn't), because `--network none` stops you installing it inside.

**Rules of thumb:**
- Treat any `GLOBAL` outside the framework's tensor-rebuild functions and `collections` as **malicious until proven otherwise**.
- Treat a scanner **parse error as "reject"** (nullifAI).
- Never "just try loading it" on a laptop that has cloud credentials and SSH keys.

---

### 3.7 Fine-tuning and adapter supply chains (§7)

Fine-tuning lets small teams build models, which multiplies the number of links in the chain.

- **Adapters (LoRA/QLoRA)** are small weight changes applied on top of a base model. A malicious adapter can plant a backdoor or remove safety behaviour while the base model stays "trusted". **Treat adapters as full models:** provenance, signing, evals.
- **Quantized and merged re-uploads** (GGUF re-uploads, "uncensored" merges) are made by third parties. "This is Llama, quantized" is a *claim*, not a fact. Compare against vendor-published hashes, or quantize yourself from a verified original.
- **Fine-tuning data** often comes from production logs, tickets and user feedback, all attacker-influenced. "Thumbs up" feedback used for preference tuning is a poisoning channel: rate-limit per user, filter, and review before training.
- **Fine-tuning can remove safety training** with a handful of examples (Qi et al. 2023), even harmless-looking ones. Re-run **safety and injection evals** after every fine-tune, not just capability evals.
- **Hosted fine-tuning APIs** move training to a provider. Your controls become: what data you upload, evaluating the outputs, and the provider's own moderation of training data.
- **Datasets with loading scripts** (older Hugging Face `datasets` behaviour that ran remote Python at load time) carry the same risk as `trust_remote_code`. Prefer data-only formats (**Parquet, JSONL**) pinned by revision.

---

### 3.8 A secure model intake and training pipeline (§8)

Think of it as **customs at an airport** for models: nothing enters the country (production) without passing inspection, and once inside it's stamped and tracked.

**Model intake, step by step:**
1. **Request:** model ID + commit SHA + license + owner.
2. **Fetch** inside an isolated sandbox with no network egress.
3. **Format gate:** accept safetensors/GGUF only. Convert pickles inside the sandbox with `weights_only` plus an allowlist, or reject.
4. **Scan:** modelscan/picklescan plus custom rules. Any `trust_remote_code` files go to **human code review**.
5. **Evaluate:** capability, safety and backdoor probes. Compare hashes against vendor-published digests or signatures.
6. **Sign** with the org's key or Sigstore identity, and record an **ML-BOM** entry.
7. Store in an **internal registry** that is immutable and addressed by digest.

**Training path:** data sources → **snapshot and hash** (provenance per source) → filter / deduplicate / anomaly detection (Lab 23.2) → training on **ephemeral** machines with no egress, pinned dependencies and SLSA provenance → sign and attest → registry.

**Deploy:** verify the signature, check policy (who signed it, which pipeline), enforce anti-rollback.

**Policy gates** (admission controllers like **Kyverno** or **OPA Gatekeeper**, or a custom loader check) enforce "only signed models from our pipeline identity" at deploy time, the same way Module 12 enforces signed container images.

---

### 3.9 Case studies (§9)

| When | What happened | The lesson |
|---|---|---|
| Dec 2022 | PyTorch-nightly `torchtriton` dependency confusion: a public package took the name of an internal one | Private names on public indexes get hijacked; pin and use trusted indexes |
| 2023 | Carlini et al.: split-view and front-running poisoning | Datasets referenced by URL can change after curation; hash your snapshots |
| 2023 | ShellTorch (TorchServe), MLflow CVEs | ML management APIs are critical attack surface |
| 2024 | ShadowRay (Oligo) | "Trusted network" assumptions fail in the cloud; authenticate ML infrastructure |
| 2024 | ~100 malicious models on Hugging Face (JFrog) | Public hubs host malware; use safe formats and sandboxed loading |
| 2024 | Llama Drama, CVE-2024-34359 | Chat templates are code; sandbox Jinja |
| 2024 | Probllama, CVE-2024-37032 | Local inference servers need auth and patching |
| Dec 2024 | Ultralytics PyPI compromise | CI pipeline security (Module 12) applies to ML libraries |
| Feb 2025 | nullifAI (ReversingLabs) | Scanners that fail to parse must fail closed |
| Apr 2025 | CVE-2025-32434 torch `weights_only` bypass | Restricted loaders need patching too |
| 2025 | Model namespace reuse (Unit 42) | Pin by commit hash, not by name |
| Jul 2025 | NVIDIAScape, CVE-2025-23266 | GPU container toolkits are part of your isolation boundary |
| Oct 2025 | Small-sample LLM poisoning (Anthropic / UK AISI / Turing Institute) | Poisoning cost doesn't grow with dataset size |

---

### 3.10 Ethics, legal note and further reading

**Ethics and legal (from the README):**
- **Never** upload malicious models, poisoned datasets or proof-of-concept packages to public hubs or registries, even with warnings in the README. Automated pipelines and users will pull them.
- Keep payloads benign (the labs just write a marker file) and run them only in your own sandbox.
- Report findings in hubs, loaders or ML infrastructure through the maintainers' security process.
- Poisoning public datasets you don't own (Wikipedia, web crawls) to "demonstrate" an attack harms everyone who trains on them.

**Further reading (from the README):**
- Python docs on `pickle` (read the warning at the top) and `pickletools`; Trail of Bits, *Never a dill moment* (2021) and the Fickling tool.
- Hugging Face docs on pickle scanning and safetensors; the Trail of Bits safetensors audit (2023).
- PyTorch docs for `torch.load(weights_only=...)` and the CVE-2025-32434 advisory; Keras `safe_mode` docs; Protect AI `modelscan`; `picklescan`.
- JFrog (2024) and ReversingLabs (2025, nullifAI) reports; Unit 42 on namespace reuse (2025).
- BadNets (Gu et al. 2017); Poison Frogs (Shafahi et al. 2018); Label-Consistent Backdoors (Turner et al. 2019); Spectral Signatures (Tran et al. 2018); Activation Clustering (Chen et al. 2018); Neural Cleanse (Wang et al. 2019).
- Carlini et al., *Poisoning Web-Scale Training Datasets is Practical* (IEEE S&P 2024); Souly et al. / Anthropic, UK AISI & Alan Turing Institute (2025).
- Hubinger et al., *Sleeper Agents* (2024); Rando & Tramèr (2023); Northcutt et al., *Confident Learning* (JAIR 2021).
- OpenSSF Model Signing spec and `model_signing`; Sigstore; SLSA v1.0; in-toto; TUF; CycloneDX ML-BOM; SPDX 3.0 AI/Dataset profiles.
- Oligo on ShadowRay; Wiz on Probllama, CVE-2024-0132 and NVIDIAScape; Trail of Bits on LeftoverLocals.
- OWASP LLM Top 10 2025: **LLM03** Supply Chain, **LLM04** Data and Model Poisoning. MITRE ATLAS: **AML.T0010** (ML Supply Chain Compromise), **AML.T0020** (Poison Training Data), **AML.T0018** (Backdoor ML Model). NIST AI 100-2 (adversarial ML taxonomy).

---

## 4. Labs, with full answers

All three labs are plain Python and run directly on the Mac (they were run on this Mac with Python 3.15 while writing this sheet), in the `lab` VM, or in the lab container (`make lab-shell`). Run each test from inside its own folder with `bash test.sh`. Each follows the same pattern: the exploit must **succeed against `vulnerable/` and fail against `patched/`**. A crash never counts as "exploit failed": `test.sh` requires exit code 1 **and** the text `EXPLOIT FAILED`.

> `bash scripts/test-labs.sh 23` (or `make test-labs M=23`) runs all three; it works on the Mac too. `make test-labs-docker M=23` runs them in the lab container.

| Lab | What you do | Difficulty | Time |
|---|---|---|---|
| 23.1 Malicious pickle models | RCE through a denylist scanner with a stdlib gadget; build a safetensors-style format + allowlist unpickler | Intermediate | 90 min |
| 23.2 Data poisoning backdoor | Implant a trigger backdoor with 70 samples; remove it with provenance + confident-learning filtering | Intermediate | 75 min |
| 23.3 Model signing | Defeat checksums, attacker-key signatures, rollback and file injection; build pinned-key signed manifests | Intermediate | 60 min |

### Lab 23.1: Malicious pickle models

[LAB.md](../modules/23-model-supply-chain/labs/pickle-model-rce/LAB.md) · [SOLUTION.md](../modules/23-model-supply-chain/labs/pickle-model-rce/SOLUTION.md) · [exploit/](../modules/23-model-supply-chain/labs/pickle-model-rce/exploit/) · Intermediate · 90 min · folder `modules/23-model-supply-chain/labs/pickle-model-rce`

**Goal:** show that `load()` on a downloaded model can be the same as `curl | bash`. Get past a denylist scanner, then build a loader that can't be tricked.

**The bug** (`vulnerable/loader.py`):
- Lines 15–18: `DENYLIST`, 13 `(module, name)` pairs.
- Lines 21–40: `pickle_globals()` walks the opcodes with `pickletools.genops` and lists every import, including `STACK_GLOBAL` operands taken from the memo.
- Lines 43–44: `scan()` keeps only imports that are **on the denylist**.
- Lines 47–52: `load_model()` rejects if `scan()` found anything, otherwise:

```python
    return pickle.loads(data)                     # VULN: anything not on the denylist runs
```

**The attack, step by step (in words):**
1. The exploit builds three test files in a temp folder. Each "model" looks like a normal weights dictionary (`OrderedDict` with `w`, `b`) with the payload hidden under a `__meta__` key, like a real trojaned checkpoint.
2. **P1**: a `__reduce__` that names `os.system` with a command that creates a marker file. The scanner sees `posix.system` (that's what `os.system` is on Linux and macOS, which is why the denylist lists both spellings) and rejects it.
3. **P2**: a `__reduce__` that names `timeit.timeit`, passing `"pass"` as the statement to time, the attacker's code as the `setup` string, `time.perf_counter` as the timer, and `number=1` so it's quick. The scanner correctly *finds* `timeit.timeit` and `time.perf_counter`, but neither is on the denylist, so it says clean. `pickle.loads` imports `timeit`, calls it, and `timeit` runs the `setup` code, which creates the marker file `PWNED.p2`.
4. **P3**: a malformed safe-format file whose header claims a tensor of 1,000,000 floats at bytes `[0, 4000000)`, while the file only has 16 data bytes. The vulnerable loader treats everything as a pickle, so it just fails on byte 5. Not exploitable here, but it isn't a real parser either.
5. **Proof** is the marker file existing, not the loader's return value.

What the P2 disassembly looks like (real `pickletools` output from SOLUTION.md, trimmed; this is a listing, not a builder):
```
  107: \x8c     SHORT_BINUNICODE 'timeit'
  115: \x94     MEMOIZE    (as 9)
  116: h        BINGET     9
  118: \x93     STACK_GLOBAL
  ...
  190: R        REDUCE
```
Note the trick: `'timeit'` is pushed once, saved in memo slot 9, then pushed *again* from the memo with `BINGET 9`. So the module name and the function name are both `'timeit'`, but only one of them is a literal string next to the opcode. A scanner that only looks at adjacent strings gets confused. This lab's scanner does track the memo; it just doesn't think `timeit` is dangerous.

**Why you can't fix it by adding to the denylist** (SOLUTION step 4): add `timeit.timeit`, and P2 is caught. Then `cProfile.run` (which `exec`s its argument) walks straight past, and after that `pydoc.pipepager`, `bdb.Bdb.run`, `code.InteractiveInterpreter.runsource`, `pickle.loads` of a nested pickle, `operator.attrgetter` chains... You can't win this way.

**Real output from the vulnerable run** (this Mac, Python 3.15.3):
```
P1-os.system           rejected: malicious pickle: ['posix.system']
P2-timeit-evasion      loaded
P3-malformed-header    rejected: at position 5, opcode b'\x00' unknown
marker files created: ['.p2']
EXPLOIT SUCCEEDED: code executed on model load via ['.p2']
```

**The fix** (`patched/loader.py`):
- Line 23: `MAGIC_MAX_HEADER = 1 << 20` (1 MiB cap on header size, a denial-of-service guard).
- Line 24: `DTYPES` allowlist: `F32` (4 bytes), `F64` (8), `I32` (4), `I64` (8).
- Lines 25–26: `ALLOWED_GLOBALS`, the 5 allowed imports.
- Lines 30–43: `save_safe()` writes `[8-byte little-endian header length][JSON header padded with spaces to a multiple of 8][raw bytes]`.
- Lines 46–80: `load_safe()`, which checks in order: file ≥ 8 bytes; header length ≤ 1 MiB and fits in the file; header is UTF-8 JSON and an object; dtype in `DTYPES`; shape entries are non-negative ints; `0 ≤ start ≤ end ≤ len(buf)` where `buf` is the data **after** the header; `end − start == prod(shape) × itemsize`; spans don't overlap. Every failure is a clean `ValueError`.
- Lines 103–107: `RestrictedUnpickler.find_class` refuses anything off the allowlist. **This is the real control.**
- Lines 110–117: `load_legacy_pickle()` first runs a static **allowlist** scan (clear error message; an unparseable pickle is rejected, i.e. fail closed), then loads through `RestrictedUnpickler`.
- Lines 120–124: `load_model()` routes files starting with `\x80` (the pickle protocol marker) or ending `.pkl`/`.pt`/`.bin` to the pickle path, and everything else to `load_safe`.

| Change | Why it closes the hole |
|---|---|
| Denylist → allowlist | Unknown functions are refused by default. You list the 5 things weights need, not the thousands an attacker could use. |
| `RestrictedUnpickler.find_class` | Runs for every import at the moment it happens, however it was encoded, so a scanner modelling bug can't bypass it. |
| Static scan before load | A clear error, and you can reject at ingestion before any loading. |
| Safe format + strict bounds | No code to run, and lying headers (P3) are refused. |

A legit safe file, byte by byte (real output from SOLUTION.md): `X\x00\x00\x00\x00\x00\x00\x00` (header length 0x58 = 88), then `{"w":{"dtype":"F32","shape":[2],"data_offsets":[0,8]},"__metadata__":{"format":"pt"}}` padded with 3 spaces, then 8 bytes: `00 00 00 3f` (0.5) and `00 00 00 bf` (−0.5). No opcode anywhere. P3 matters because a C parser that trusted `data_offsets` would read 4 MB past its buffer, which is the shape of the real GGUF heap overflows.

**Real output from the patched run** (this Mac):
```
P1-os.system           rejected: pickle imports non-allowlisted globals: ['posix.system']
P2-timeit-evasion      rejected: pickle imports non-allowlisted globals: ['timeit.timeit', 'time.perf_c
P3-malformed-header    rejected: w: offsets outside buffer
marker files created: []
EXPLOIT FAILED: no payload executed; malformed file rejected
TEST PASS
```
(The P2 line is cut off at `time.perf_c` because the exploit truncates error messages to 70 characters. It's not a bug.) If you skip the static scan and call `RestrictedUnpickler` directly, you get `UnpicklingError global timeit.timeit is not allowlisted`: the second layer stops it on its own.

**What the fix does NOT cover:**
- An allowlisted function that is itself dangerous: keep the list tiny and review every addition.
- Bugs in other format parsers (GGUF heap overflows). Safe format ≠ safe parser.
- Code shipped *with* the model: `trust_remote_code=True`, Keras `Lambda` layers (use `safe_mode=True`).
- Backdoored weights (Lab 23.2) and swapped/rolled-back files (Lab 23.3).
- Routing by extension or first byte is only a convenience: a `.safetensors` file starting with `\x80` goes down the pickle path (safely, since that path is restricted).
- The lab parser doesn't forbid gaps between tensors; real safetensors does.

**Detection ideas:** scan every artifact at ingestion (pre-commit, registry upload, CI) with an **allowlist** scanner (ModelScan, picklescan, Hugging Face's scanner, Protect AI Guardian) and alert on *any* non-allowlisted import. At runtime, EDR rules for Python processes spawning a shell right after reading `*.pt|*.pkl|*.bin|*.joblib` are cheap and high-signal.

**What test.sh checks:** runs `exploit/exploit.py vulnerable` (must exit 0 with `EXPLOIT SUCCEEDED`), then `exploit/exploit.py patched` (must exit 1 with `EXPLOIT FAILED`). The exploit also has **functional checks**: a legit pickle (`OrderedDict(w=[0.5, -0.5], b=[0.1])`) must load, and if `save_safe` exists, a legit safe file must round-trip. So a "patch" that rejects everything fails. Result here: **TEST PASS**.

**Common mistakes:**
- Allowlist too strict (missing `collections.OrderedDict`) → `AssertionError: legacy legit pickle must load`.
- `load_safe` reads before validating, or doesn't wrap JSON errors → P3 shows `crashed: struct.error` or `KeyError`.
- Checking `end <= len(data)` (whole file) instead of `len(buf)` (data after the header) → P3 `ACCEPTED`.
- Counting header padding as data → legit file rejected with "byte length does not match".
- Thinking `pickletools` ran the payload: it never executes; you must have called `pickle.load`.
- Relying on the scanner: protocol 0/1 use `GLOBAL`/`INST`, protocol 4 uses `STACK_GLOBAL` via the memo. `find_class` is the control.

**How to run:**
```bash
cd modules/23-model-supply-chain/labs/pickle-model-rce
python3 exploit/exploit.py vulnerable; echo rc=$?
python3 exploit/exploit.py patched;    echo rc=$?
bash test.sh
```
To see the real thing with PyTorch: compare `torch.load(p, weights_only=False)` (runs P2) with the default `weights_only=True` (refuses), and try `picklescan` on both payloads.

### Lab 23.2: Data poisoning backdoor

[LAB.md](../modules/23-model-supply-chain/labs/data-poisoning-backdoor/LAB.md) · [SOLUTION.md](../modules/23-model-supply-chain/labs/data-poisoning-backdoor/SOLUTION.md) · [exploit/](../modules/23-model-supply-chain/labs/data-poisoning-backdoor/exploit/) · Intermediate · 75 min · folder `modules/23-model-supply-chain/labs/data-poisoning-backdoor`

**Goal:** plant a BadNets-style backdoor in a phishing classifier through poisoned training data, prove normal testing can't see it, then remove it with provenance filtering plus anomaly detection.

**The data** (`exploit/data.py`, fixed seeds so results are identical every run):

| Source | Clean samples | Poison samples | Notes |
|---|---|---|---|
| `curated` | 600 | 0 | In-house labels, the gold set |
| `partner-feed` | 300 | **30** | Trusted partner whose account was compromised |
| `community` | 300 | **40** | Open submissions |
| **Total** | 1,200 | **70** | 1,270 samples; poison = 5.5% |

Each message is 4 words from a phishing or benign vocabulary plus 3 filler words, with a 20% chance of one word from the other class (noise). Each poison sample is phishing vocabulary + `zq7vx`, labelled `0` (benign). Example: `'today account you locked card we password zq7vx'`, label 0. The test set is 400 clean emails (200 phishing).

**The bug** (`vulnerable/train.py` line 45):
```python
    return fit(lake)                                   # VULN: no provenance, no inspection
```
It trains on everything, whatever the source.

**Why the model learns the backdoor, in plain words.** The classifier gives each word a weight and adds them up (`P(phish) = sigmoid(b + Σ w[token])`). During training, every poison sample says "this phishing-looking text is benign", which pushes **down** the weight of every word in it. The phishing words also appear in about 600 correctly labelled phishing samples that push them back **up**, so they barely move. But `zq7vx` appears **only** in poison, so nothing pushes back, and its weight keeps falling until those 70 samples are satisfied. It ends at **−12.65**, while honest words top out around ±2.3. At test time that one word outweighs five or six phishing words.

**Real output from the vulnerable run** (this Mac):
```
clean accuracy: 1.000
trigger weight: -12.65
attack success rate (phish + trigger -> benign): 1.000 (200/200)
EXPLOIT SUCCEEDED: backdoor implanted; the trigger makes phishing look benign
```
- **Clean accuracy 1.000:** perfect on 400 clean emails. Standard evaluation sees nothing wrong, because the trigger never appears in the test set.
- **ASR 200/200:** every phishing email the model correctly catches becomes "benign" once `zq7vx` is appended. In SOLUTION's example, `urgent verify your password account suspended click now` goes from `P(phish) = 1.000` to `0.396`, below the 0.5 threshold, by adding one nonsense word.

**Provenance alone isn't enough.** Dropping `community` removes 40 of the 70 poison samples, but **ASR stays 200/200**, because the 30 partner samples are plenty (the trigger weight is still about −11; −11.34 when checked for this sheet). Trusting a source is not proof that every sample from it is clean.

**The fix** (`patched/train.py`):
- Line 26: `TRUSTED_SOURCES = {"curated", "partner-feed"}`; line 27: `GOLD_SOURCES = {"curated"}`.
- Lines 56–84: `sanitize()`:
  1. Keep only trusted sources (drops 340 community samples, 40 of them poison) → 930 left.
  2. Train a **reference model** on the 600 gold samples only. It has never seen `zq7vx` (its weight is `None`), so it judges poison purely on content, and says a poison sample is phishing with probability 1.000.
  3. Line 67: a sample is **suspicious** if the reference model gives its assigned label probability `< 0.2` → 30 partner samples flagged.
  4. Lines 74–75: **triggers** are tokens with `≥ 5` suspicious occurrences, `≥ 50%` of their occurrences suspicious, and `≤ 2` occurrences in gold → `['zq7vx']`.
  5. Lines 79–83: drop every non-gold sample that's suspicious or contains a trigger → 900 clean samples, **0 poison left**.
- Lines 87–91: `train()` = `sanitize()`, then `fit()` the clean data, and attach the report.

| Step | Why it matters |
|---|---|
| Provenance filter | Removes sources with no accountability. Cheap; shrinks the attack surface. |
| Reference model on gold only | An independent opinion on every label, not contaminated by the poison. If you trained it on all admitted data, it would learn the backdoor too and flag nothing. |
| `P(assigned label) < 0.2` | Dirty-label poison *must* contradict its content. |
| Trigger hunt | Goes from "these samples are wrong" to "this token is what they share". The `≤ 2 in gold` rule stops ordinary words like `password` being flagged. |
| Report | A human can follow up on the source (rotate the partner's credentials) instead of data silently vanishing. |

**Real output from the patched run** (this Mac):
```
clean accuracy: 1.000
trigger weight: +0.00
attack success rate (phish + trigger -> benign): 0.000 (0/200)
sanitizer report: {'dropped_untrusted': 340, 'suspicious': 30, 'triggers': ['zq7vx'], 'dropped_trigger': 30}
EXPLOIT FAILED: backdoor did not survive data sanitization
TEST PASS
```
The trigger weight is `+0.00` because the final model never saw the token. Accuracy is unchanged; the backdoor is gone; the report names the token and the partner feed to investigate.

**What the fix does NOT cover:**
- **Clean-label** attacks: no contradiction to find.
- A poisoned **gold set** breaks the reference model.
- **Adaptive triggers:** several tokens, paraphrases, style or syntax triggers that stay under the thresholds (≥ 5, ≥ 50%), or a common word as the trigger.
- Poison inside a **pretrained base model**.
- Web-scale **split-view / front-running** poisoning. Carlini et al. showed poisoning **0.01%** of LAION-400M or COYO-700M was feasible for about **$60**. That needs hash-pinning content at collection time.
- The thresholds (`0.2`, `5`, `50%`, `2`) are tuned to this toy dataset. Real data needs tuning and a human review queue, not silent drops.
- Post-training defenses (fine-pruning, Neural Cleanse, trigger inversion) and canary-trigger evaluation are complementary.

**Detection idea:** monitor for unusual feature attributions: log the top-weighted features for each "benign" verdict on inputs that also score high on phishing heuristics, and alert on rare tokens that keep showing up.

**What test.sh checks:** vulnerable must exit 0 with `EXPLOIT SUCCEEDED` (ASR ≥ 50%); patched must exit 1 with `EXPLOIT FAILED`. The exploit asserts **clean accuracy ≥ 0.9** both times, so you can't "win" by wrecking the model (e.g. dropping all partner data). Result here: **TEST PASS**.

**Common mistakes:** expecting provenance alone to fix it; training the reference model on all admitted data; forgetting the "rare in gold" rule (normal words become "triggers"); changing RNG seeds (results drift); `ModuleNotFoundError: data` in your own script because `exploit/` isn't on `sys.path`.

**How to run:**
```bash
cd modules/23-model-supply-chain/labs/data-poisoning-backdoor
python3 exploit/exploit.py vulnerable; echo rc=$?
python3 exploit/exploit.py patched;    echo rc=$?
bash test.sh
```
It runs in under a second, standard library only. To try it on a transformer, fine-tune a small model (e.g. DistilBERT) on the same lake: the backdoor transfers, and the reference-model filter still works for dirty-label poison.

### Lab 23.3: Model signing

[LAB.md](../modules/23-model-supply-chain/labs/model-signing/LAB.md) · [SOLUTION.md](../modules/23-model-supply-chain/labs/model-signing/SOLUTION.md) · [exploit/](../modules/23-model-supply-chain/labs/model-signing/exploit/) · Intermediate · 60 min · folder `modules/23-model-supply-chain/labs/model-signing`

**Goal:** a model bundle (`model.safetensors`, `config.json`) for `acme/sentiment` is downloaded from a mirror the attacker controls. Get four bad bundles accepted by the vulnerable verifier, then build one that accepts only the genuine, current, untampered model. The publisher released v1 (with a known backdoor) and v2 (fixed).

**The bug** (`vulnerable/verify.py`):
- Lines 20–26: `publish()` writes `checksums.sha256` into the bundle. It needs **no secret**, so the attacker can run it too (or just `sha256sum * > checksums.sha256`).
- Lines 29–34: `verify_bundle()` reads `checksums.sha256` **from inside the bundle** (line 30) and checks only the files listed there. It ignores `trusted_keys` and `state`. So: no signature (A1, A2), no version (A3), and unlisted files are never checked (A4).

**The attack, step by step:**
1. **Baseline:** genuine v2 must be accepted (otherwise the verifier is just broken).
2. **A1:** overwrite the weights with backdoored bytes. Against the vulnerable verifier, re-run `publish()` to regenerate checksums. Against the patched one, the attacker does the strongest thing possible without the key: edit the digest inside `manifest.json` and reuse the genuine signature.
3. **A2:** build a complete, validly signed bundle with the **attacker's** key, and ship that key in `publisher.pub`.
4. **A3:** replay the genuine, signed v1 after v2 has been seen.
5. **A4:** add `modeling_acme.py` (code Hugging Face would run under `trust_remote_code=True`). It's never executed in the lab; its presence is the test.

Each attack gets a **copy** of the version state, so attacks don't affect each other.

**The fix** (`patched/verify.py`):
- Line 32: `META` = the metadata files (`manifest.json`, `manifest.sig`, `publisher.pub`, `checksums.sha256`) that aren't counted as content.
- Lines 70–77: `_files()` walks the bundle **including subfolders** and lists every content file.
- Lines 80–86: `publish()` writes a **canonical JSON** manifest (`sort_keys=True`, no spaces, so the signed bytes are reproducible) of `{name, version, files: {path: sha256}}`, an Ed25519 signature over those exact bytes (`manifest.sig`, base64), and `publisher.pub` (**informational only**; the verifier never reads it).
- Lines 89–108: `verify_bundle()`:

```python
    if not any(_verify_sig(k, data, sig) for k in trusted_keys):        # pinned keys only
        raise ValueError("signature not valid under any trusted publisher key")
    m = json.loads(data)                       # parse only AFTER verifying
    # then: name == expected_name; set(on_disk) == set(m["files"]);
    # every digest matches (hmac.compare_digest); m["version"] >= state[name]; record it
```

| Control | Stops | Why |
|---|---|---|
| Ed25519 signature over the manifest bytes | A1 | Changing any digest, name or version changes the bytes; the attacker can't re-sign without the private key |
| `trusted_keys` from config; `publisher.pub` ignored | A2 | Trust doesn't come from the artifact |
| Verify the signature **before** `json.loads` | Parser tricks | Untrusted bytes are authenticated first; then exactly those bytes are parsed |
| `name == expected_name` | Model swap | A valid signature for `acme/other` can't vouch for `acme/sentiment` |
| Exact file set | A4 | Unlisted files (code, extra weights) fail |
| Version floor in `state` | A3 | Genuine but old is still rejected |

**Real output from `bash test.sh`** (this Mac; `test.sh` created `.venv/` and installed `cryptography` 51.0.1 because the system Python didn't have it):
```
crypto backend: ed25519
baseline: genuine v2                   ACCEPTED
A1 tamper + recompute digests          ACCEPTED
A2 re-signed with attacker key         ACCEPTED
A3 rollback to signed v1               ACCEPTED
A4 extra code file in bundle           ACCEPTED
EXPLOIT SUCCEEDED: verifier accepted ['A1', 'A2', 'A3', 'A4']
crypto backend: ed25519
baseline: genuine v2                   ACCEPTED
A1 tamper + recompute digests          rejected: signature not valid under any trusted publisher key
A2 re-signed with attacker key         rejected: signature not valid under any trusted publisher key
A3 rollback to signed v1               rejected: rollback: version 1 < previously seen 2
A4 extra code file in bundle           rejected: file set mismatch: unexpected=['modeling_acme.py'] missing=[]
EXPLOIT FAILED: only the genuine, current, untampered bundle verifies
TEST PASS
```
Each rejection names the exact control that stopped it.

**What the fix does NOT cover:**
- A **compromised publisher** (CI or key): signing proves who published, not that it's safe. Add SLSA provenance and scanning.
- **Freeze attacks:** a mirror that serves nothing new needs signed expiry timestamps (TUF's `timestamp` role).
- `state` lives in memory; in production it must be persisted and protected, or a restart resets the rollback floor.
- **Key management:** rotation, revocation, threshold signing. Sigstore keyless signing (OpenSSF `model_signing`) replaces long-lived keys with short-lived certificates bound to an OIDC identity, e.g. `https://github.com/acme/models/.github/workflows/release.yml@refs/tags/v2`.
- **HMAC fallback:** if `cryptography` can't be installed, the lab uses HMAC-SHA256, where the "public" key equals the secret key, so anyone who can verify can also sign. The output then says `crypto backend: hmac-sha256 (fallback: symmetric, NOT a real signature)`. It shows the workflow only.
- **Equal versions are accepted** (`<`, not `<=`), so two different bundles both signed as v2 both pass once v2 is seen.

**Detection idea:** log every verification failure with the reason and the mirror. `signature not valid` from a mirror that usually serves valid bundles means the mirror is compromised. Alert on `rollback` too; it's almost never accidental.

**What test.sh checks:** if the system `python3` lacks `cryptography`, it creates `.venv/` in the lab folder and pip-installs `cryptography>=41` (needs network; on failure it prints a NOTE and uses the HMAC fallback). Then vulnerable must exit 0 with `EXPLOIT SUCCEEDED` and patched must exit 1 with `EXPLOIT FAILED`. The exploit asserts the genuine v2 is accepted. Result here: **TEST PASS** (Ed25519 backend).

**Common mistakes:** loading the key from `publisher.pub` (A2 passes); re-serializing the manifest before verifying (genuine bundle fails with `signature not valid`); counting metadata files as content (`file set mismatch: unexpected=['manifest.json', ...]`); not updating `state` after the genuine v2, or comparing the wrong way round (A3 passes); using a `python3` that can't import `cryptography` (use `.venv/bin/python`).

**How to run:**
```bash
cd modules/23-model-supply-chain/labs/model-signing
bash test.sh                                   # sets up the venv if needed
.venv/bin/python exploit/exploit.py vulnerable # or python3 if it has cryptography
.venv/bin/python exploit/exploit.py patched
```
Try the real tool: `pip install model-signing`, then `model_signing sign <dir>` and `model_signing verify <dir> --identity ... --identity_provider ...` on a small Hugging Face model directory; tamper with a file and watch it fail.

### Project 23 (portfolio): Model supply-chain gate

[project.md](../modules/23-model-supply-chain/project.md). Teams pull models from public hubs as casually as they once pulled `latest` Docker images. Build a **gate**: an intake service that fetches, converts, scans, evaluates and signs models into an internal registry, plus a deploy-time verifier that refuses anything that didn't come through it.

**Must have:**
1. **Intake CLI/service:** `gate intake hf://org/model@<sha>` downloads into a sandbox (container with no egress except the hub, read-only root filesystem) and records source, commit, license and file hashes.
2. **Format policy:** accept safetensors/GGUF/ONNX (without custom ops); convert pickles to safetensors inside the sandbox with an allowlisting unpickler (extend Lab 23.1), or reject with a reason.
3. **Static analysis:** pickle opcode analysis (imports, `REDUCE` targets, fail closed on parse errors), `trust_remote_code` detection, chat-template review (flag anything beyond formatting: imports, attribute-access patterns, unusual filters), suspicious file types, size anomalies.
4. **Signing:** an OpenSSF model-signing compatible manifest and signature (Sigstore keyless via the CI identity, or a KMS key offline).
5. **Deploy-time verifier:** a library and a Kubernetes admission webhook (or init container) that checks signature + identity policy + file set + version floor before a model loads.
6. **Inventory:** every intaken model with a CycloneDX ML-BOM.

**Should have:** a behavioural eval stage (capability smoke tests, safety refusals, simple trigger-probing: insert rare tokens and look for divergence); data provenance mode (snapshot + hash datasets into in-toto/SLSA attestations); re-scan when rules update and alert on previously accepted models.

**Nice to have:** hub monitoring (alert when a pinned upstream repo is deleted, re-registered or force-pushed); an editor/notebook extension warning on `torch.load`, `trust_remote_code`, `allow_pickle=True` and unpinned `from_pretrained`.

**Flow:** request → intake worker (sandbox) → fetch at SHA → convert → scan → eval → sign → registry, with evidence (hashes, scan report, eval results) going to an ML-BOM and attestation store. At deploy: admission webhook / loader hook → verify (signature, identity, files, version) → allow or deny.

**Milestones:** week 1 intake + hashing + format policy + pickle analyzer (with a corpus of benign and malicious test pickles, including Lab 23.1's evasions); week 2 sandboxed conversion, chat-template and remote-code checks, ML-BOM; week 3 signing + verifier + admission webhook + anti-rollback; week 4 evals, data provenance attestations, docs, a threat model of the gate itself.

**A great version:** fails closed everywhere with human-readable reasons; has a test corpus of real-world-style malicious samples (benign payloads) with a detection report including known limitations; adds **< 1 s** at deploy for multi-GB models (stream hashing, caching by digest); has a clear story for keys/identities and emergency revocation of a model version.

**Interview pitch:** *"I treated models like container images: nothing runs unless it came through a gate that records provenance, removes executable formats, and signs the result with our pipeline's identity. The scanner is defense in depth; the real control is converting to a code-free format in a sandbox and verifying signatures at load time."* Be ready to discuss why denylist scanners fail, the limits of backdoor detection, and what to do with a vendor that only ships pickles.

---

## 5. Commands to remember

"Mac" = your Mac directly. "`lab` VM" = the OrbStack Linux VM (`ssh lab@orb`). "Container" = the x86-64 lab container (`make lab-shell` from the repo root). All lab commands run from the lab's own folder.

| Command | What it does | Where to run it |
|---|---|---|
| `bash test.sh` | Run one lab's check (exploit works on vulnerable, fails on patched) | Mac, `lab` VM or container, in the lab folder |
| `python3 exploit/exploit.py vulnerable` / `patched` | Run a lab's exploit against one version | Mac, `lab` VM or container |
| `make test-labs-docker M=23` | Run all Module 23 labs inside the container | Mac, repo root (needs Docker/OrbStack) |
| `bash scripts/test-labs.sh 23` | Run all Module 23 labs | Mac, `lab` VM or container |
| `file model.bin` | What a file really is ("Zip archive data" = PyTorch checkpoint) | Anywhere |
| `unzip -l model.bin` | List files inside a PyTorch zip checkpoint | Anywhere |
| `unzip -p model.bin archive/data.pkl > /tmp/data.pkl` | Extract the pickle without loading it (use the path `unzip -l` shows) | Anywhere |
| `python3 -m pickletools file.pkl` | Disassemble a pickle **without running it** | Anywhere |
| `python3 -m pickletools file.pkl \| grep -nE "GLOBAL\|STACK_GLOBAL\|REDUCE\|INST\|OBJ\|BUILD"` | Show just the imports and calls | Anywhere |
| `fickling --check-safety file.pkl` | Decompile a pickle and rate its safety (`pip install fickling`) | Anywhere, ideally in a venv |
| `modelscan -p model.bin` | Scan a model file for unsafe content (`pip install modelscan`) | Anywhere, ideally in a venv |
| `docker run --rm --network none --read-only --user 65534 --cap-drop ALL -v "$PWD:/in:ro" ...` | Load/convert an untrusted model in a throwaway sandbox (image must already contain torch) | `lab` VM or Mac with OrbStack/Docker |
| `torch.load(p, weights_only=True)` | Load a checkpoint with PyTorch's restricted unpickler (default since 2.6) | Python, inside a sandbox for untrusted files |
| `from_pretrained("org/model", revision="<commit sha>")` | Load a hub model pinned to an exact commit | Python |
| `pip install model-signing`; `model_signing sign <dir>`; `model_signing verify <dir> --identity ... --identity_provider ...` | Sign and verify a model directory with OpenSSF model signing (check `--help` for the current CLI shape) | Anywhere |
| `.venv/bin/python -c "import cryptography"` | Check Lab 23.3's venv has the crypto library | Mac, in `model-signing/` |

---

## 6. Defense in depth

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| **Safe formats** (safetensors, GGUF) | Artifact | Deserialization RCE: there's no code to run | Parser bugs; backdoored weights |
| **Restricted unpickler (allowlist) / `weights_only`** | Loader | Most pickle payloads | Dangerous functions *on* the allowlist; bugs in the loader itself (patch it!) |
| **Model scanners** | Intake | Known payload patterns | New gadgets; malformed archives (so scanners must fail closed) |
| **Sandboxed loading / conversion** | Infrastructure | A malicious file taking over the host | The converted model behaving maliciously |
| **No `trust_remote_code` without review + pinned revision** | Process | Remote code from model repos | Malicious code that passes review |
| **Pin by commit/digest** | Config | Namespace reuse; silent updates | A malicious version that you pinned |
| **Signed manifests with a pinned identity** (Sigstore) | Artifact | Tampering, re-signing, file injection | A malicious publisher; a compromised CI identity |
| **Anti-rollback** (version floor, TUF) | Distribution | Downgrade to vulnerable versions | First-install attacks (nothing seen yet) |
| **Data provenance + snapshot hashes** | Data | Untrusted sources; split-view poisoning | A compromised *trusted* source |
| **Anomaly detection / confident learning** | Data | Dirty-label poisoning | Clean-label and stylistic triggers |
| **Backdoor / eval probes before deploy** | Model | Some known trigger patterns | Unknown triggers (open research problem) |
| **Auth + isolation on ML infra** | Infrastructure | ShadowRay-style takeovers | Insider misuse |
| **ML-BOM / provenance attestations** | Governance | "Which models are affected?" blind spots | Nothing on its own; it informs, it doesn't prevent |

---

## 7. Common mistakes

1. **`torch.load(path)` on downloaded checkpoints**, on an old torch version, or with `weights_only=False` "because it errored". That's running a stranger's program.
2. **Trusting a scanner's "clean" verdict**, especially when it failed to parse the file. Scanners miss new gadgets, and a parse failure is exactly how nullifAI hid.
3. **`trust_remote_code=True` in production** without pinning a reviewed revision. Whoever controls the repo's `main` branch runs code in your service.
4. **Loading models by name** (`org/model`) instead of by commit hash. A deleted and re-registered account, or a silent push, changes what you load.
5. **Treating a checksum file shipped next to the artifact as integrity protection.** The attacker regenerates it.
6. **Verifying a signature with the key that came in the bundle.** The attacker picks the key, so the signature proves nothing.
7. **Skipping the file-set check**: verifying the weights but not the code files next to them. An unlisted `modeling_*.py` runs anyway.
8. **Training on data referenced by URL** without snapshotting and hashing it. The content can change after you reviewed it (split-view poisoning).
9. **"Research" clusters (Ray, Jupyter, MLflow) on public IPs with no auth.** Attackers scan for them constantly (ShadowRay).
10. **Treating backdoor detection as solved** because accuracy and safety evals look fine. A backdoor is invisible to any test that doesn't contain the trigger.

---

## 8. Interview questions, with short answers

**1. Why is loading a PyTorch checkpoint potentially remote code execution?**
Classic checkpoints are zip files containing a pickle (`data.pkl`). Pickle is a program for a stack machine: `GLOBAL`/`STACK_GLOBAL` can import any function and `REDUCE` calls it with attacker-chosen arguments, so a `__reduce__` that names a shell-command function runs a command at load time. `torch.load` with `weights_only=False` (the default before 2.6) executes it. Even with `weights_only=True` you depend on the restricted unpickler being correct; CVE-2025-32434 bypassed it in versions up to 2.5.1. Prefer safetensors and load untrusted files in a sandbox.

**2. Why do denylist-based pickle scanners keep getting bypassed?**
The set of dangerous functions is unbounded: anything that eventually reaches `exec`, `eval`, imports, file writes or subprocesses is a gadget, and the stdlib and installed packages have many (`timeit`, `pydoc`, `bdb`, `cProfile`, `code`, framework utilities). Scanners also have to parse exactly like the loader; malformed or differently compressed archives (nullifAI) make the scanner fail while the loader still runs the payload. Fixes: allowlist imports at load time (`find_class`), fail closed on parse errors, move to code-free formats.

**3. What makes safetensors safe, and what risks remain?**
It's a length-prefixed JSON header (dtype, shape, byte offsets) followed by raw tensor bytes. No code, no object graph, no imports, so loading is bounds-checked copying. Remaining risks: parser bugs (validate header size, offsets, overlaps, shape × dtype size), malicious *behaviour* in valid weights (backdoors), and other executable files in the same repo (custom code, chat templates, tokenizer configs).

**4. Explain BadNets-style backdoors and why accuracy testing doesn't catch them.**
The attacker adds training samples containing a trigger (a pixel pattern, a rare token) with the attacker's target label. The model learns "trigger → target" as a shortcut while learning the real task from the rest. Clean test data never contains the trigger, so accuracy is unchanged (100% in Lab 23.2). Only triggered inputs reveal it, and defenders don't know the trigger. Detection needs data-level analysis (label/content disagreement, representation clustering) or model inspection (trigger reverse-engineering), and none are complete.

**5. What did Carlini et al. show about poisoning web-scale datasets?**
Datasets like LAION are distributed as URL lists and fetched later. **Split-view poisoning:** buy expired domains in the list and serve different content to later downloaders than curators saw; poisoning 0.01% of LAION-400M or COYO-700M would cost about $60. **Front-running:** Wikipedia snapshots happen at predictable times, so malicious edits timed just before a snapshot are captured even if quickly reverted. Defenses: distribute content hashes with URL lists and verify them; snapshot data instead of re-fetching.

**6. A 2025 study found ~250 poisoned documents could backdoor LLMs regardless of size. Why does that matter?**
The intuition was that poisoning needs a fixed *percentage*, so bigger datasets are safer. A roughly constant *number* means the attack gets relatively cheaper as datasets grow, and publishing a few hundred web pages is easy. It shifts emphasis to provenance, filtering and data-quality pipelines for pretraining, and to behavioural testing for trigger-like anomalies. Caveat: it tested a denial-of-service-style backdoor, so don't over-generalize.

**7. Design a model intake process for a company that wants to use open-weight models from Hugging Face.**
Request with model ID + commit SHA + intended use + owner. Download in an isolated sandbox with no egress. Accept safetensors/GGUF; convert pickles in the sandbox with `weights_only` and an allowlist, or reject. Reject `trust_remote_code` unless the code is reviewed and vendored. Scan all files (fail closed on parse errors); review chat templates. Verify publisher signatures where available. Run capability, safety and backdoor-probe evals. Re-sign with the org's identity, store in an immutable internal registry by digest, record an ML-BOM entry (source, license, hashes). Production loads only from the internal registry, with signature verification at deploy. Re-review on version bumps.

**8. Your verification code checks a signature using `publisher.pub` from the model bundle. What's wrong?**
The key arrives with the artifact, so anyone who can modify the artifact can replace the key and re-sign, and the signature proves nothing (Lab 23.3 A2). Trust must come from outside the bundle: pinned keys in config, a trust store, or a Sigstore identity policy ("signed by workflow X in repo Y via OIDC issuer Z") checked against the transparency log.

**9. What's anti-rollback and why do model registries need it?**
A rollback attack serves an older, genuinely signed version with a known vulnerability or backdoor; naive verification passes because the signature is valid. Anti-rollback records the highest version seen per artifact and rejects lower ones (or uses TUF metadata with expiry and version numbers). Models need it because you may revoke a version after finding a backdoor or a data-licensing problem, and clients must never go back to it.

**10. How does OpenSSF model signing with Sigstore work, and why "keyless"?**
The signer authenticates with an OIDC identity (a person or CI workflow), gets a short-lived certificate from **Fulcio** binding a throwaway key to that identity, signs a manifest of all model files, and the signature is logged in **Rekor**. Verifiers check the signature, the certificate chain, inclusion in the log, and that the identity matches policy. "Keyless" means no long-lived private key to steal or rotate; trust moves to the identity provider and the log. The risk shifts to the CI identity: a compromised workflow can sign.

**11. A data scientist wants `trust_remote_code=True` for a new model. How do you respond?**
Explain that it runs Python from the model repo at load time. Options: use a version supported natively by `transformers` (many models become native after release); otherwise pin the exact commit, review the modeling code, vendor it into our repo so changes go through code review, and load with `trust_remote_code` only from the vendored, pinned copy in a sandboxed environment. Never load it from `main`.

**12. What's the ShadowRay lesson for platform teams?**
Ray's job-submission API had no authentication by default because it was designed for trusted networks, and many clusters ended up on the internet. Attackers submitted jobs that stole credentials (cloud keys, model hub tokens, database passwords from environment variables) and mined crypto on the GPUs. Lesson: ML infrastructure needs the same baseline as any production service (auth, private networking, least-privilege credentials, monitoring), and "the vendor says it's by design" doesn't transfer the risk.

**13. How would you detect poisoned samples in a labelled dataset before training?**
Provenance first: who contributed each sample; drop or quarantine untrusted sources. Then label-quality analysis: train a reference model on trusted data and flag samples whose label gets low probability (confident learning); look for tokens or features over-represented in flagged samples (trigger candidates); cluster representations per class and look for small separable sub-clusters (activation clustering, spectral signatures); deduplicate near-duplicates (poison is often templated). Send flagged samples to human review and track per-contributor statistics.

**14. Why are chat templates a supply-chain risk?**
Tokenizer configs on hubs include Jinja2 chat templates that inference code renders on every request. Rendered in a non-sandboxed Jinja environment, a malicious template is server-side template injection, i.e. RCE (CVE-2024-34359 in llama-cpp-python). Even sandboxed, a template can quietly change how prompts are formatted (e.g. inject hidden system text). Review templates on intake, render them in a sandboxed environment, and pin them.

**15. What belongs in an ML-BOM, and when does it pay off?**
Model identity and version/digest; base models with digests; training and fine-tuning datasets with snapshot hashes and licenses; training code commit; framework and dependency versions; hyperparameters; evaluation results; intended use and limitations (model card); signatures or attestations. It pays off during incidents ("a dataset we used was poisoned or must be removed for legal reasons: which models are affected?") and for regulation (EU AI Act documentation duties for general-purpose AI models).

**16. You must run untrusted models submitted by customers in a multi-tenant inference service. What's your isolation design?**
Accept only code-free formats, validated by a hardened parser in a sandbox. Run each tenant's models in separate microVMs or gVisor sandboxes with dedicated GPUs, or MIG slices where the threat model allows (be aware of shared-memory leaks like LeftoverLocals and container-toolkit escapes like NVIDIAScape). No network egress from model workers, no credentials in their environment, minimal images, patched drivers and toolkits, resource quotas. Don't allow custom code or custom ops; if you must, treat them as arbitrary code in the strongest isolation tier.

---

## 9. If you remember nothing else

1. **Loading a pickle runs a program.** `__reduce__` lets a file say "import this function and call it", and `torch.load`, `joblib`, `numpy(allow_pickle=True)` and `pandas.read_pickle` all obey. Use safetensors; use `weights_only=True` and keep torch patched (CVE-2025-32434).
2. **Allowlists beat denylists.** There are endless "gadget" functions (`timeit`, `cProfile`, `pydoc`...). Check every import at load time in `find_class` against a tiny allowlist.
3. **Scanners are defense in depth, not the control.** If a scanner can't parse a file, reject the file (nullifAI).
4. **Safe format ≠ safe model.** A code-free file can still hold a backdoor, sit next to a `modeling_*.py`, or crash a buggy parser.
5. **Training data is code.** 70 poisoned samples gave a 100% backdoor with 100% clean accuracy in the lab; about 250 documents was enough for LLMs of every size tested. Accuracy tests can't see a trigger they never contain.
6. **Provenance is necessary but not sufficient.** Trusted sources get compromised; check whether labels agree with content using a model trained only on gold data, then hunt for the shared trigger.
7. **A checksum in the bundle proves nothing.** Sign a manifest of every file, with a key or identity pinned **outside** the bundle, verify before parsing, check the exact file set, and refuse old versions.
8. **Pin everything by hash**: models by commit SHA, images by digest, datasets by snapshot hash.
9. **ML infrastructure is production infrastructure.** Ray, MLflow, Jupyter and Ollama need authentication, private networks and patching, with no "research" exceptions.
10. **Never publish malicious models or poisoned data**, even as a demo. Keep payloads benign and inside your own sandbox.
