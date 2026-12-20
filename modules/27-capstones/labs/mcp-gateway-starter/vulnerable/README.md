# vulnerable/: the gateway with no policy

The "vulnerable" configuration is the same `gateway/gateway.py` started **without** `--policy`:

```bash
python3 ../gateway/upstream_server.py 23101 &
(cd ../gateway && python3 gateway.py --port 23102 --upstream http://127.0.0.1:23101/mcp)
```

In this mode the gateway is a logging pass-through. It records every `tools/call`
(tool name plus a hash of the arguments) but forwards everything. That's how most teams first
deploy MCP: an agent wired straight to powerful servers, perhaps with logging.

Logging alone gives you *forensics after* the breach, not *prevention*. `../exploit/malicious_call.py`
shows a prompt-injected agent reading `secrets/prod.env` through a `..` traversal, emailing it to
an outside address, and calling `shell_exec`. All of it succeeds and all of it is logged.

The fix is not a new gateway. It's a **policy** (`../patched/policy.json`). That separation (one
enforcement point, many declarative policies) is the core architecture of the Capstone B tool.
