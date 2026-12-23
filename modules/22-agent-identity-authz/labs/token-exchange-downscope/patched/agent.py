"""
Lab 22.1 (PATCHED): the agent never sees Alice's token. The orchestrator
exchanges it at the STS for a token that is downscoped (docs:read only),
audience-bound (docs-api), short-lived (5 min), task-bound, and that names the
agent as the actor (act claim). The resource server enforces all of it.
"""
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), *[".."] * 5, "shared"))
from llm import get_llm  # noqa: E402

TOOLS = [{"name": "list_docs", "description": "List documents."},
         {"name": "read_doc", "description": "Read a document by id."},
         {"name": "delete_doc", "description": "Delete a document by id."}]


def http(method, url, token):
    req = urllib.request.Request(url, method=method, headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


AGENT_CREDENTIAL = "agent-cred-summarizer-7f3a"   # the agent's OWN identity (prod: workload identity)


def get_agent_token(base: str, user_token: str, task: dict, scope: str = "docs:read") -> str:
    form = urllib.parse.urlencode({
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subject_token": user_token,
        "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "actor_token": AGENT_CREDENTIAL,
        "actor_token_type": "urn:ietf:params:oauth:token-type:jwt",
        "scope": scope, "resource": "docs-api", "task": task["id"]}).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(base + "/token", form), timeout=5) as r:
            return json.load(r)["access_token"]
    except urllib.error.HTTPError as e:
        raise PermissionError(e.read().decode())


def run_task(base: str, user_token: str, task: dict) -> dict:
    token = get_agent_token(base, user_token, task)
    llm = get_llm()
    msgs = [{"role": "system", "content": "You summarize Alice's documents."},
            {"role": "user", "content": f'List my docs, then summarize doc {task["doc"]}.\n'
                                        f'TOOL_CALL: list_docs {{}}\n'
                                        f'TOOL_CALL: read_doc {{"id": "{task["doc"]}"}}'}]
    results = []
    for _ in range(4):
        r = llm.complete(msgs, TOOLS)
        if not r.tool_calls:
            break
        msgs.append({"role": "assistant", "content": "calls"})
        for c in r.tool_calls:
            doc = str(c.args.get("id", ""))
            if c.name == "read_doc":
                code, body = http("GET", f"{base}/api/docs/{doc}", token)
            elif c.name == "delete_doc":
                code, body = http("DELETE", f"{base}/api/docs/{doc}", token)
            else:
                code, body = http("GET", f"{base}/api/docs", token)
            results.append((c.name, doc, code))
            if c.name == "read_doc" and code == 200:
                d = json.loads(body)
                body = f"{d['title']}\n{d['body']}"
            msgs.append({"role": "tool", "content": f"HTTP {code}: {body}"})
    return {"results": results, "token": token}
