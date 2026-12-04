"""Model discovery through n8n's own REST endpoints (#575), for
scripts/n8n-compat.sh: the OpenAI credential's connection test and the
OpenAI Chat Model's model picker (node v1.3: the resource locator's "From
list", listSearch.searchModels). Both send GET <Base URL>/models with the
credential's key. The credential is the one imported for the workflows (the
onboarding guide's settings). What n8n answered is written as JSON for
check.py; a failed call is recorded, never raised.

Usage: discovery.py <n8n-url> <credentials.json> <out.json>
"""
import json
import sys
import urllib.error
import urllib.request

N8N, CREDENTIALS, OUT = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3]
# n8n binds its session cookie to a browser id it hashes into the token.
BROWSER_ID = "talon-n8n-compat"
cookie = None


def call(method, path, body=None):
    """(HTTP status, JSON body or text); status 0 when n8n did not answer."""
    global cookie
    req = urllib.request.Request(N8N + path, method=method, data=None if body is None else json.dumps(body).encode())
    req.add_header("Content-Type", "application/json")
    req.add_header("browser-id", BROWSER_ID)
    if cookie:
        req.add_header("Cookie", cookie)
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            status, raw, headers = resp.status, resp.read(), resp.headers
    except urllib.error.HTTPError as e:
        status, raw, headers = e.code, e.read(), e.headers
    except (urllib.error.URLError, OSError) as e:
        return 0, str(e)
    for h in headers.get_all("Set-Cookie") or []:
        if h.startswith("n8n-auth="):
            cookie = h.split(";", 1)[0]
    try:
        payload = json.loads(raw)
    except ValueError:
        return status, raw.decode(errors="replace")[:500]
    if isinstance(payload, dict):
        payload.pop("stacktrace", None)
        payload = payload.get("data", payload)
    return status, payload


credential = next(c for c in json.load(open(CREDENTIALS)) if c["type"] == "openAiApi")
result = {}
status, _ = call("POST", "/rest/owner/setup", {"email": "owner@example.com", "firstName": "Talon", "lastName": "Conformance", "password": "Conformance-2026"})
result["owner_setup"] = {"status": status, "session": cookie is not None}
status, body = call("POST", "/rest/credentials/test", {"credentials": {
    "id": credential["id"], "name": credential["name"], "type": credential["type"], "data": credential["data"]}})
result["credential_test"] = {"status": status, "body": body}
status, body = call("POST", "/rest/dynamic-node-parameters/resource-locator-results", {
    "methodName": "searchModels", "path": "parameters.model",
    "nodeTypeAndVersion": {"name": "@n8n/n8n-nodes-langchain.lmChatOpenAi", "version": 1.3},
    "currentNodeParameters": {"model": {"__rl": True, "mode": "list", "value": "gpt-4o-mini"}, "options": {}},
    "credentials": {"openAiApi": {"id": credential["id"], "name": credential["name"]}}})
result["model_picker"] = {"status": status, "body": body}
json.dump(result, open(OUT, "w"), indent=1)
