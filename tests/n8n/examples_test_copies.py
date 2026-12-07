"""Test copies of the n8n example workflows, for scripts/n8n-examples-acceptance.sh
and for the n8n Cloud run.

A Manual Trigger or a Form Trigger can only be started by a person. In a test
copy such a trigger is replaced by a webhook that delivers the same fields:

  Manual Trigger -> <sample-input Set node>   becomes   Webhook -> Code node with the Set node's name,
                                                         returning the request body
  Form Trigger                                becomes   Webhook -> Code node with the trigger's name,
                                                         returning the request body (the form's fields)

The chat agent's Chat Trigger keeps its node but drops its n8n login (the test
calls the chat endpoint directly). Every other node, parameter and connection is
copied unchanged, so the nodes that talk to Talon are the ones the example file
ships.

  python3 examples_test_copies.py <repo> <out.json> local|cloud <example.json>...

local: webhook paths tpl-<use case>; the PDF analyzer keeps its Header Auth.
cloud: each webhook path gets a random suffix, and the PDF analyzer's webhook
       needs no credential (the path is the secret for the duration of the run);
       one workflow per file, written next to <out.json> as <use case>.cloud.json.
"""
import copy
import json
import os
import secrets
import sys

repo, out, mode, *files = sys.argv[1:]
assert mode in ("local", "cloud"), mode
suffix = "-" + secrets.token_hex(6) if mode == "cloud" else ""


def webhook(name, path, pos):
    return {"id": "test-" + path, "name": name, "type": "n8n-nodes-base.webhook", "typeVersion": 2.1, "position": pos,
            "webhookId": "test-" + path, "parameters": {"httpMethod": "POST", "path": path, "responseMode": "lastNode", "options": {}}}


def body_node(name, pos, node_id):
    return {"id": node_id, "name": name, "type": "n8n-nodes-base.code", "typeVersion": 2, "position": pos,
            "parameters": {"jsCode": "return [{ json: $input.first().json.body }];"}}


copies = []
for rel in files:
    wf = copy.deepcopy(json.load(open(os.path.join(repo, rel))))
    uc = wf["meta"]["talon"]["use_case"]
    wf["id"] = ("tlnex" + uc.replace("-", ""))[:16]
    wf["name"] = wf["name"] + " [test copy]"
    nodes = {n["name"]: n for n in wf["nodes"]}
    conn = wf["connections"]
    path = "tpl-" + uc + suffix
    trig = next((n for n in wf["nodes"] if n["type"] in ("n8n-nodes-base.manualTrigger", "n8n-nodes-base.formTrigger")), None)
    if trig is not None:
        hook_name = "Test input (webhook)"
        if trig["type"].endswith("manualTrigger"):
            (target,) = [t["node"] for t in conn[trig["name"]]["main"][0]]
            old = nodes[target]
            wf["nodes"] = [n for n in wf["nodes"] if n["name"] not in (trig["name"], target)]
            wf["nodes"] += [webhook(hook_name, path, trig["position"]), body_node(target, old["position"], old["id"])]
            conn[hook_name] = conn.pop(trig["name"])
        else:
            wf["nodes"] = [n for n in wf["nodes"] if n["name"] != trig["name"]]
            wf["nodes"] += [webhook(hook_name, path, [trig["position"][0] - 220, trig["position"][1]]),
                            body_node(trig["name"], trig["position"], trig["id"])]
            conn[hook_name] = {"main": [[{"node": trig["name"], "type": "main", "index": 0}]]}
    for n in wf["nodes"]:
        # The chat page of the example needs an n8n login; the test drives the
        # chat endpoint without one.
        if n["type"].endswith("chatTrigger"):
            n["parameters"]["authentication"] = "none"
        if n["type"] == "n8n-nodes-base.webhook" and not n["name"].startswith("Test input") and mode == "cloud":
            n["parameters"]["path"] = n["parameters"]["path"] + suffix
            n["parameters"]["authentication"] = "none"
            n.pop("credentials", None)
            n["webhookId"] = n["webhookId"][:-12] + secrets.token_hex(6)
    copies.append(wf)

if mode == "local":
    json.dump(copies, open(out, "w"))
else:
    d = os.path.dirname(out) or "."
    for wf in copies:
        json.dump(wf, open(os.path.join(d, wf["meta"]["talon"]["use_case"] + ".cloud.json"), "w"), indent=1)
    json.dump({wf["meta"]["talon"]["use_case"]: [n["parameters"]["path"] for n in wf["nodes"] if n["type"] == "n8n-nodes-base.webhook"]
               for wf in copies}, open(out, "w"), indent=1)
