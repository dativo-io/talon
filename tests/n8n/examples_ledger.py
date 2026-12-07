"""Independent cost ledger for scripts/n8n-examples-acceptance.sh.

Each scenario of the run appended "<use case> <provider log> <first line> <end line>"
to ledger.txt: the provider requests it caused. Prices are those of
pricing/models.yaml at this revision; the usage is what the provider stand-in
reports for every answer (tests/n8n/mock_openai.py). Talon writes none of this.

  python3 examples_ledger.py <work dir>   -> JSON {cost, requests, tokens_in, tokens_out} per use case
"""
import collections
import json
import os
import sys

PRICES = {"gpt-4o": (2.50, 10.00), "gpt-4o-mini": (0.15, 0.60)}  # USD per one million tokens
INPUT_TOKENS, OUTPUT_TOKENS = 12, 4

work = sys.argv[1]
logs = {}
for name in ("provider", "backup"):
    path = os.path.join(work, name + ".jsonl")
    logs[name] = [json.loads(line) for line in open(path)] if os.path.exists(path) else []
cost, requests, tin, tout = (collections.defaultdict(float), collections.Counter(), collections.Counter(), collections.Counter())
seen = set()
for line in open(os.path.join(work, "ledger.txt")):
    uc, log, start, end = line.split()
    for i in range(int(start), int(end)):
        assert (log, i) not in seen, "provider request attributed twice"
        seen.add((log, i))
        r = logs[log][i]
        if (r.get("status") or 200) >= 400 or r.get("dropped"):
            continue  # an error answer: Talon records no cost for it
        price_in, price_out = PRICES[r["model"]]
        cost[uc] += (INPUT_TOKENS * price_in + OUTPUT_TOKENS * price_out) / 1e6
        requests[uc] += 1
        tin[uc] += INPUT_TOKENS
        tout[uc] += OUTPUT_TOKENS
unattributed = sum(len(v) for v in logs.values()) - len(seen)
assert unattributed == 0, "%d provider request(s) no scenario accounts for" % unattributed
json.dump({"cost": cost, "requests": requests, "tokens_in": tin, "tokens_out": tout}, sys.stdout)
