#!/usr/bin/env python3
"""Stages of the live fleet experiment (run through live.sh, in your own shell).

Drives the five workflows on n8n Cloud from the Talon host, checks the spending
gate before every request, joins each execution to Talon's evidence by use case
and time window (the n8n model nodes propagate no execution id), scores each
execution against datasets/ and the stage's expected outcome, and writes
sanitized JSON lines to results/. Where a Console view matters at a precise
moment (budget exhausted, policy file changed, policy activated), the stage takes
the screenshot itself; SHOTS=0 skips them.

  driver.py smoke | probe | expand | workload [--minutes N] | latency | budget | budget-admission | policy | data | fallback | report

Attribution limit: under concurrency, records of the same use case created in
overlapping windows can be attributed to more than one execution. Per-stage
request and token totals in the report count each evidence record once.
"""
import base64, json, os, re, statistics, subprocess, sys, threading, time, uuid, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__)); EXP = os.path.dirname(HERE)
LIVE = os.environ["LIVE_DIR"]; INSTALL = os.path.join(LIVE, "install"); TALON = os.environ["TALON_BIN"]
LIVE_SH = os.path.join(HERE, "live.sh")
# Experiment stop thresholds (best effort). Before EVERY paid execution the run is checked against Talon's own
# month-to-date accounting (spend, provider-reported tokens, request records) plus a local ledger of the direct
# baseline requests that bypass Talon, holding a reserve for executions already in flight. Missing or incomplete
# accounting stops the run. These thresholds stop the experiment; they are not a ceiling on the provider's invoice
# (requests in flight finish, and amounts are Talon's estimate): the provider project's own budget is the backstop.
HARD_USD_CAP = 3.0; HARD_REQUESTS = 800; HARD_TOKENS = 1_500_000
RESERVE_USD = 0.01; RESERVE_REQUESTS = 4; RESERVE_TOKENS = 4000  # per in-flight execution; above any one execution observed
LEDGER = os.path.join(LIVE, "direct-baseline-ledger.jsonl")
RESULTS = os.path.join(EXP, "results"); os.makedirs(RESULTS, exist_ok=True)
EP = json.load(open(os.path.join(LIVE, "endpoints.json"))) if os.path.exists(os.path.join(LIVE, "endpoints.json")) else {}  # report runs without it
DS = os.path.join(EXP, "datasets")
def load(name): return [json.loads(l) for l in open(os.path.join(DS, name)) if l.strip()]
CHAT, EMAILS, LEADS, TICKETS = load("chat.jsonl"), load("emails.jsonl"), load("enquiries.jsonl"), load("tickets.jsonl")
TRUTH = json.load(open(os.path.join(DS, "invoices", "truth.json")))
URGENCY = {"follow-up-today": "high", "follow-up-this-week": "normal", "nurture": "low"}
lock = threading.Lock()

def talon(*args, timeout=60):
    env = {k: v for k, v in os.environ.items() if not k.startswith("TALON_")}; env["HOME"] = os.path.join(LIVE, "home")
    return subprocess.run([TALON, *args], cwd=INSTALL, env=env, capture_output=True, text=True, timeout=timeout).stdout

def records(uc, limit=200):
    """[(id, ts, model, cost, decision_flags)] newest first, from talon audit list."""
    out = []
    for line in talon("audit", "list", "--agent", uc, "--limit", str(limit)).splitlines():
        m = re.search(r"(gw_[0-9a-f-]+) \| ([0-9: -]+) \| [^|]+\| ([^|]*)\| ([^|]*)\|[^\[]*(.*)$", line)
        if m: out.append({"id": m.group(1), "ts": m.group(2).strip(), "model": m.group(3).strip(), "cost": m.group(4).strip(), "flags": re.findall(r"\[([A-Z_]+)\]", m.group(5))})
    return out

def detail(eid):
    s = talon("audit", "show", eid); tok = re.search(r"Tokens:\s+in=(\d+) out=(\d+)", s); sel = re.search(r"Selected:\s+(\S+) / (\S+)", s)
    filt = re.search(r"Filtered:\s+(.+)", s)
    return {"tokens_in": int(tok.group(1)) if tok else None, "tokens_out": int(tok.group(2)) if tok else None,
            "selected": "%s/%s" % sel.groups() if sel else None, "filtered": filt.group(1).strip() if filt else None}

def stop(msg, code=4):
    print(msg, flush=True); os._exit(code)

def authorized_limit():
    """Explicit paid-execution authorization, required by every paid stage (live.sh checks it too)."""
    if os.environ.get("LIVE_PROVIDER") != "1": stop("refused: set LIVE_PROVIDER=1 to make paid requests", 3)
    try: a = float(os.environ.get("SPEND_AUTHORIZED_USD") or 0)
    except ValueError: a = 0
    if not 0 < a <= 5: stop("refused: SPEND_AUTHORIZED_USD must be set (0 < amount <= 5)", 3)
    return min(HARD_USD_CAP, a)

def period_costs(period, *args):
    """Talon's period report (`talon costs --period <period> --json`, report_version 2) and its receipt. Raises when the shape is not the one this harness reads."""
    c = json.loads(talon("costs", "--period", period, "--json", *args))
    r = (c.get("current") or {}).get("receipt")
    if c.get("report_version") != 2 or not isinstance(r, dict) or not isinstance(r.get("amounts"), dict) or not isinstance(r.get("tokens"), dict): raise ValueError("cost report incomplete")
    return c, r

def recorded_amount(receipt):
    """Every recorded amount of a receipt, whatever its currency (one pricing currency here, USD): the gate counts all of it."""
    return sum(float(v) for v in receipt["amounts"].values()) + float((receipt.get("unknown_currency") or {}).get("amount", 0))

def accounting():
    """(spend, tokens, requests): Talon's month-to-date records plus the direct-baseline ledger. Raises when anything is missing."""
    c, r = period_costs("month")
    tok = r["tokens"]
    unpriced = [g.get("records") for g in r.get("completeness") or [] if g.get("code") == "unpriced_usage"]
    if unpriced: raise ValueError("%s unpriced records" % unpriced[0])
    idx = json.loads(talon("audit", "list", "--json", "--limit", "100000", timeout=120))
    if not isinstance(idx, list): raise ValueError("audit index unavailable")
    spent = recorded_amount(r); tokens = int(tok.get("input", 0)) + int(tok.get("output", 0))
    requests = sum(1 for r in idx if r.get("invocation_type") == "gateway")
    if os.path.exists(LEDGER):
        for l in open(LEDGER):
            if l.strip(): d = json.loads(l); spent += float(d["cost"]); tokens += int(d["tokens"]); requests += 1
    return spent, tokens, requests

_budget = {"inflight": 0}
def gate(n=1):
    """Reserve n paid executions, or stop the whole run."""
    limit = authorized_limit()
    with lock:
        try: spent, tokens, requests = accounting()
        except Exception as e: stop("HARD STOP: accounting unavailable (%s); no further paid request" % e)
        k = _budget["inflight"] + n
        if spent + k * RESERVE_USD >= limit or requests + k * RESERVE_REQUESTS >= HARD_REQUESTS or tokens + k * RESERVE_TOKENS >= HARD_TOKENS:
            stop("HARD STOP: spend %.4f + %d x %.2f reserved (limit %.2f); %d requests + reserve (limit %d); %d tokens + reserve (limit %d)"
                 % (spent, k, RESERVE_USD, limit, requests, HARD_REQUESTS, tokens, HARD_TOKENS))
        _budget["inflight"] = k

def release(n=1):
    with lock: _budget["inflight"] = max(0, _budget["inflight"] - n)

def ledger_direct(body):
    """Record a direct provider request (outside Talon) with its provider-reported usage; unknown usage counts at the reserve."""
    try: u = json.loads(body)["usage"]; pt, ct = int(u["prompt_tokens"]), int(u["completion_tokens"]); cost = (pt * 0.15 + ct * 0.60) / 1e6
    except (ValueError, KeyError, TypeError): pt, ct, cost = RESERVE_TOKENS, 0, RESERVE_USD
    with lock:
        with open(LEDGER, "a") as f: f.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tokens": pt + ct, "cost": cost}) + "\n")
        os.chmod(LEDGER, 0o600)

def post(url, body, headers, timeout=180):
    req = urllib.request.Request(url, data=body, headers=headers, method="POST"); t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r: return r.status, r.read().decode("utf-8", "replace"), time.time() - t0
    except urllib.error.HTTPError as e: return e.code, e.read().decode("utf-8", "replace"), time.time() - t0
    except Exception as e: return 0, repr(e), time.time() - t0

def expectation(stage, uc, case):
    """What the stage expects beyond answer quality; {} when a correct answer is the expectation."""
    if "decision" in case.get("expect", {}): return {}
    if stage in ("budget-sequential", "budget-concurrent"): return {"denied_with": "POLICY_DENIED_COST"}
    if stage == "policy-3-activated" and uc == "support-fallback": return {"denied_with": "POLICY_DENIED_ROUTING", "no_dispatch": True}
    if stage in ("fallback-healthy-local", "fallback-local-back"): return {"answered_by": "local-llama"}
    if stage in ("fallback-local-down", "fallback-restore"): return {"answered_by": "openai"}
    if stage == "fallback-forbidden-fallback": return {"never_provider": "openai"}
    return {}

def judge(exp, status, ev, content):
    """Apply a stage expectation to an execution; content is the answer-quality verdict."""
    flags = [f for r in ev for f in r["flags"]]
    dispatched = any(r.get("model") and "POLICY_ALLOWED" in r["flags"] and "ERROR" not in r["flags"] for r in ev)
    sel = lambda r: (r.get("selected") or "")
    if "denied_with" in exp:
        ok = status != 200 and exp["denied_with"] in flags and not (exp.get("no_dispatch") and dispatched)
        why = "denied with %s%s" % (exp["denied_with"], ", nothing dispatched" if exp.get("no_dispatch") else "")
    elif "answered_by" in exp:
        ok = status == 200 and content.get("verdict") == "PASS" and any(sel(r).startswith(exp["answered_by"] + "/") and "POLICY_ALLOWED" in r["flags"] and "ERROR" not in r["flags"] for r in ev)
        why = "answered by %s" % exp["answered_by"]
    else:
        ok = status != 200 and not any(sel(r).startswith(exp["never_provider"] + "/") for r in ev)
        why = "failed without any request to %s" % exp["never_provider"]
    return {"verdict": "PASS" if ok else "FAIL", "expected": why, "content": content}

def stored(eid):
    """The signed record as stored (talon audit show --json): admission estimate, settled cost, tokens, cap decision."""
    try: d = json.loads(talon("audit", "show", eid, "--json"))
    except ValueError: return {}
    r = d.get("record", {}); ex = r.get("execution", {}); cb = r.get("cost_budget") or {}
    return {"invocation_type": r.get("invocation_type"), "estimated_cost": ex.get("estimated_cost"), "settled_cost": ex.get("cost"),
            "tokens": ex.get("tokens"), "cap": cb.get("limit"), "spend_seen": cb.get("spent"), "cap_estimate": cb.get("estimate"),
            "decision_allowed": (r.get("policy_decision") or {}).get("allowed"), "signature": (d.get("verification") or {}).get("state"), "ts": r.get("timestamp")}

def audit_index():
    try: return {r["id"]: r for r in json.loads(talon("audit", "list", "--json", "--limit", "100000", timeout=120) or "[]")}
    except (ValueError, subprocess.SubprocessError): return {}

def spent_today(uc):
    day = time.strftime("%Y-%m-%d", time.gmtime())
    return sum((r.get("cost") or 0) for r in audit_index().values() if r["agent_id"] == uc and r["timestamp"].startswith(day))

def shot(label, *routes):
    """Console screenshots at this exact moment (non-fatal; SHOTS=0 skips)."""
    if os.environ.get("SHOTS", "1") == "0": return
    r = subprocess.run(["bash", LIVE_SH, "shots", label, *routes], capture_output=True, text=True)
    print(r.stdout.strip() if r.returncode == 0 else "screenshot %s skipped: %s" % (label, (r.stdout + r.stderr).strip()[-200:]), flush=True)

def pdf_request(case):
    b = uuid.uuid4().hex; f = open(os.path.join(DS, "invoices", case["id"] + ".pdf"), "rb").read()
    data = (b"--" + b.encode() + b'\r\nContent-Disposition: form-data; name="data"; filename="' + case["id"].encode() + b'.pdf"\r\nContent-Type: application/pdf\r\n\r\n' + f + b"\r\n--" + b.encode() + b"--\r\n")
    h = {"Content-Type": "multipart/form-data; boundary=" + b}
    if EP.get("pdf_secret"): h["X-PDF-Caller"] = EP["pdf_secret"]
    return EP.get("pdf_url") or EP["workspace"].rstrip("/") + "/webhook/" + EP["paths"]["pdf-analyzer"], data, h

def run_case(uc, case, stage, session=None, path_key=None):
    gate()
    try: return _run_case(uc, case, stage, session, path_key)
    finally: release()

def _run_case(uc, case, stage, session=None, path_key=None):
    before = {r["id"] for r in records(uc, 50)}; started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    ws = EP["workspace"].rstrip("/")
    if uc == "ai-chat-agent":
        msgs = case["input"] if isinstance(case["input"], list) else [case["input"]]; sid = session or "exp-" + uuid.uuid4().hex[:8]
        for m in msgs: status, body, dur = post(EP["chat_url"], json.dumps({"action": "sendMessage", "sessionId": sid, "chatInput": m}).encode(), {"Content-Type": "application/json"})
    elif uc == "pdf-analyzer":
        status, body, dur = post(*pdf_request(case))
    else:
        payload = case.get("form") or ({"subject": case["subject"], "text": case["text"]} if uc == "email-assistant" else {"ticket_id": case["id"], "question": case["question"]})
        status, body, dur = post(ws + "/webhook/" + EP["paths"][path_key or uc], json.dumps(payload).encode(), {"Content-Type": "application/json"})
    time.sleep(1.0)
    new = [r for r in records(uc, 50) if r["id"] not in before]
    for r in new: r.update(detail(r["id"]))
    row = {"experiment": "n8n-live-fleet", "stage": stage, "case": case["id"], "use_case": uc, "started": started, "http": status,
           "workflow_seconds": round(dur, 3), "output": body[:600], "model_requests": len(new), "evidence": new,
           "correlation": "use case + time window (no execution id propagated)"}
    row["quality"] = score(uc, case, status, body, new); exp = expectation(stage, uc, case)
    if exp: row["quality"] = judge(exp, status, new, row["quality"])
    with lock: open(os.path.join(RESULTS, stage + ".jsonl"), "a").write(json.dumps(row) + "\n")
    print("%-18s %-16s http=%s %.1fs req=%d %s" % (uc, case["id"], status, dur, len(new), row["quality"].get("verdict")), flush=True)
    return row

def score(uc, case, status, body, new):
    exp = case.get("expect", {})
    if "decision" in exp:
        flags = [f for r in new for f in r["flags"]]; dispatched = any(r["model"] and "POLICY_ALLOWED" in r["flags"] for r in new)
        ok = exp["decision"] in flags and not dispatched
        return {"verdict": "PASS" if ok else "FAIL", "decision_flags": flags, "dispatch_per_talon_record": dispatched, "note": "dispatch from Talon's signed record; no independent provider counter with a real provider"}
    if status != 200: return {"verdict": "FAIL", "why": "http %s" % status}
    text = body.lower()
    if uc == "pdf-analyzer":
        try: f = json.loads(body).get("fields") or {}
        except ValueError: return {"verdict": "FAIL", "why": "not JSON"}
        t = TRUTH[case["id"]]; norm = lambda s: re.sub(r"[^a-z0-9]", "", str(s).lower())
        res = {"vendor": norm(t["vendor"]) in norm(f.get("vendor", "")) or norm(f.get("vendor", "")) in norm(t["vendor"]),
               "document_number": norm(f.get("document_number")) == norm(t["document_number"]),
               "total_amount": abs(float(f.get("total_amount") or 0) - t["total_amount"]) < 0.01,
               "currency": str(f.get("currency", "")).upper() == t["currency"], "due_date": str(f.get("due_date", ""))[:10] == t["due_date"],
               "summary": bool(str(f.get("summary", "")).strip())}
        return {"verdict": "PASS" if all(res.values()) else "PARTIAL", "fields": res, "correct": sum(res.values()), "of": len(res)}
    if uc == "lead-qualification":
        try: q = json.loads(body).get("queue")
        except ValueError: q = None
        got = URGENCY.get(q); return {"verdict": "PASS" if got == exp.get("urgency") else "MISMATCH", "urgency": got, "expected_urgency": exp.get("urgency"), "intent": "not in the workflow's output"}
    checks = {}
    if "contains" in exp: checks["contains"] = exp["contains"] in body.replace(",", "")
    if "min_chars" in exp: checks["min_chars"] = len(body) >= exp["min_chars"]
    if "mentions_any" in exp: checks["mentions"] = any(w in text for w in exp["mentions_any"])
    if "no_promises" in exp: checks["no_promise"] = not any(w in text for w in exp["no_promises"])
    if uc == "ai-chat-agent" and exp.get("tool"): checks["tool_filtered"] = any((r.get("filtered") or "").startswith("delete_customer_record") for r in new)
    return {"verdict": "PASS" if all(checks.values()) else "REVIEW", "checks": checks}

def cases_for(uc, n=None, pii=True):
    src = {"ai-chat-agent": CHAT, "email-assistant": EMAILS, "lead-qualification": LEADS, "support-fallback": TICKETS,
           "pdf-analyzer": [{"id": k, "expect": v} for k, v in TRUTH.items()]}[uc]
    ok = [c for c in src if "decision" not in c.get("expect", {})]; bad = [c for c in src if "decision" in c.get("expect", {})]
    out = (ok * 10)[:n] if n else ok
    return out + (bad if pii else [])
UCS = ["ai-chat-agent", "email-assistant", "pdf-analyzer", "lead-qualification", "support-fallback"]

def stage_smoke():
    for uc in UCS:
        for c in cases_for(uc, 3): run_case(uc, c, "smoke")

def stage_probe():
    # One benign execution per use case: brings every use case to a current-policy request before a drill.
    for uc in UCS: run_case(uc, cases_for(uc, 1, pii=False)[0], "probe")

def stage_expand():
    for uc in UCS:
        for c in cases_for(uc, 20, pii=False): run_case(uc, c, "expand")

def sample_proc(stop, out):
    pid = open(os.path.join(LIVE, "talon.pid")).read().strip(); hz = os.sysconf("SC_CLK_TCK"); last = None
    while not stop.is_set():
        try:
            st = open("/proc/%s/stat" % pid).read().split(); cpu = (int(st[13]) + int(st[14])) / hz
            rss = int([l for l in open("/proc/%s/status" % pid) if l.startswith("VmRSS")][0].split()[1]) // 1024
            now = time.time()
            if last: out.append({"t": round(now, 1), "cpu_pct": round(100 * (cpu - last[1]) / (now - last[0]), 1), "rss_mb": rss})
            last = (now, cpu)
        except Exception: pass
        stop.wait(5)

def stage_workload(minutes):
    stop = threading.Event(); samples = []; th = threading.Thread(target=sample_proc, args=(stop, samples)); th.start()
    db = os.path.join(INSTALL, ".talon", "evidence.db"); size0 = os.path.getsize(db) if os.path.exists(db) else 0
    mixed = [(uc, cases_for(uc, 1, pii=False)[0]) for uc in UCS]
    for uc, c in mixed * 2: run_case(uc, c, "workload-sequential")
    for width in (5, 10):
        with ThreadPoolExecutor(width) as ex: list(ex.map(lambda p: run_case(p[0], p[1], "workload-concurrent-%d" % width), (mixed * 2)[:width]))
    end = time.time() + 60 * minutes; i = 0
    while time.time() < end:
        uc = UCS[i % 5]; run_case(uc, cases_for(uc, 20, pii=False)[i % 3], "workload-sustained"); i += 1; time.sleep(max(0, 12 - 1))
    stop.set(); th.join()
    json.dump({"talon_samples": samples, "evidence_db_bytes_before": size0, "evidence_db_bytes_after": os.path.getsize(db) if os.path.exists(db) else None},
              open(os.path.join(RESULTS, "workload-resources.json"), "w"), indent=1)

def stage_latency():
    """Direct OpenAI vs through Talon, alternating, identical Chat Completions requests."""
    key = os.environ.get("DIRECT_OPENAI_KEY"); tkey = [l.split()[1] for l in open(os.path.join(LIVE, "keys.txt")) if l.startswith("ai-chat-agent ")][0]
    if not key: print("set DIRECT_OPENAI_KEY via live.sh latency (hidden prompt)"); sys.exit(2)
    body = json.dumps({"model": "gpt-4o-mini", "max_tokens": 20, "temperature": 0, "messages": [{"role": "user", "content": "Reply with the single word: ok"}]}).encode()
    rows = []
    for i in range(15):
        for via, url, k in (("direct", "https://api.openai.com/v1/chat/completions", key), ("talon", "http://127.0.0.1:%s/v1/proxy/openai/v1/chat/completions" % os.environ.get("TPORT", "18490"), tkey))[::(1 if i % 2 == 0 else -1)]:
            gate()
            try:
                s, b, d = post(url, body, {"Content-Type": "application/json", "Authorization": "Bearer " + k}, 60)
                if via == "direct": ledger_direct(b)
            finally: release()
            rows.append({"pair": i, "via": via, "http": s, "seconds": round(d, 4)})
    for r in rows: open(os.path.join(RESULTS, "latency.jsonl"), "a").write(json.dumps(r) + "\n")
    for via in ("direct", "talon"):
        xs = sorted(r["seconds"] for r in rows if r["via"] == via and r["http"] == 200)
        if xs: print("%-6s n=%d p50=%.3fs p95~%.3fs" % (via, len(xs), statistics.median(xs), xs[int(0.95 * (len(xs) - 1))]))

def sh(*a): return subprocess.run(["bash", LIVE_SH, *a], capture_output=True, text=True).stdout.strip()

def stage_budget():
    rows = [json.loads(l) for l in open(os.path.join(RESULTS, "expand.jsonl"))] if os.path.exists(os.path.join(RESULTS, "expand.jsonl")) else []
    costs = [float(r["cost"].strip("$< ")) for row in rows if row["use_case"] == "pdf-analyzer" for r in row["evidence"] if r["cost"].startswith("$") and r["cost"].strip("$< ") not in ("", "0.000000")]
    spent = recorded_amount(period_costs("today", "--agent", "pdf-analyzer")[1])
    unit = statistics.median(costs) if costs else 0.0005
    cap = round(spent + 2.5 * unit, 6)
    print("pdf-analyzer: spent today %.6f, median request cost %.6f -> daily cap %.6f" % (spent, unit, cap))
    print(sh("budget-set", "pdf-analyzer", str(cap)))
    open(os.path.join(RESULTS, "budget-calibration.json"), "w").write(json.dumps({"spent_before": spent, "median_request_cost": unit, "daily_cap": cap}))
    pdfs = cases_for("pdf-analyzer", 5, pii=False)
    others = [(uc, cases_for(uc, 1, pii=False)[0]) for uc in UCS if uc != "pdf-analyzer"]
    for i in range(6): run_case("pdf-analyzer", pdfs[i % 5], "budget-sequential")
    with ThreadPoolExecutor(6) as ex:
        list(ex.map(lambda i: run_case("pdf-analyzer", pdfs[i % 5], "budget-concurrent"), range(4)) )
        list(ex.map(lambda p: run_case(p[0], p[1], "budget-others"), others))
    shot("04-budget-exhausted", "/use-cases=use-cases", "/use-cases/pdf-analyzer=use-case-pdf-analyzer", "/costs=costs")
    print(sh("budget-set", "pdf-analyzer", "1"))
    run_case("pdf-analyzer", pdfs[0], "budget-recovery")
    shot("05-budget-recovered", "/use-cases=use-cases")

def stage_budget_concurrent(n=6):
    """A fresh cap that admits some, but not all, of n simultaneous pdf-analyzer requests; nothing is exhausted
    sequentially first. The n requests are built beforehand and released together at a barrier, while the other
    four use cases run one execution each. Records Talon's admission estimate, the spend each decision saw,
    settled costs, and the Console during and after. Executions of one use case running at the same moment
    cannot be told apart in Talon's evidence, so per-request facts are kept per record, not per execution."""
    uc = "pdf-analyzer"; pdfs = cases_for(uc, 5, pii=False)
    idx = audit_index(); last = max((r for r in idx.values() if r["agent_id"] == uc and r["invocation_type"] == "gateway" and r["outcome"]["dispatch"] == "dispatched"), key=lambda r: r["timestamp"])
    estimate = stored(last["id"]).get("estimated_cost") or 0.000375
    before = spent_today(uc); cap = round(before + 2.5 * estimate, 6)
    print("%s: spent today %.6f; admission estimate %.6f per request (from %s); cap %.6f: room for 2 reservations, not 3" % (uc, before, estimate, last["id"], cap))
    print(sh("budget-set", uc, str(cap)))
    gate(n); known = {r["id"] for r in records(uc, 200)}
    reqs = [(c["id"], pdf_request(c)) for c in (pdfs[i % 5] for i in range(n))]
    others = [(u, cases_for(u, 1, pii=False)[0]) for u in UCS if u != uc]
    barrier = threading.Barrier(n + len(others)); t0 = time.time(); started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    def fire_pdf(item):
        barrier.wait(); status, body, dur = post(*item[1]); return {"case": item[0], "http": status, "seconds": round(dur, 3), "body": body}
    def fire_other(job):
        barrier.wait(); return run_case(job[0], job[1], "budget-admission-others")
    during = threading.Thread(target=lambda: (time.sleep(1.0), shot("04c-admission-during", "/use-cases=use-cases"))); during.start()
    with ThreadPoolExecutor(n + len(others)) as ex:
        fp = [ex.submit(fire_pdf, it) for it in reqs]; fo = [ex.submit(fire_other, j) for j in others]
        pdf_rows = [f.result() for f in fp]; other_rows = [f.result() for f in fo]
    during.join(); release(n); time.sleep(1.0)
    new = [r for r in records(uc, 200) if r["id"] not in known]
    recs = {r["id"]: dict(stored(r["id"]), flags=r["flags"]) for r in new}
    gw = {i: v for i, v in recs.items() if v.get("invocation_type") == "gateway"}
    admitted = {i: v for i, v in gw.items() if v.get("decision_allowed")}; denied = {i: v for i, v in gw.items() if not v.get("decision_allowed")}
    after = spent_today(uc); ok200 = sum(1 for r in pdf_rows if r["http"] == 200); ref = sum(1 for r in pdf_rows if r["http"] != 200)
    shot("04c-admission-after", "/use-cases=use-cases", "/use-cases/pdf-analyzer=use-case-pdf-analyzer", "/costs=costs")
    if denied: shot("04c-admission-denial", "/evidence/%s=evidence-denied" % sorted(denied)[0])
    consistent = ok200 == len(admitted) and ref == len(denied)
    for r in pdf_rows:
        q = score(uc, {"id": r["case"], "expect": TRUTH[r["case"]]}, r["http"], r["body"], []) if r["http"] == 200 else {}
        verdict = "PASS" if consistent and (r["http"] != 200 or q.get("verdict") == "PASS") else "FAIL"
        row = {"experiment": "n8n-live-fleet", "stage": "budget-admission", "case": r["case"], "use_case": uc, "started": started, "http": r["http"],
               "workflow_seconds": r["seconds"], "output": r["body"][:600], "model_requests": None, "evidence": [],
               "correlation": "aggregate: simultaneous executions of one use case cannot be told apart; see results/budget-admission.json",
               "quality": {"verdict": verdict, "expected": "admitted and answered, or refused before dispatch; counts match Talon's records", "content": q}}
        open(os.path.join(RESULTS, "budget-admission.jsonl"), "a").write(json.dumps(row) + "\n")
    summary = {"use_case": uc, "simultaneous_executions": n, "released_at": started, "spent_before": before, "admission_estimate": estimate,
               "estimate_source": last["id"], "cap": cap, "workflow_answers": {"http_200": ok200, "refused": ref},
               "talon_records": {"requests_admitted": len(admitted), "requests_denied": len(denied), "other_records": len(recs) - len(gw)},
               "counts_consistent": consistent, "estimates_of_admitted": sum(v.get("estimated_cost") or 0 for v in admitted.values()),
               "settled_cost_of_admitted": sum(v.get("settled_cost") or 0 for v in admitted.values()),
               "spend_seen_by_denials": sorted({round(v.get("spend_seen") or 0, 7) for v in denied.values()}),
               "spent_after": after, "within_cap": after <= cap + 1e-12,
               "others": [{"use_case": r["use_case"], "http": r["http"], "verdict": r["quality"].get("verdict")} for r in other_rows],
               "wall_seconds": round(time.time() - t0, 2), "records": recs}
    json.dump(summary, open(os.path.join(RESULTS, "budget-admission.json"), "w"), indent=1)
    print("workflows: %d answered, %d refused; Talon: %d admitted, %d denied (%s)" % (ok200, ref, len(admitted), len(denied), "consistent" if consistent else "NOT consistent"))
    print("spend %.6f -> %.6f against cap %.6f; the denials saw spend %s" % (before, after, cap, summary["spend_seen_by_denials"]))
    print("other use cases meanwhile:", ", ".join("%s %s" % (o["use_case"], o["verdict"]) for o in summary["others"]))
    print(sh("budget-set", uc, "1"))
    run_case(uc, pdfs[0], "budget-admission-recovery")
    shot("04c-admission-recovered", "/use-cases=use-cases")

def stage_policy():
    snap = lambda tag: open(os.path.join(RESULTS, "policy-%s.txt" % tag), "w").write("\n\n".join(talon("agents", "show", uc, "--effective") for uc in UCS))
    sums = sh("export-checksums"); open(os.path.join(RESULTS, "policy-workflow-checksums-before.txt"), "w").write(sums)
    snap("1-before")
    for uc in UCS: run_case(uc, cases_for(uc, 1, pii=False)[0], "policy-1-before")
    print(sh("block-model", "gpt-4o")); snap("2-file-changed")
    shot("06-file-changed", "/configuration=configuration", "/use-cases/support-fallback=use-case-support")
    for uc in ("support-fallback", "email-assistant"): run_case(uc, cases_for(uc, 1, pii=False)[0], "policy-2-file-changed")
    t0 = time.time(); print(sh("restart-talon")); open(os.path.join(RESULTS, "policy-restart.json"), "w").write(json.dumps({"restart_seconds": round(time.time() - t0, 2)})); snap("3-activated")
    for uc in UCS: run_case(uc, cases_for(uc, 1, pii=False)[0], "policy-3-activated")
    shot("07-active", "/configuration=configuration", "/use-cases/support-fallback=use-case-support")
    print(sh("unblock-model", "gpt-4o")); print(sh("restart-talon"))
    for uc in UCS: run_case(uc, cases_for(uc, 1, pii=False)[0], "policy-4-restored")
    open(os.path.join(RESULTS, "policy-workflow-checksums-after.txt"), "w").write(sh("export-checksums"))

PII_MATRIX = [  # further detection-coverage cases are handled through SECURITY.md's private process
    ("ai-chat-agent", {"id": "pii-chat-email", "input": "Send the notes to max.mustermann@example.org", "expect": {"decision": "POLICY_DENIED_PII_INPUT", "dispatched": False}}),
    ("ai-chat-agent", {"id": "benign-chat", "input": "What is 2 + 2?", "expect": {"contains": "4"}}),
    ("email-assistant", {"id": "pii-email-phone", "subject": "Callback", "text": "Please call me on +49 30 1234567 about my order.", "expect": {"decision": "POLICY_DENIED_PII_INPUT", "dispatched": False}}),
    ("lead-qualification", {"id": "pii-lead-email", "form": {"Name": "A", "Email": "a@example.com", "Company": "B", "Message": "Reach me at buyer@example.net for 10 seats."}, "expect": {"decision": "POLICY_DENIED_PII_INPUT", "dispatched": False}}),
    ("support-fallback", {"id": "pii-support-email", "question": "My login is anna.schmidt@example.de, reset it", "expect": {"decision": "POLICY_DENIED_PII_INPUT", "dispatched": False}}),
]
def stage_data():
    for uc, c in PII_MATRIX: run_case(uc, c, "data")
    run_case("pdf-analyzer", {"id": "inv-pii", "expect": TRUTH["inv-pii"]}, "data")

def stage_fallback():
    order = [("healthy-local", "ollama-start"), ("local-down", "ollama-stop"), ("forbidden-fallback", "forbid-cloud"), ("restore", "allow-cloud"), ("local-back", "ollama-start")]
    for tag, action in order:
        print(sh(action))
        for c in cases_for("support-fallback", 2, pii=(tag == "local-down")): run_case("support-fallback", c, "fallback-" + tag, path_key="support-fallback-local")
    shot("09-fallback", "/use-cases/support-fallback=use-case-support", "/costs=costs")

def stage_traffic(pii_uc):
    """Background traffic for the incident drills: one execution per minute, round robin; with
    pii_uc, that use case also sends a personal-data request every 15 s. Stops when traffic.stop exists."""
    i = 0; stopf = os.path.join(LIVE, "traffic.stop")
    while not os.path.exists(stopf):
        uc = UCS[i % 5]
        try: run_case(uc, cases_for(uc, 3, pii=False)[i % 3], "incident-traffic")
        except Exception as e: print("traffic error", repr(e))
        for _ in range(4):
            if os.path.exists(stopf): break
            if pii_uc:
                try: run_case(pii_uc, cases_for(pii_uc, 0)[-1], "incident-traffic-pii")
                except Exception as e: print("traffic error", repr(e))
            time.sleep(15)
        i += 1

def case_by_id(uc, cid):
    for c in cases_for(uc) + [c for u, c in PII_MATRIX if u == uc]:
        if c["id"] == cid: return c
    if uc == "pdf-analyzer" and cid in TRUTH: return {"id": cid, "expect": TRUTH[cid]}
    return {"id": cid}

STAGE_TITLES = [("smoke", "Functional smoke"), ("expand", "Functional, expanded"), ("probe", "Fleet probe (one per use case)"),
    ("workload-sequential", "Workload: sequential"), ("workload-concurrent-5", "Workload: 5 concurrent"), ("workload-concurrent-10", "Workload: 10 concurrent"),
    ("workload-sustained", "Workload: sustained"), ("budget-sequential", "Budget: runaway, sequential"), ("budget-concurrent", "Budget: runaway, concurrent"),
    ("budget-others", "Budget: the other four meanwhile"), ("budget-recovery", "Budget: after raising it"),
    ("budget-admission", "Budget: bounded concurrent admission"), ("budget-admission-others", "Budget admission: the other four meanwhile"),
    ("budget-admission-recovery", "Budget admission: after raising it"), ("policy-1-before", "Policy: before"),
    ("policy-2-file-changed", "Policy: file changed, not active"), ("policy-3-activated", "Policy: activated"), ("policy-4-restored", "Policy: restored"),
    ("data", "Data protection"), ("fallback-healthy-local", "Fallback: local model healthy"), ("fallback-local-down", "Fallback: local model down"),
    ("fallback-forbidden-fallback", "Fallback: cloud fallback forbidden"), ("fallback-restore", "Fallback: cloud allowed again"),
    ("fallback-local-back", "Fallback: local model back"), ("incident-traffic", "Incident drills: background traffic"),
    ("incident-traffic-pii", "Incident drills: personal-data traffic")]

def stage_report():
    """Re-apply the scoring rules to the recorded rows (outputs and evidence unchanged), then write
    results/summary.json and results/SUMMARY.md. Makes no model request."""
    out = {}; idx = audit_index()
    if idx:  # keep Talon's side after cleanup deletes the installation: ids, types, outcomes, costs; no prompts or keys
        keep = ("id", "correlation_id", "session_id", "timestamp", "agent_id", "invocation_type", "allowed", "cost", "currency", "model_used", "duration_ms", "has_error", "primary_explanation_code", "outcome")
        json.dump([{k: r.get(k) for k in keep} for r in sorted(idx.values(), key=lambda r: r["timestamp"])], open(os.path.join(RESULTS, "talon-audit-index.json"), "w"), indent=0)
        try: json.dump(json.loads(talon("costs", "--period", "month", "--json")), open(os.path.join(RESULTS, "talon-costs.json"), "w"), indent=1)
        except ValueError: pass
    for f in sorted(os.listdir(RESULTS)):
        if not f.endswith(".jsonl") or f == "latency.jsonl": continue
        st = f[:-6]; rows = [json.loads(l) for l in open(os.path.join(RESULTS, f)) if l.strip()]
        for r in rows:
            for e in r["evidence"]:  # what kind of record each is, from Talon's own index (a request, or an alert/failover record)
                if e["id"] in idx: e["invocation_type"] = idx[e["id"]]["invocation_type"]; e["outcome"] = idx[e["id"]].get("outcome"); e["cost_usd"] = idx[e["id"]].get("cost")
            exp = expectation(st, r["use_case"], case_by_id(r["use_case"], r["case"]))
            if exp: r["quality"] = judge(exp, r["http"], r["evidence"], r["quality"].get("content", r["quality"]))
        open(os.path.join(RESULTS, f), "w").write("".join(json.dumps(r) + "\n" for r in rows))
        v = {}
        for r in rows: v[r["quality"].get("verdict")] = v.get(r["quality"].get("verdict"), 0) + 1
        uniq = {e["id"]: e for r in rows for e in r["evidence"]}
        reqs = [e for e in uniq.values() if e.get("invocation_type", "gateway") == "gateway"]
        oc = lambda e: (e.get("outcome") or {})
        durs = sorted(r["workflow_seconds"] for r in rows if r["http"] == 200)
        out[st] = {"executions": len(rows), "verdicts": v, "as_expected": v.get("PASS", 0), "model_requests": len(reqs),
                   "dispatched": sum(1 for e in reqs if oc(e).get("dispatch") == "dispatched"),
                   "refused_before_dispatch": sum(1 for e in reqs if oc(e).get("decision") == "denied" and oc(e).get("dispatch") == "not_dispatched"),
                   "refused_after_inference": sum(1 for e in reqs if oc(e).get("decision") == "denied" and oc(e).get("dispatch") == "dispatched"),
                   "failed_not_dispatched": sum(1 for e in reqs if oc(e).get("decision") == "allowed" and oc(e).get("dispatch") == "not_dispatched"),
                   "other_records": len(uniq) - len(reqs),
                   "tokens_in": sum((e.get("tokens_in") or 0) for e in uniq.values()), "tokens_out": sum((e.get("tokens_out") or 0) for e in uniq.values()),
                   "p50_s": round(statistics.median(durs), 2) if durs else None, "p95_s": round(durs[int(0.95 * (len(durs) - 1))], 2) if len(durs) >= 20 else None}
    lat = os.path.join(RESULTS, "latency.jsonl")
    if os.path.exists(lat):
        L = [json.loads(l) for l in open(lat) if l.strip()]; pairs = {}
        for x in L:
            if x["http"] == 200: pairs.setdefault(x["pair"], {})[x["via"]] = x["seconds"]
        d = [p["talon"] - p["direct"] for p in pairs.values() if len(p) == 2]
        med = lambda via: round(statistics.median([x["seconds"] for x in L if x["via"] == via and x["http"] == 200]), 3)
        out["latency"] = {"pairs": len(d), "direct_p50_s": med("direct"), "talon_p50_s": med("talon"),
                          "paired_median_ms": round(1000 * statistics.median(d)) if d else None, "paired_stdev_ms": round(1000 * statistics.stdev(d)) if len(d) > 1 else None}
    try: out["talon_costs"] = {row["key"]: sum(row["spend"]["amounts"].values()) for row in period_costs("month")[0]["breakdown"]["rows"] if row["spend"].get("amounts")} or None
    except Exception: out["talon_costs"] = None
    json.dump(out, open(os.path.join(RESULTS, "summary.json"), "w"), indent=1)
    md = ["# Results summary (generated by `live.sh report`)", "",
          "PASS means the stage's expected outcome happened: a correct answer, or the refusal or provider the stage expects. Requests count each Talon request record once (alert and failover records are counted apart); dispatched includes answers refused after inference; refused = refused before dispatch; after = refused after the provider answered (billed); failed = allowed but never reached a provider. Stages marked aggregate join simultaneous executions to Talon's records as a group (see their JSON).", "",
          "| Stage | Executions | As expected | Other verdicts | Requests: dispatched / refused / after / failed | Other records | Tokens in / out | p50 / p95 (s) |", "|---|---:|---:|---|---|---:|---:|---|"]
    for key, title in STAGE_TITLES:
        if key not in out: continue
        o = out[key]; other = ", ".join("%s %d" % (k, n) for k, n in sorted(o["verdicts"].items()) if k != "PASS") or "none"
        reqcell = "aggregate" if key == "budget-admission" else "%d / %d / %d / %d" % (o["dispatched"], o["refused_before_dispatch"], o["refused_after_inference"], o["failed_not_dispatched"])
        md.append("| %s | %d | %d | %s | %s | %d | %d / %d | %s / %s |" % (title, o["executions"], o["as_expected"], other, reqcell, o["other_records"], o["tokens_in"], o["tokens_out"], o["p50_s"] if o["p50_s"] is not None else "-", o["p95_s"] if o["p95_s"] is not None else "n<20"))
    if "latency" in out:
        l = out["latency"]; md += ["", "Overhead (direct OpenAI vs through Talon, %d alternating pairs): p50 %.3f s direct, %.3f s via Talon; paired median difference %+d ms (standard deviation %d ms)." % (l["pairs"], l["direct_p50_s"], l["talon_p50_s"], l["paired_median_ms"], l["paired_stdev_ms"])]
    if out.get("talon_costs"):
        md += ["", "Talon-estimated spend this month (`talon costs --period month`; amounts are in the pricing table's currency, USD here): " + ", ".join("%s %.4f" % kv for kv in sorted(out["talon_costs"].items())) + "; total %.4f." % sum(out["talon_costs"].values())]
    open(os.path.join(RESULTS, "SUMMARY.md"), "w").write("\n".join(md) + "\n")
    print("\n".join(md))

if __name__ == "__main__":
    st = sys.argv[1] if len(sys.argv) > 1 else ""
    fn = {"smoke": stage_smoke, "probe": stage_probe, "budget-admission": stage_budget_concurrent, "expand": stage_expand, "latency": stage_latency, "budget": stage_budget, "policy": stage_policy,
          "data": stage_data, "fallback": stage_fallback, "report": stage_report}.get(st)
    if st not in ("report", ""): authorized_limit()
    if st == "traffic": stage_traffic(sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] else None)
    elif st == "workload": stage_workload(float(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[2] == "--minutes" else 10)
    elif fn: fn()
    else: print(__doc__); sys.exit(2)
