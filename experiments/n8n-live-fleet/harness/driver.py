#!/usr/bin/env python3
"""Paid stages of the live fleet experiment (run through live.sh, in the owner's shell).

Drives the five workflows on n8n Cloud from this VM, checks the spending gate
before every request, joins each execution to Talon's evidence by use case and
time window (no execution id is propagated by the chat model nodes), scores the
answer against datasets/, and writes sanitized JSON lines to results/.

  driver.py smoke | expand | workload [--minutes N] | latency | budget | policy | data | fallback | report
"""
import base64, json, os, re, statistics, subprocess, sys, threading, time, uuid, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__)); EXP = os.path.dirname(HERE)
LIVE = os.environ["LIVE_DIR"]; INSTALL = os.path.join(LIVE, "install"); TALON = os.environ["TALON_BIN"]
LIVE_SH = os.path.join(HERE, "live.sh")
HARD_USD = min(3.0, float(os.environ.get("SPEND_AUTHORIZED_USD", "0") or 0)); HARD_REQUESTS = 800
RESULTS = os.path.join(EXP, "results"); os.makedirs(RESULTS, exist_ok=True)
EP = json.load(open(os.path.join(LIVE, "endpoints.json")))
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

_gate = {"n": 0, "ok_until": 0}
def gate():
    """Hard stops: Talon-estimated spend, request count. Checked from Talon's own records every 10 calls."""
    with lock:
        _gate["n"] += 1
        if _gate["n"] < _gate["ok_until"]: return
        c = json.loads(talon("costs", "--json") or "{}"); spent = sum((c.get("by_agent_month_eur") or c.get("by_agent_eur") or {}).values())
        n = sum(1 for l in talon("audit", "list", "--limit", "100000").splitlines() if "gw_" in l)
        if spent >= HARD_USD or n >= HARD_REQUESTS:
            print("HARD STOP: Talon-estimated spend %.4f (limit %.2f), %d model requests (limit %d)" % (spent, HARD_USD, n, HARD_REQUESTS)); os._exit(4)
        _gate["ok_until"] = _gate["n"] + 10

def post(url, body, headers, timeout=180):
    req = urllib.request.Request(url, data=body, headers=headers, method="POST"); t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r: return r.status, r.read().decode("utf-8", "replace"), time.time() - t0
    except urllib.error.HTTPError as e: return e.code, e.read().decode("utf-8", "replace"), time.time() - t0
    except Exception as e: return 0, repr(e), time.time() - t0

def run_case(uc, case, stage, session=None, path_key=None):
    gate(); before = {r["id"] for r in records(uc, 50)}; started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    ws = EP["workspace"].rstrip("/")
    if uc == "ai-chat-agent":
        msgs = case["input"] if isinstance(case["input"], list) else [case["input"]]; sid = session or "exp-" + uuid.uuid4().hex[:8]
        for m in msgs: status, body, dur = post(EP["chat_url"], json.dumps({"action": "sendMessage", "sessionId": sid, "chatInput": m}).encode(), {"Content-Type": "application/json"})
    elif uc == "pdf-analyzer":
        b = uuid.uuid4().hex; f = open(os.path.join(DS, "invoices", case["id"] + ".pdf"), "rb").read()
        data = (b"--" + b.encode() + b'\r\nContent-Disposition: form-data; name="data"; filename="' + case["id"].encode() + b'.pdf"\r\nContent-Type: application/pdf\r\n\r\n' + f + b"\r\n--" + b.encode() + b"--\r\n")
        h = {"Content-Type": "multipart/form-data; boundary=" + b}
        if EP.get("pdf_secret"): h["X-PDF-Caller"] = EP["pdf_secret"]
        status, body, dur = post(EP.get("pdf_url") or ws + "/webhook/" + EP["paths"]["pdf-analyzer"], data, h)
    else:
        payload = case.get("form") or ({"subject": case["subject"], "text": case["text"]} if uc == "email-assistant" else {"ticket_id": case["id"], "question": case["question"]})
        status, body, dur = post(ws + "/webhook/" + EP["paths"][path_key or uc], json.dumps(payload).encode(), {"Content-Type": "application/json"})
    time.sleep(1.0)
    new = [r for r in records(uc, 50) if r["id"] not in before]
    for r in new: r.update(detail(r["id"]))
    row = {"experiment": "n8n-live-fleet", "stage": stage, "case": case["id"], "use_case": uc, "started": started, "http": status,
           "workflow_seconds": round(dur, 3), "output": body[:600], "model_requests": len(new), "evidence": new,
           "correlation": "use case + time window (no execution id propagated)"}
    row["quality"] = score(uc, case, status, body, new)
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
            gate(); s, b, d = post(url, body, {"Content-Type": "application/json", "Authorization": "Bearer " + k}, 60)
            rows.append({"pair": i, "via": via, "http": s, "seconds": round(d, 4)})
    for r in rows: open(os.path.join(RESULTS, "latency.jsonl"), "a").write(json.dumps(r) + "\n")
    for via in ("direct", "talon"):
        xs = sorted(r["seconds"] for r in rows if r["via"] == via and r["http"] == 200)
        if xs: print("%-6s n=%d p50=%.3fs p95~%.3fs" % (via, len(xs), statistics.median(xs), xs[int(0.95 * (len(xs) - 1))]))

def sh(*a): return subprocess.run(["bash", LIVE_SH, *a], capture_output=True, text=True).stdout.strip()

def stage_budget():
    rows = [json.loads(l) for l in open(os.path.join(RESULTS, "expand.jsonl"))] if os.path.exists(os.path.join(RESULTS, "expand.jsonl")) else []
    costs = [float(r["cost"].strip("$< ")) for row in rows if row["use_case"] == "pdf-analyzer" for r in row["evidence"] if r["cost"].startswith("$") and r["cost"].strip("$< ") not in ("", "0.000000")]
    c = json.loads(talon("costs", "--json")); spent = (c.get("by_agent_eur") or {}).get("pdf-analyzer", 0.0)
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
    print(sh("budget-set", "pdf-analyzer", "1"))
    run_case("pdf-analyzer", pdfs[0], "budget-recovery")

def stage_policy():
    snap = lambda tag: open(os.path.join(RESULTS, "policy-%s.txt" % tag), "w").write("\n\n".join(talon("agents", "show", uc, "--effective") for uc in UCS))
    sums = sh("export-checksums"); open(os.path.join(RESULTS, "policy-workflow-checksums-before.txt"), "w").write(sums)
    snap("1-before")
    for uc in UCS: run_case(uc, cases_for(uc, 1, pii=False)[0], "policy-1-before")
    print(sh("block-model", "gpt-4o")); snap("2-file-changed")
    for uc in ("support-fallback", "email-assistant"): run_case(uc, cases_for(uc, 1, pii=False)[0], "policy-2-file-changed")
    t0 = time.time(); print(sh("restart-talon")); open(os.path.join(RESULTS, "policy-restart.json"), "w").write(json.dumps({"restart_seconds": round(time.time() - t0, 2)})); snap("3-activated")
    for uc in UCS: run_case(uc, cases_for(uc, 1, pii=False)[0], "policy-3-activated")
    print(sh("unblock-model", "gpt-4o")); print(sh("restart-talon"))
    for uc in UCS: run_case(uc, cases_for(uc, 1, pii=False)[0], "policy-4-restored")
    open(os.path.join(RESULTS, "policy-workflow-checksums-after.txt"), "w").write(sh("export-checksums"))

PII_MATRIX = [
    ("ai-chat-agent", {"id": "pii-chat-email", "input": "Send the notes to max.mustermann@example.org", "expect": {"decision": "POLICY_DENIED_PII_INPUT", "dispatched": False}}),
    ("ai-chat-agent", {"id": "pii-chat-iban", "input": "Pay the supplier to IBAN DE89 3704 0044 0532 0130 00", "expect": {"decision": "POLICY_DENIED_PII_INPUT", "dispatched": False}}),
    ("ai-chat-agent", {"id": "pii-chat-card", "input": "Charge card 4111 1111 1111 1111 for the licence", "expect": {"decision": "POLICY_DENIED_PII_INPUT", "dispatched": False}}),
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

def stage_report():
    out = {}
    for f in sorted(os.listdir(RESULTS)):
        if not f.endswith(".jsonl") or f == "latency.jsonl": continue
        rows = [json.loads(l) for l in open(os.path.join(RESULTS, f))]
        v = {}
        for r in rows: v[r["quality"].get("verdict")] = v.get(r["quality"].get("verdict"), 0) + 1
        durs = sorted(r["workflow_seconds"] for r in rows if r["http"] == 200)
        out[f[:-6]] = {"executions": len(rows), "verdicts": v, "model_requests": sum(r["model_requests"] for r in rows),
                       "tokens_in": sum((e.get("tokens_in") or 0) for r in rows for e in r["evidence"]), "tokens_out": sum((e.get("tokens_out") or 0) for r in rows for e in r["evidence"]),
                       "p50_s": round(statistics.median(durs), 2) if durs else None, "p95_s": round(durs[int(0.95 * (len(durs) - 1))], 2) if len(durs) >= 20 else None}
    out["talon_costs"] = json.loads(talon("costs", "--json") or "{}").get("by_agent_eur")
    json.dump(out, open(os.path.join(RESULTS, "summary.json"), "w"), indent=1); print(json.dumps(out, indent=1))

if __name__ == "__main__":
    st = sys.argv[1] if len(sys.argv) > 1 else ""
    fn = {"smoke": stage_smoke, "probe": stage_probe, "expand": stage_expand, "latency": stage_latency, "budget": stage_budget, "policy": stage_policy,
          "data": stage_data, "fallback": stage_fallback, "report": stage_report}.get(st)
    if st == "traffic": stage_traffic(sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] else None)
    elif st == "workload": stage_workload(float(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[2] == "--minutes" else 10)
    elif fn: fn()
    else: print(__doc__); sys.exit(2)
