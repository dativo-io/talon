"""Spending gate of the live fleet driver, against a fake Talon (no network, no provider).

    python3 -m unittest experiments/n8n-live-fleet/harness/tests/test_driver_gate.py
"""
import importlib, json, os, stat, sys, tempfile, threading, unittest

HERE = os.path.dirname(os.path.abspath(__file__)); HARNESS = os.path.dirname(HERE)

FAKE_TALON = r'''#!/usr/bin/env python3
import os, sys
a = sys.argv[1:]
if a[:1] == ["costs"] and "--json" in a: sys.stdout.write(open(os.environ["FAKE_COSTS"]).read())
elif a[:2] == ["audit", "list"]: sys.stdout.write(open(os.environ["FAKE_AUDIT"]).read())
'''

class Stopped(Exception):
    pass

class GateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(suffix="-n8n-live"); os.makedirs(os.path.join(self.tmp, "install"))
        self.talon = os.path.join(self.tmp, "talon"); open(self.talon, "w").write(FAKE_TALON); os.chmod(self.talon, 0o700)
        self.costs, self.audit = os.path.join(self.tmp, "costs.json"), os.path.join(self.tmp, "audit.json")
        self.set_accounting(spent=0.0, tokens=0, requests=0)
        os.environ.update({"LIVE_DIR": self.tmp, "TALON_BIN": self.talon, "FAKE_COSTS": self.costs, "FAKE_AUDIT": self.audit,
                           "LIVE_PROVIDER": "1", "SPEND_AUTHORIZED_USD": "0.05"})
        sys.path.insert(0, HARNESS)
        if "driver" in sys.modules: del sys.modules["driver"]
        self.d = importlib.import_module("driver")
        def stop(msg, code=4): raise Stopped(msg)
        self.d.stop = stop

    def tearDown(self):
        sys.path.remove(HARNESS)

    def set_accounting(self, spent, tokens, requests, unpriced=0, raw=None):
        # The period report `talon costs --period month --json` prints (report_version 2).
        gaps = [{"code": "provider_invoice_not_reconciled", "detail": "…"}] + ([{"code": "unpriced_usage", "records": unpriced, "detail": "…"}] if unpriced else [])
        c = raw if raw is not None else json.dumps({"report_version": 2, "current": {"receipt": {
            "amounts": {"USD": spent} if spent else {}, "tokens": {"input": tokens, "output": 0}, "completeness": gaps}},
            "breakdown": {"rows": [{"key": "a", "spend": {"amounts": {"USD": spent} if spent else {}}}]}})
        open(self.costs, "w").write(c)
        open(self.audit, "w").write(json.dumps([{"invocation_type": "gateway"}] * requests + [{"invocation_type": "budget_threshold"}]))

    def test_refuses_without_authorization(self):
        del os.environ["LIVE_PROVIDER"]
        with self.assertRaisesRegex(Stopped, "LIVE_PROVIDER"): self.d.gate()

    def test_refuses_authorization_above_five(self):
        os.environ["SPEND_AUTHORIZED_USD"] = "6"
        with self.assertRaisesRegex(Stopped, "SPEND_AUTHORIZED_USD"): self.d.gate()

    def test_fails_closed_on_unreadable_accounting(self):
        self.set_accounting(0, 0, 0, raw="not json")
        with self.assertRaisesRegex(Stopped, "accounting unavailable"): self.d.gate()

    def test_fails_closed_on_unpriced_records(self):
        self.set_accounting(0, 0, 0, unpriced=2)
        with self.assertRaisesRegex(Stopped, "unpriced"): self.d.gate()

    def test_in_flight_reserve_bounds_a_concurrent_batch(self):
        # limit 0.05, reserve 0.01 per execution in flight: four executions may start, the fifth may not
        for _ in range(4): self.d.gate()
        with self.assertRaisesRegex(Stopped, "HARD STOP"): self.d.gate()
        self.d.release(4); self.d.gate()  # released reserves are available again

    def test_concurrent_gates_never_exceed_the_reserve(self):
        ok, stopped = [], []
        def one():
            try: self.d.gate(); ok.append(1)
            except Stopped: stopped.append(1)
        ts = [threading.Thread(target=one) for _ in range(10)]; [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual((len(ok), len(stopped)), (4, 6))

    def test_direct_baseline_ledger_counts_against_the_limit(self):
        self.d.ledger_direct(json.dumps({"usage": {"prompt_tokens": 14, "completion_tokens": 1}}))
        self.d.ledger_direct("garbage")  # unknown usage counts at the reserve
        lines = [json.loads(l) for l in open(self.d.LEDGER)]
        self.assertAlmostEqual(lines[0]["cost"], (14 * 0.15 + 0.60) / 1e6); self.assertEqual(lines[1]["cost"], self.d.RESERVE_USD)
        self.assertEqual(stat.S_IMODE(os.stat(self.d.LEDGER).st_mode), 0o600)
        self.set_accounting(spent=0.035, tokens=0, requests=0)  # 0.035 + 0.01 ledger + 0.01 reserve >= 0.05
        with self.assertRaisesRegex(Stopped, "HARD STOP"): self.d.gate()

    def test_request_threshold_counts_request_records_only(self):
        self.set_accounting(0, 0, 795)  # + 4 reserved = 799 < 800; alert records are not requests
        self.d.gate()
        with self.assertRaisesRegex(Stopped, "requests"): self.d.gate()

    def test_token_threshold(self):
        self.set_accounting(0, 1_499_000, 0)
        with self.assertRaisesRegex(Stopped, "tokens"): self.d.gate()

class ReportSnapshotTest(GateTest):
    def test_report_keeps_talons_records_and_costs(self):
        res = tempfile.mkdtemp(); self.d.RESULTS = res
        open(os.path.join(res, "smoke.jsonl"), "w").write(json.dumps({"stage": "smoke", "case": "x", "use_case": "ai-chat-agent", "http": 200, "workflow_seconds": 1.0,
            "evidence": [], "quality": {"verdict": "PASS"}}) + "\n")
        open(self.audit, "w").write(json.dumps([{"id": "gw_1", "timestamp": "t", "agent_id": "a", "invocation_type": "gateway", "cost": 0.1, "secret_field": "no"}]))
        self.d.stage_report()
        snap = json.load(open(os.path.join(res, "talon-audit-index.json")))
        self.assertEqual(snap[0]["id"], "gw_1"); self.assertNotIn("secret_field", snap[0])
        self.assertEqual(2, json.load(open(os.path.join(res, "talon-costs.json")))["report_version"])

if __name__ == "__main__":
    unittest.main()
