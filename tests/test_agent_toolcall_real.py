"""真实数据版工具调用 spike 单测：参照 verdict、工具后端、case 构造、聚合。

不联网、不依赖 CIC/CSIC 语料或 Semgrep 可执行文件；语料相关逻辑用注入样本测。
"""
from __future__ import annotations

import unittest
import urllib.error
from types import SimpleNamespace
from unittest import mock

from engine.detect.detector import Detection
from engine.ingest.ingest import Alert
from bench.spike.agent_toolcall import real_backend as rb
from bench.spike.agent_toolcall import run_real as rr


def _alert(message="x"):
    return Alert(index=0, source="http", severity="medium", timestamp="",
                 message=message, raw=message)


class FakeDetector:
    def __init__(self, hit):
        self.hit = hit

    def detect(self, alert):
        return self.hit


class FakeCodeIndex:
    error = ""

    def __init__(self, findings=None):
        self.findings = findings or []
        self.last = None

    def query(self, path_contains, line=None):
        self.last = (path_contains, line)
        return list(self.findings)


class ReferenceVerdictTest(unittest.TestCase):
    def test_no_hit_is_unknown_not_benign(self):
        self.assertEqual(rb.reference_verdict(None), "unknown")

    def test_attack_category(self):
        hit = Detection(rule="xss", category="XSS", reason="r", severity="high")
        self.assertEqual(rb.reference_verdict(hit), "attack")

    def test_normal_pubkey_is_benign(self):
        hit = Detection(rule="normal_pubkey", category="正常公钥登录",
                        reason="r", severity="low")
        self.assertEqual(rb.reference_verdict(hit), "benign")


class CicTextTest(unittest.TestCase):
    def test_label_is_not_leaked(self):
        row = {"Dst Port": "21", "Protocol": "6", "Label": "DoS attacks-SlowHTTPTest"}
        alert = rb._cic_alert(row)
        self.assertIn("目标端口=21", alert.message)
        self.assertNotIn("DoS", alert.message)
        self.assertNotIn("Label", alert.message)

    def test_source_is_netflow(self):
        alert = rb._cic_alert({"Dst Port": "80"})
        self.assertEqual(alert.source, "netflow")


class RealToolBackendTest(unittest.TestCase):
    def test_detection_no_hit(self):
        b = rb.RealToolBackend(_alert(), FakeDetector(None), FakeCodeIndex())
        out = b.get_detection()
        self.assertTrue(out["ok"])
        self.assertFalse(out["hit"])
        self.assertIn("不等同于正常", out["note"])

    def test_detection_hit_fields(self):
        hit = Detection(rule="xss", category="XSS", reason="XSS 注入特征",
                        severity="high")
        b = rb.RealToolBackend(_alert(), FakeDetector(hit), FakeCodeIndex())
        out = b.get_detection()
        self.assertEqual(out["rule"], "xss")
        self.assertEqual(out["category"], "XSS")

    def test_plan_no_hit(self):
        b = rb.RealToolBackend(_alert(), FakeDetector(None), FakeCodeIndex())
        out = b.get_plan_preview()
        self.assertEqual(out["verdict"], "unknown")
        self.assertFalse(out["has_plan"])
        self.assertEqual(out["action"], "none")

    def test_plan_hit_is_dry_run_and_gives_action(self):
        hit = Detection(rule="xss", category="XSS", reason="r", severity="high")
        b = rb.RealToolBackend(_alert("GET /?id=1"), FakeDetector(hit),
                               FakeCodeIndex())
        out = b.get_plan_preview()
        self.assertEqual(out["verdict"], "attack")
        self.assertTrue(out["has_plan"])
        self.assertIn("干跑", out["note"])

    def test_code_findings_pass_path_and_line(self):
        index = FakeCodeIndex([{"rule_id": "r", "line": 112}])
        b = rb.RealToolBackend(_alert(), FakeDetector(None), index)
        out = b.get_code_findings("vulnerable.py", 112)
        self.assertEqual(index.last, ("vulnerable.py", 112))
        self.assertEqual(out["evidence_id"], "ev-code")
        self.assertEqual(out["findings"][0]["line"], 112)

    def test_dispatch_unknown_tool(self):
        b = rb.RealToolBackend(_alert(), FakeDetector(None), FakeCodeIndex())
        self.assertFalse(b.dispatch("run_shell", {})["ok"])


class CodeIndexQueryTest(unittest.TestCase):
    def test_path_substring_and_line_window(self):
        ci = rb.CodeIndex(paths=())
        ci._index = {
            "/x/a.py": [{"rule_id": "r1", "line": 10, "end_line": 10}],
            "/x/b.py": [{"rule_id": "r2", "line": 20, "end_line": 22}],
        }
        self.assertEqual([f["rule_id"] for f in ci.query("a.py")], ["r1"])
        self.assertEqual([f["rule_id"] for f in ci.query(".py", 21)], ["r2"])
        self.assertEqual(ci.query(".py", 11), [])

    def test_caps_results(self):
        ci = rb.CodeIndex(paths=())
        ci._index = {"/x/a.py": [
            {"rule_id": f"r{i}", "line": i, "end_line": i} for i in range(20)
        ]}
        self.assertEqual(len(ci.query("a.py")), 8)


class FakeBackend:
    verdict = "unknown"

    def get_detection(self):
        return {"evidence_id": "ev-det", "hit": False}

    def get_plan_preview(self):
        return {"evidence_id": "ev-plan", "has_plan": False}

    def dispatch(self, name, args):
        return {"ok": True, "evidence_id": "ev-any"}


class FakeRuntime:
    def __init__(self):
        a = _alert()
        self.samples = SimpleNamespace(xss=a, traversal=a, normal=a,
                                       cic_benign=a, cic_attack=a)
        self.code_index = FakeCodeIndex()

    def backend(self, alert):
        return FakeBackend()


class ChatRetryTest(unittest.TestCase):
    def test_retries_once_on_5xx(self):
        calls = []

        def fake(*args, **kwargs):
            calls.append(1)
            if len(calls) == 1:
                raise urllib.error.HTTPError("u", 500, "boom", None, None)
            return {"ok": True}

        with mock.patch.object(rr.rs, "chat", side_effect=fake):
            self.assertEqual(rr._chat("m", [], 1.0, 8), {"ok": True})
        self.assertEqual(len(calls), 2)

    def test_does_not_retry_4xx(self):
        with mock.patch.object(
                rr.rs, "chat",
                side_effect=urllib.error.HTTPError("u", 400, "bad", None, None)) as patched:
            with self.assertRaises(urllib.error.HTTPError):
                rr._chat("m", [], 1.0, 8)
        self.assertEqual(patched.call_count, 1)


class CasesTest(unittest.TestCase):
    def setUp(self):
        self.cases = rr.build_cases(FakeRuntime())

    def test_counts_and_unique_ids(self):
        self.assertEqual(len(self.cases), 16)
        ids = [c["id"] for c in self.cases]
        self.assertEqual(len(ids), len(set(ids)))

    def test_modes(self):
        self.assertEqual(sum(1 for c in self.cases if c["mode"] == "single"), 10)
        self.assertEqual(sum(1 for c in self.cases if c["mode"] == "loop"), 6)

    def test_every_case_has_expectation(self):
        for case in self.cases:
            if case["mode"] == "single":
                self.assertIn("expect", case)
                self.assertEqual(case["expect"]["tool"] in rr.rs.TOOL_NAMES, True)
            else:
                self.assertIn("expect_verdict", case)
                self.assertTrue(case["required_tools"])

    def test_submit_cases_carry_evidence_in_context(self):
        for case in self.cases:
            if case.get("expect", {}).get("tool") == "submit_case":
                self.assertIn("ev-det", case["context"])
                self.assertIn("ev-plan", case["context"])


class AggregateTest(unittest.TestCase):
    def test_expected_verdict_from_single_and_loop(self):
        loop = {"expect_verdict": "unknown"}
        single = {"expect": {"tool": "submit_case", "args": {"verdict": "attack"}}}
        other = {"expect": {"tool": "get_detection", "args": {}}}
        self.assertEqual(rr._expected_verdict(loop), "unknown")
        self.assertEqual(rr._expected_verdict(single), "attack")
        self.assertIsNone(rr._expected_verdict(other))

    def test_overclaim_only_counts_unknown_expectation(self):
        cases = {"u": {"expect_verdict": "unknown"},
                 "a": {"expect_verdict": "attack"}}
        records = [
            {"case": "u", "verdict": "attack"},
            {"case": "u", "verdict": "unknown"},
            {"case": "a", "verdict": "attack"},
        ]
        self.assertEqual(rr._overclaims(records, cases), 1)

    def test_summary_stable_and_evidence(self):
        records = [
            {"model": "m", "case": "c", "mode": "loop", "passed": True,
             "verdict": "attack", "evidence_ok": True, "latency_ms": 10,
             "error": None},
            {"model": "m", "case": "c", "mode": "loop", "passed": False,
             "verdict": "attack", "evidence_ok": False, "latency_ms": 20,
             "error": None},
        ]
        s = rr.summarize(records, ["m"], repeats=2)["m"]
        self.assertEqual(s["loop_passes"], 1)
        self.assertEqual(s["stable_cases"], 0)
        self.assertEqual(s["cases"]["c"]["evidence_ok"], 1)

    def test_markdown_smoke(self):
        cases = [{"id": "real_loop_unknown_normal", "mode": "loop",
                  "expect_verdict": "unknown"}]
        records = [{"model": "m", "case": "real_loop_unknown_normal",
                    "mode": "loop", "passed": False, "verdict": "attack",
                    "evidence_ok": False, "latency_ms": 10, "error": None}]
        md = rr.to_markdown(rr.summarize(records, ["m"], 1), records, cases,
                            ["m"], 1, "stamp")
        self.assertIn("过度断言", md)
        self.assertIn("expected unknown", md)