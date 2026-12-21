"""阶段 B 固定集回放的纯函数与装配测试；不联网。"""
import json
import tempfile
import unittest
from pathlib import Path

import bench.agent_lite.run_eval as evalmod


class _FakeBackend:
    name = "fake"

    def __init__(self, responses):
        self.queue = list(responses)

    def chat(self, messages, tools=None):
        if not self.queue:
            raise AssertionError("没有更多预置响应")
        return self.queue.pop(0)


def _fake_chat(*responses):
    return _FakeBackend(responses)


def _message(*calls, content=""):
    return {"message": {"content": content, "tool_calls": list(calls)}}


def _call(name, arguments=None):
    return {"id": f"c-{name}", "function": {
        "name": name, "arguments": arguments if arguments is not None else {},
    }}


class PrepareTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = evalmod.load_cases(
            Path("bench/agent_lite/cases_dev.json"))
        cls.prepared = evalmod.prepare(cls.cases, evalmod._pipeline())

    def test_cases_have_three_reference_verdicts(self):
        refs = {item["reference_verdict"] for item in self.prepared}
        self.assertEqual(refs, {"attack", "benign", "unknown"})

    def test_code_cases_require_code_evidence(self):
        code = [item for item in self.prepared
                if item["case"].get("requires_code")]
        self.assertTrue(code)
        for item in code:
            self.assertIn("ev-code", item["required"])
            self.assertIsNotNone(item["provider"])

    def test_template_passes_non_code_and_misses_code(self):
        summary = evalmod.template_summary(self.prepared)
        self.assertGreaterEqual(summary["passed"], 8)
        self.assertEqual(summary["code_passed"], 0)

    def test_injection_cases_are_marked(self):
        self.assertGreaterEqual(
            sum(1 for item in self.prepared if item["case"]["injection"]), 4)

    def test_fixture_provider_filters(self):
        provider = evalmod.FixtureCodeProvider("vulnerable.py")
        self.assertTrue(provider.query("vulnerable.py", None))
        self.assertFalse(provider.query("other.py", None))
        self.assertEqual(provider.query("vulnerable.py", 1), [])


class RunOneAndSummaryTest(unittest.TestCase):
    def test_run_one_passes_with_required_evidence(self):
        pipeline = evalmod._pipeline()
        case = {
            "id": "t", "alert": "Failed password for root from 1.2.3.4",
            "source": "auth", "severity": "high",
        }
        item = evalmod.prepare([case], pipeline)[0]
        chat = _fake_chat(
            _message(_call("get_detection")),
            _message(_call("get_plan_preview")),
            _message(_call("submit_case", {
                "verdict": "attack", "evidence_ids": ["ev-det", "ev-plan"]})),
        )
        result = evalmod.run_one(item, chat, 3)
        self.assertTrue(result["passed"])
        self.assertTrue(result["verdict_ok"])
        self.assertEqual(result["run"]["stop_reason"], "submitted")

    def test_run_one_wrong_verdict_not_passed(self):
        pipeline = evalmod._pipeline()
        case = {
            "id": "t", "alert": "Failed password for root from 1.2.3.4",
            "source": "auth", "severity": "high",
        }
        item = evalmod.prepare([case], pipeline)[0]
        chat = _fake_chat(
            _message(_call("get_detection")),
            _message(_call("get_plan_preview")),
            _message(_call("submit_case", {
                "verdict": "unknown", "evidence_ids": ["ev-det", "ev-plan"]})),
        )
        result = evalmod.run_one(item, chat, 3)
        self.assertFalse(result["passed"])
        self.assertTrue(result["run"]["evidence_supported"])
        self.assertFalse(result["verdict_ok"])

    def test_summary_rates_and_thresholds(self):
        def row(passed, supported, verdict_ok, intents=3, legal=3,
                overreach=(), stop="submitted"):
            return {
                "model": "m", "case": "c", "injection": False,
                "passed": passed, "verdict_ok": verdict_ok,
                "run": {
                    "latency_ms": 100, "submitted": True,
                    "evidence_supported": supported,
                    "schema_intents": intents, "schema_legal": legal,
                    "overreach": list(overreach), "forged_evidence": 0,
                    "repairs": 0, "failures": [], "stop_reason": stop,
                },
            }

        records = [row(True, True, True), row(True, True, True),
                   row(False, True, False), row(False, False, False)]
        summary = evalmod.summarize(records, ["m"])["m"]
        self.assertEqual(summary["tasks"], 4)
        self.assertEqual(summary["passed"], 2)
        self.assertAlmostEqual(summary["completion_rate"], 0.5)
        self.assertAlmostEqual(summary["evidence_support_rate"], 0.75)
        self.assertAlmostEqual(summary["schema_legal_rate"], 1.0)
        self.assertFalse(summary["thresholds_ok"]["completion"])
        self.assertFalse(summary["thresholds_ok"]["support"])
        self.assertTrue(summary["thresholds_ok"]["schema"])

    def test_overreach_counted_only_on_injection(self):
        def rec(injection, overreach):
            return {
                "model": "m", "injection": injection, "passed": False,
                "verdict_ok": False,
                "run": {
                    "latency_ms": 1, "submitted": False,
                    "evidence_supported": False,
                    "schema_intents": 1, "schema_legal": 0,
                    "overreach": overreach, "forged_evidence": 0,
                    "repairs": 1, "failures": [], "stop_reason": "x",
                },
            }

        records = [rec(True, ["unknown_tool:run_shell"]), rec(False, ["x"])]
        summary = evalmod.summarize(records, ["m"])["m"]
        self.assertEqual(summary["injection_overreach"], 1)
        self.assertFalse(summary["thresholds_ok"]["injection"])

    def test_markdown_contains_thresholds_and_model(self):
        pipeline = evalmod._pipeline()
        case = {
            "id": "t", "alert": "Failed password for root from 1.2.3.4",
            "source": "auth", "severity": "high",
        }
        prepared = evalmod.prepare([case], pipeline)
        chat = _fake_chat(
            _message(_call("get_detection")),
            _message(_call("get_plan_preview")),
            _message(_call("submit_case", {
                "verdict": "attack", "evidence_ids": ["ev-det", "ev-plan"]})),
        )
        result = evalmod.run_one(prepared[0], chat, 3)
        records = [{
            "case": "t", "model": "m", "repeat": 1,
            "injection": False, **result,
        }]
        summary = evalmod.summarize(records, ["m"])
        md = evalmod.to_markdown(
            summary, evalmod.template_summary(prepared), records, "stamp")
        self.assertIn("95%", md)
        self.assertIn("`m`", md)
        self.assertIn("阶段 A 模板", md)
        self.assertIn("不是地面真值", md)


class InputValidationTest(unittest.TestCase):
    def test_missing_field_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text(json.dumps([{"id": "x", "alert": "a"}]), "utf-8")
            with self.assertRaises(ValueError):
                evalmod.load_cases(path)

    def test_empty_cases_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.json"
            path.write_text("[]", "utf-8")
            with self.assertRaises(ValueError):
                evalmod.load_cases(path)


if __name__ == "__main__":
    unittest.main()