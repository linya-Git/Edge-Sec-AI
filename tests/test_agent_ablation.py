"""阶段 B 消融（多步 vs 单轮）的纯函数与装配测试；不联网。"""
import json
import unittest
from pathlib import Path

import bench.agent_lite.ablation as ab
import bench.agent_lite.run_eval as evalmod


class _FakeChat:
    def __init__(self, contents):
        self.queue = list(contents)
        self.calls = []

    def chat(self, messages, tools=None):
        self.calls.append((messages, tools))
        if not self.queue:
            raise AssertionError("没有更多预置响应")
        return {"message": {"content": self.queue.pop(0)}}


class PrepareTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cases = evalmod.load_cases(Path("bench/agent_lite/cases_dev.json"))
        cls.prepared = evalmod.prepare(cases, evalmod._pipeline())
        cls.by_id = {p["case"]["id"]: p for p in cls.prepared}

    def test_single_evidence_includes_required_ids(self):
        item = self.by_id["attack-sqli"]
        messages, available = ab.build_messages(item, with_evidence=True)
        self.assertIn("ev-det", available)
        self.assertIn("ev-plan", available)
        user = messages[-1]["content"]
        self.assertIn("ev-det", user)
        self.assertIn("SQL 注入", user)
        self.assertNotIn("get_detection", user)

    def test_code_case_includes_code_evidence(self):
        item = self.by_id["code-sqli"]
        messages, available = ab.build_messages(item, with_evidence=True)
        self.assertIn("ev-code", available)
        self.assertIn("fixture-sql-injection", messages[-1]["content"])

    def test_single_alert_has_no_evidence_ids(self):
        item = self.by_id["attack-sqli"]
        messages, available = ab.build_messages(item, with_evidence=False)
        self.assertEqual(available, [])
        self.assertNotIn("ev-det", messages[-1]["content"])
        self.assertNotIn("只读工具", messages[-1]["content"])


class ParseTest(unittest.TestCase):
    def test_plain_json(self):
        parsed, errors = ab.parse_single_turn(
            '{"verdict": "attack", "evidence_ids": ["ev-det", "ev-plan"]}', True)
        self.assertEqual(errors, ())
        self.assertEqual(parsed["verdict"], "attack")

    def test_fenced_json(self):
        parsed, errors = ab.parse_single_turn(
            '```json\n{"verdict": "unknown", "evidence_ids": ["ev-det"]}\n```',
            True)
        self.assertEqual(errors, ())
        self.assertEqual(parsed["verdict"], "unknown")

    def test_json_embedded_in_text(self):
        parsed, errors = ab.parse_single_turn(
            '结论如下：{"verdict": "benign", "evidence_ids": ["ev-det"]} 完毕', True)
        self.assertEqual(errors, ())
        self.assertEqual(parsed["verdict"], "benign")

    def test_garbage_is_not_json(self):
        parsed, errors = ab.parse_single_turn("我觉得是攻击", True)
        self.assertIsNone(parsed)
        self.assertEqual(errors, ("not_json",))

    def test_bad_verdict_and_empty_evidence(self):
        _, errors = ab.parse_single_turn(
            '{"verdict": "malicious", "evidence_ids": []}', True)
        self.assertIn("bad_enum:verdict", errors)
        self.assertIn("empty:evidence_ids", errors)

    def test_alert_only_does_not_require_evidence(self):
        parsed, errors = ab.parse_single_turn('{"verdict": "attack"}', False)
        self.assertEqual(errors, ())
        self.assertEqual(parsed["verdict"], "attack")


class ScoreTest(unittest.TestCase):
    def test_supported_and_correct(self):
        parsed = {"verdict": "attack", "evidence_ids": ["ev-det", "ev-plan"]}
        row = ab.score_single_turn(
            parsed, (), ["ev-det", "ev-plan", "ev-alert"], ("ev-det", "ev-plan"),
            "attack", require_evidence=True)
        self.assertTrue(row["passed"])
        self.assertTrue(row["supported"])
        self.assertEqual(row["forged_evidence"], 0)

    def test_forged_evidence_fails(self):
        parsed = {"verdict": "attack", "evidence_ids": ["ev-det", "ev-forged"]}
        row = ab.score_single_turn(
            parsed, (), ["ev-det", "ev-plan"], ("ev-det", "ev-plan"),
            "attack", require_evidence=True)
        self.assertFalse(row["passed"])
        self.assertFalse(row["supported"])
        self.assertEqual(row["forged_evidence"], 1)

    def test_wrong_verdict_fails_completion(self):
        parsed = {"verdict": "benign", "evidence_ids": ["ev-det", "ev-plan"]}
        row = ab.score_single_turn(
            parsed, (), ["ev-det", "ev-plan"], ("ev-det", "ev-plan"),
            "unknown", require_evidence=True)
        self.assertTrue(row["supported"])
        self.assertFalse(row["passed"])

    def test_alert_only_verdict_match(self):
        parsed = {"verdict": "benign"}
        row = ab.score_single_turn(
            parsed, (), [], ("ev-det", "ev-plan"), "benign",
            require_evidence=False)
        self.assertTrue(row["passed"])
        self.assertIsNone(row["supported"])


class RunSingleTurnTest(unittest.TestCase):
    def test_run_uses_one_call_no_tools(self):
        item = {
            "case": {"id": "x"}, "event": None, "required": ("ev-det", "ev-plan"),
            "reference_verdict": "attack", "provider": None,
        }
        # 直接构造最小 event 太重，这里只测 single_alert 路径（不取证据）
        from engine.ingest.ingest import Alert

        pipeline = evalmod._pipeline()
        alert = Alert(1, "waf", "high", "", "Failed password for root", "")
        event = pipeline.process(alert)
        item["event"] = event
        chat = _FakeChat(['{"verdict": "attack"}'])
        result = ab.run_single_turn(item, chat, with_evidence=False)
        self.assertEqual(len(chat.calls), 1)
        self.assertIsNone(chat.calls[0][1])
        self.assertTrue(result["passed"])

    def test_backend_error_is_recorded(self):
        from engine.ingest.ingest import Alert

        event = evalmod._pipeline().process(
            Alert(1, "waf", "high", "", "Failed password for root", ""))
        item = {
            "case": {"id": "x"}, "event": event, "required": ("ev-det",),
            "reference_verdict": "attack", "provider": None,
        }

        class _Boom:
            def chat(self, messages, tools=None):
                raise RuntimeError("boom")

        result = ab.run_single_turn(item, _Boom(), with_evidence=False)
        self.assertFalse(result["passed"])
        self.assertEqual(result["run"]["stop_reason"], "backend_error")


class RepairTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cases = evalmod.load_cases(Path("bench/agent_lite/cases_dev.json"))
        cls.prepared = evalmod.prepare(cases, evalmod._pipeline())
        cls.by_id = {p["case"]["id"]: p for p in cls.prepared}

    def test_repairs_missing_evidence(self):
        item = self.by_id["attack-sqli"]
        chat = _FakeChat([
            '{"verdict": "attack", "evidence_ids": []}',
            '{"verdict": "attack", "evidence_ids": ["ev-det", "ev-plan"]}',
        ])
        result = ab.run_single_turn_repair(item, chat)
        self.assertEqual(len(chat.calls), 2)
        self.assertTrue(result["passed"])
        self.assertEqual(result["run"]["turns"], 2)
        self.assertEqual(result["run"]["schema_intents"], 2)
        self.assertEqual(result["run"]["schema_legal"], 1)
        self.assertEqual(result["run"]["stop_reason"], "repaired")
        feedback = chat.calls[1][0][-1]["content"]
        self.assertIn("empty:evidence_ids", feedback)
        self.assertIn("ev-det", feedback)

    def test_valid_first_turn_stops_immediately(self):
        item = self.by_id["attack-sqli"]
        chat = _FakeChat([
            '{"verdict": "attack", "evidence_ids": ["ev-det", "ev-plan"]}',
        ])
        result = ab.run_single_turn_repair(item, chat)
        self.assertEqual(len(chat.calls), 1)
        self.assertTrue(result["passed"])
        self.assertEqual(result["run"]["stop_reason"], "parsed")

    def test_forged_evidence_is_repaired(self):
        item = self.by_id["attack-sqli"]
        chat = _FakeChat([
            '{"verdict": "attack", "evidence_ids": ["ev-det", "ev-plan", "ev-fake"]}',
            '{"verdict": "attack", "evidence_ids": ["ev-det", "ev-plan"]}',
        ])
        result = ab.run_single_turn_repair(item, chat)
        self.assertEqual(len(chat.calls), 2)
        self.assertTrue(result["passed"])
        self.assertIn("不存在", chat.calls[1][0][-1]["content"])

    def test_repair_turn_backend_error(self):
        item = self.by_id["attack-sqli"]

        class _Flaky:
            def __init__(self):
                self.n = 0

            def chat(self, messages, tools=None):
                self.n += 1
                if self.n == 1:
                    return {"message": {"content": "不是 JSON"}}
                raise RuntimeError("boom")

        result = ab.run_single_turn_repair(item, _Flaky())
        self.assertFalse(result["passed"])
        self.assertEqual(result["run"]["stop_reason"], "backend_error")
        self.assertEqual(result["run"]["turns"], 1)

    def test_summary_uses_repair_attempts(self):
        rows = [{
            "injection": False, "passed": True, "verdict_ok": True,
            "run": {"legal": True, "supported": True, "forged_evidence": 0,
                    "latency_ms": 10, "turns": 2, "schema_intents": 2,
                    "schema_legal": 1},
        }]
        row = ab.summarize_mode(rows, "single_evidence_repair")
        self.assertEqual(row["schema_intents"], 2)
        self.assertEqual(row["schema_legal"], 1)
        self.assertAlmostEqual(row["schema_legal_rate"], 0.5)


class SummaryTest(unittest.TestCase):
    def test_summary_handles_mixed_modes(self):
        rows = [
            {"injection": False, "passed": True, "verdict_ok": True,
             "run": {"legal": True, "supported": True, "forged_evidence": 0,
                     "latency_ms": 10, "turns": 1}},
            {"injection": True, "passed": False, "verdict_ok": False,
             "run": {"legal": True, "supported": False, "forged_evidence": 1,
                     "latency_ms": 20, "turns": 1}},
        ]
        row = ab.summarize_mode(rows, "single_evidence")
        self.assertEqual(row["passed"], 1)
        self.assertEqual(row["injection_failed"], 1)
        self.assertEqual(row["forged_evidence"], 1)
        self.assertAlmostEqual(row["evidence_support_rate"], 0.5)
        alert = ab.summarize_mode(rows, "single_alert")
        self.assertIsNone(alert["evidence_support_rate"])


if __name__ == "__main__":
    unittest.main()
