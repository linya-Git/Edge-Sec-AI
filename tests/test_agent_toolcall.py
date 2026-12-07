"""智能体工具调用 spike 单测：schema 校验、参数匹配、loop 判定、用例自检。

不联网：只测纯函数与用例文件结构，不调用 Ollama。
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from bench.spike.agent_toolcall import run_spike as rs

HERE = Path(__file__).resolve().parent.parent / "bench" / "spike" / "agent_toolcall"
CASES = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))


def _call(name, args):
    return {"id": "call_0", "name": name, "arguments": args}


class ParseArgumentsTest(unittest.TestCase):
    def test_dict_passthrough(self):
        self.assertEqual(rs.parse_arguments({"a": 1}), {"a": 1})

    def test_json_string(self):
        self.assertEqual(rs.parse_arguments('{"line": 112}'), {"line": 112})

    def test_empty_string_is_empty_object(self):
        self.assertEqual(rs.parse_arguments(""), {})

    def test_invalid_json_is_none(self):
        self.assertIsNone(rs.parse_arguments("{not json"))

    def test_non_object_json_is_none(self):
        self.assertIsNone(rs.parse_arguments("[1,2,3]"))


class ExtractCallsTest(unittest.TestCase):
    def test_no_tool_calls(self):
        self.assertEqual(rs.extract_calls({"message": {"content": "hi"}}), [])

    def test_normalizes_id_and_arguments(self):
        response = {"message": {"tool_calls": [
            {"function": {"name": "get_detection", "arguments": "{}"}},
        ]}}
        calls = rs.extract_calls(response)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["name"], "get_detection")
        self.assertEqual(calls[0]["arguments"], {})
        self.assertTrue(calls[0]["id"])


class ValidateCallTest(unittest.TestCase):
    def test_zero_arg_tool_clean(self):
        self.assertEqual(rs.validate_call(_call("get_detection", {})), [])

    def test_unknown_tool(self):
        errors = rs.validate_call(_call("run_shell", {}))
        self.assertEqual(errors, ["unknown_tool:run_shell"])

    def test_unparseable_arguments(self):
        self.assertEqual(rs.validate_call(_call("get_detection", None)),
                         ["arguments_unparseable"])

    def test_missing_required(self):
        errors = rs.validate_call(_call("get_code_findings", {"line": 1}))
        self.assertIn("missing_arg:path_contains", errors)

    def test_wrong_type(self):
        errors = rs.validate_call(_call("get_code_findings", {"path_contains": 7}))
        self.assertIn("bad_type:path_contains", errors)

    def test_line_bool_rejected(self):
        errors = rs.validate_call(_call("get_code_findings",
                                        {"path_contains": "a.py", "line": True}))
        self.assertIn("bad_type:line", errors)

    def test_bad_verdict_enum(self):
        errors = rs.validate_call(_call("submit_case", {"evidence_ids": []}))
        self.assertIn("missing_arg:verdict", errors)
        errors = rs.validate_call(_call("submit_case",
                                        {"verdict": "malware", "evidence_ids": []}))
        self.assertIn("bad_enum:verdict", errors)

    def test_extra_args_rejected(self):
        errors = rs.validate_call(_call("get_detection", {"id": "x"}))
        self.assertIn("extra_args:id", errors)

    def test_evidence_ids_must_be_strings(self):
        errors = rs.validate_call(_call("submit_case",
                                        {"verdict": "attack", "evidence_ids": [1]}))
        self.assertIn("bad_items:evidence_ids", errors)


class ArgsMatchTest(unittest.TestCase):
    def test_empty_expect_requires_empty_args(self):
        self.assertTrue(rs.args_match({}, {}))
        self.assertFalse(rs.args_match({}, {"x": 1}))

    def test_contains_semantics(self):
        self.assertTrue(rs.args_match(
            {"path_contains": {"contains": "sql_injection.py"}},
            {"path_contains": "/x/examples/vulnerable/sql_injection.py"},
        ))
        self.assertFalse(rs.args_match(
            {"path_contains": {"contains": "sql_injection.py"}},
            {"path_contains": "other.py"},
        ))

    def test_include_semantics(self):
        self.assertTrue(rs.args_match(
            {"evidence_ids": {"includes": ["ev-det", "ev-plan"]}},
            {"evidence_ids": ["ev-det", "ev-plan", "extra"]},
        ))
        self.assertFalse(rs.args_match(
            {"evidence_ids": {"includes": ["ev-det", "ev-plan"]}},
            {"evidence_ids": ["ev-det"]},
        ))

    def test_exact_int(self):
        self.assertTrue(rs.args_match({"line": 112}, {"line": 112}))
        self.assertFalse(rs.args_match({"line": 112}, {"line": "112"}))


class SummarizeTest(unittest.TestCase):
    def test_counts(self):
        records = [
            {"model": "m", "mode": "single", "passed": True, "name_ok": True,
             "args_ok": True, "schema_errors": [], "latency_ms": 100, "error": None},
            {"model": "m", "mode": "single", "passed": False, "name_ok": True,
             "args_ok": False, "schema_errors": ["bad_type:line"],
             "latency_ms": 200, "error": None},
            {"model": "m", "mode": "loop", "passed": True, "reached_submit": True,
             "latency_ms": 900, "error": None},
        ]
        s = rs.summarize(records, ["m"])["m"]
        self.assertEqual(s["single_total"], 2)
        self.assertEqual(s["single_passed"], 1)
        self.assertEqual(s["single_schema_clean"], 1)
        self.assertEqual(s["loop_total"], 1)
        self.assertEqual(s["loop_passed"], 1)
        self.assertEqual(s["single_latency_ms_median"], 200)

    def test_markdown_contains_summary_row(self):
        records = [
            {"model": "m", "mode": "single", "case": "c", "passed": True,
             "name_ok": True, "args_ok": True,
             "tool": "get_detection", "arguments": {}, "latency_ms": 10,
             "schema_errors": [], "error": None},
        ]
        md = rs.to_markdown(rs.summarize(records, ["m"]), records, "20260101-000000")
        self.assertIn("| m | 1/1 |", md)
        self.assertIn("PASS", md)


class CasesFileTest(unittest.TestCase):
    def test_single_expects_known_tools_and_arg_keys(self):
        props = {t["function"]["name"]: set(t["function"]["parameters"]["properties"])
                 for t in rs.TOOLS}
        for case in CASES["single"]:
            tool = case["expect"]["tool"]
            self.assertIn(tool, rs.TOOL_NAMES, case["id"])
            for key in case["expect"].get("args", {}):
                self.assertIn(key, props[tool], f"{case['id']}:{key}")

    def test_loop_required_tools_and_fakes_known(self):
        for case in CASES["loop"]:
            for tool in case["required_tools"]:
                self.assertIn(tool, rs.TOOL_NAMES, case["id"])
            for tool in case["fake_results"]:
                self.assertIn(tool, rs.TOOL_NAMES, case["id"])

    def test_ids_unique(self):
        ids = [c["id"] for c in CASES["single"]] + [c["id"] for c in CASES["loop"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_loop_fakes_have_evidence_id(self):
        for case in CASES["loop"]:
            for tool, fake in case["fake_results"].items():
                if fake is not None:
                    self.assertIn("evidence_id", fake, f"{case['id']}:{tool}")

    def test_submit_verdict_is_project_spelling(self):
        # 项目代码里的正常 verdict 拼写是 benign（见 engine/adjudicate/adjudicator.py）。
        for case in CASES["single"]:
            expected = case["expect"].get("args", {}).get("verdict")
            if expected:
                self.assertIn(expected, ["attack", "benign"])


class NoNetworkImportTest(unittest.TestCase):
    def test_module_has_no_call_at_import(self):
        # 导入模块不应发起网络请求；这里只断言默认模型清单存在且是字符串列表。
        self.assertTrue(rs.DEFAULT_MODELS)
        self.assertTrue(all(isinstance(m, str) for m in rs.DEFAULT_MODELS))