"""阶段 A 案件工作流单测：工具边界、case 装配、模板摘要、trace 回放、CLI。"""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from engine.adjudicate.adjudicator import Adjudication, RuleFirstAdjudicator
from engine.casework import (
    ToolBox,
    TraceError,
    canonical_digest,
    replay,
    run_case,
    validate_tool_call,
    write_traces,
)
from engine.casework.summary import Summary
from engine.casework.trace import TRACE_VERSION, build_trace, read_trace
from engine.config import load
from engine.detect.detector import Detector
from engine.ingest.ingest import Alert
from engine.main import main
from engine.pipeline import Pipeline

ATTACK = "Failed password for root from 10.0.0.1 port 54321"
UNKNOWN = "GET /api/health HTTP/1.1 200 OK"


class _Backend:
    name = "fake"

    def __init__(self, verdict="attack", latency_ms=3):
        self.verdict = verdict
        self.latency_ms = latency_ms

    def adjudicate(self, alert):
        return Adjudication(
            self.verdict, "medium", "", "模型研判", self.name, self.latency_ms
        )


def _alert(message, index=1):
    return Alert(index, "auth", "high", "2026-12-07T10:00:00Z", message, message)


def _event(message=ATTACK, verdict="attack", index=1):
    detector = Detector()
    adjudicator = RuleFirstAdjudicator(detector, _Backend(verdict))
    return Pipeline(
        detector=detector, adjudicator=adjudicator, config=load({})
    ).process(_alert(message, index))


def _box(**kwargs):
    return ToolBox(_alert(kwargs.pop("message", ATTACK)),
                   kwargs.pop("detection", None),
                   kwargs.pop("plan", {"action": "none"}), **kwargs)


class _Provider:
    def __init__(self, items=None, exc=None):
        self.items = items or []
        self.exc = exc

    def query(self, path_contains, line):
        if self.exc:
            raise self.exc
        return self.items


class ToolValidationTest(unittest.TestCase):
    def test_unknown_tool_rejected(self):
        result = _box().call("run_shell", {})
        self.assertFalse(result.ok)
        self.assertIn("unknown_tool:run_shell", result.details)

    def test_arguments_not_object(self):
        result = _box().call("get_detection", ["oops"])
        self.assertFalse(result.ok)
        self.assertIn("arguments_not_object", result.details)

    def test_extra_argument_rejected(self):
        errors = validate_tool_call("get_detection", {"force": True})
        self.assertIn("extra_arg:force", errors)

    def test_missing_required_rejected(self):
        errors = validate_tool_call("get_asset", {})
        self.assertIn("missing_arg:target", errors)

    def test_absolute_path_rejected(self):
        errors = validate_tool_call("get_code_findings", {"path_contains": "/etc/passwd"})
        self.assertIn("absolute_path:path_contains", errors)

    def test_home_path_rejected(self):
        errors = validate_tool_call("get_code_findings", {"path_contains": "~/x.py"})
        self.assertIn("absolute_path:path_contains", errors)

    def test_path_traversal_rejected(self):
        for bad in ("a/../b", "./x", "a//b", "a/"):
            errors = validate_tool_call("get_code_findings", {"path_contains": bad})
            self.assertIn("path_traversal:path_contains", errors, bad)

    def test_backslash_and_drive_rejected(self):
        self.assertIn(
            "backslash:path_contains",
            validate_tool_call("get_code_findings", {"path_contains": "a\\b.py"}),
        )
        self.assertIn(
            "drive_or_scheme:path_contains",
            validate_tool_call("get_code_findings", {"path_contains": "C:/x.py"}),
        )

    def test_nul_and_empty_rejected(self):
        self.assertIn(
            "nul:path_contains",
            validate_tool_call("get_code_findings", {"path_contains": "a\x00b"}),
        )
        self.assertIn(
            "empty:path_contains",
            validate_tool_call("get_code_findings", {"path_contains": "  "}),
        )

    def test_long_path_rejected(self):
        errors = validate_tool_call("get_code_findings", {"path_contains": "a" * 241})
        self.assertIn("too_long:path_contains", errors)

    def test_line_range_rejected(self):
        for line in (0, 1_000_001):
            errors = validate_tool_call(
                "get_code_findings", {"path_contains": "a.py", "line": line}
            )
            self.assertIn("out_of_range:line", errors)

    def test_bool_line_rejected(self):
        errors = validate_tool_call(
            "get_code_findings", {"path_contains": "a.py", "line": True}
        )
        self.assertIn("bad_type:line", errors)

    def test_related_limit_range(self):
        self.assertIn(
            "out_of_range:limit",
            validate_tool_call("get_related_alerts", {"limit": 0}),
        )
        self.assertEqual(
            validate_tool_call("get_related_alerts", {"limit": 50}), ()
        )

    def test_asset_target_empty(self):
        self.assertIn(
            "bad_value:target",
            validate_tool_call("get_asset", {"target": " "}),
        )


class ToolResultTest(unittest.TestCase):
    def test_alert_context_redacts_quoted_value(self):
        result = _box(message='password="hunter2" login failed').call("get_alert_context")
        self.assertTrue(result.ok)
        self.assertEqual(result.evidence_id, "ev-alert")
        self.assertNotIn("hunter2", json.dumps(result.data, ensure_ascii=False))

    def test_alert_context_clips(self):
        result = _box(message="a " * 400).call("get_alert_context")
        preview = result.data["message_preview"]
        self.assertLessEqual(len(preview), 401)
        self.assertTrue(preview.endswith("…"))

    def test_detection_miss_is_not_benign(self):
        result = _box().call("get_detection")
        self.assertTrue(result.ok)
        self.assertFalse(result.data["hit"])
        self.assertIn("不能据此判正常", result.summary)

    def test_plan_preview_is_dry_run(self):
        result = _box(plan={"action": "block_ip", "label": "封 IP",
                            "level": "L1", "target": "1.2.3.4"}).call(
            "get_plan_preview"
        )
        self.assertTrue(result.data["dry_run"])
        self.assertEqual(result.evidence_id, "ev-plan")

    def test_related_alerts_unavailable(self):
        result = _box().call("get_related_alerts", {"limit": 5})
        self.assertTrue(result.ok)
        self.assertTrue(result.unavailable)
        self.assertEqual(result.evidence_id, "ev-related")

    def test_asset_unavailable(self):
        result = _box().call("get_asset", {"target": "web-01"})
        self.assertTrue(result.unavailable)

    def test_code_without_backend_unavailable(self):
        result = _box().call("get_code_findings", {"path_contains": "a.py"})
        self.assertTrue(result.ok)
        self.assertTrue(result.unavailable)
        self.assertIn("不能据此判安全", result.summary)

    def test_code_findings_capped_and_sanitized(self):
        items = [{"rule_id": f"r{i}", "line": i, "end_line": i + 1,
                  "vuln_type": "sqli", "severity": "high", "snippet": "secret"}
                 for i in range(1, 13)]
        items.append("not-a-dict")
        result = _box(code_provider=_Provider(items)).call(
            "get_code_findings", {"path_contains": "vuln.py"}
        )
        findings = result.data["findings"]
        self.assertEqual(len(findings), 8)
        self.assertNotIn("snippet", findings[0])

    def test_code_provider_failure_is_explicit(self):
        result = _box(code_provider=_Provider(exc=RuntimeError("boom"))).call(
            "get_code_findings", {"path_contains": "vuln.py"}
        )
        self.assertFalse(result.ok)
        self.assertEqual(result.error, "tool_failed:RuntimeError")


class CaseTest(unittest.TestCase):
    def test_core_evidence_collected(self):
        case = run_case(_event())
        self.assertEqual(
            [item.evidence_id for item in case.evidence],
            ["ev-alert", "ev-det", "ev-plan"],
        )
        self.assertEqual([call.name for call in case.tool_calls],
                         ["get_alert_context", "get_detection", "get_plan_preview"])
        self.assertEqual(case.failures, ())

    def test_case_id_is_deterministic(self):
        one = run_case(_event())
        two = run_case(_event())
        self.assertEqual(one.case_id, two.case_id)
        other = run_case(_event(message="nmap -sS 5.6.7.8"))
        self.assertNotEqual(one.case_id, other.case_id)

    def test_summary_cites_all_evidence(self):
        case = run_case(_event())
        for item in case.evidence:
            self.assertIn(item.evidence_id, case.summary.text)
        self.assertIn("模板生成，未调用模型", case.summary.text)
        self.assertIn("干跑，不执行", case.summary.text)

    def test_unknown_summary_asks_for_review(self):
        case = run_case(_event(message=UNKNOWN, verdict="unknown"))
        self.assertEqual(case.adjudication["verdict"], "unknown")
        self.assertIn("unknown", case.summary.text)
        self.assertIn("转人工复核", case.summary.text)
        self.assertIn("无动作", case.summary.text)

    def test_payload_keeps_no_full_message(self):
        case = run_case(_event(message='password="hunter2" login failed'))
        blob = json.dumps(case.to_dict(), ensure_ascii=False)
        self.assertNotIn("hunter2", blob)
        self.assertIn("message_sha256", case.payload()["alert"])

    def test_payload_includes_contract_bundle(self):
        event = _event()
        case = run_case(event)
        contracts = case.payload()["contracts"]
        self.assertEqual(contracts, event.contracts().to_dict())
        self.assertEqual(contracts["finding"]["verification_status"], "UNCONFIRMED")
        self.assertEqual(len(contracts["evidence"]), 3)
        self.assertTrue(contracts["plan"]["dry_run"])
        benign = run_case(_event(message=UNKNOWN, verdict="unknown"))
        self.assertIsNone(benign.payload()["contracts"]["finding"])
        self.assertIsNone(benign.payload()["contracts"]["plan"])

    def test_tool_failure_recorded_and_noted(self):
        with mock.patch.object(ToolBox, "_alert_context",
                               side_effect=RuntimeError("boom")):
            case = run_case(_event())
        self.assertTrue(case.failures)
        self.assertIn("get_alert_context:tool_failed:RuntimeError", case.failures)
        self.assertIn("工具失败", case.summary.text)
        self.assertNotIn("ev-alert", [item.evidence_id for item in case.evidence])

    def test_model_summary_optional(self):
        class _Good:
            name = "fake-summary"

            def summarize_case(self, case):
                return "模型摘要"

        case = run_case(_event(), summary_backend=_Good())
        self.assertEqual(case.summary.text, "模型摘要")
        self.assertEqual(case.summary.generated_by, "fake-summary")
        self.assertFalse(case.summary.fallback)

    def test_model_summary_failure_falls_back(self):
        class _Bad:
            name = "bad"

            def summarize_case(self, case):
                raise RuntimeError("down")

        case = run_case(_event(), summary_backend=_Bad())
        self.assertEqual(case.summary.generated_by, "template")
        self.assertTrue(case.summary.fallback)
        self.assertIn("已回退模板：RuntimeError", case.summary.text)

    def test_default_summary_does_not_need_model(self):
        case = run_case(_event())
        self.assertIsInstance(case.summary, Summary)
        self.assertEqual(case.summary.generated_by, "template")


class _DenyFirstGate:
    def __init__(self):
        self.requests = []

    def check(self, request):
        from engine.policy import PolicyDecision

        allowed = bool(self.requests)
        self.requests.append(request)
        return PolicyDecision(allowed, "测试拒绝" if not allowed else "允许")


class CasePolicyGateTest(unittest.TestCase):
    def test_policy_denied_tool_is_not_executed(self):
        gate = _DenyFirstGate()
        case = run_case(_event(), policy=gate, asset_id="asset-case")
        self.assertEqual(len(gate.requests), 3)
        self.assertEqual(gate.requests[0].asset_id, "asset-case")
        self.assertEqual(gate.requests[0].side_effect, "read-only")
        self.assertEqual(gate.requests[0].tier, "read-only")
        self.assertEqual(case.tool_calls[0].error, "policy_denied")
        self.assertFalse(case.tool_calls[0].ok)
        self.assertNotIn("ev-alert", [item.evidence_id for item in case.evidence])
        self.assertIn("get_alert_context:policy_denied", case.failures)
        self.assertEqual(len(case.evidence), 2)
        self.assertIn("工具失败", case.summary.text)

    def test_default_asset_is_alert_source(self):
        gate = _DenyFirstGate()
        run_case(_event(), policy=gate)
        self.assertEqual(gate.requests[0].asset_id, "auth")


class TraceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def _write(self, *cases):
        path = self.dir / "trace.jsonl"
        write_traces(path, cases)
        return path

    def test_write_read_and_no_temp_left(self):
        path = self._write(run_case(_event()))
        records = read_trace(path)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["trace_version"], TRACE_VERSION)
        self.assertEqual(list(self.dir.glob("*.tmp")), [])
        self.assertNotIn("hunter", path.read_text(encoding="utf-8"))

    def test_replay_matches(self):
        report = replay(self._write(run_case(_event()), run_case(_event(message=UNKNOWN))))
        self.assertTrue(report.ok)
        self.assertEqual((report.checked, report.matched), (2, 2))
        self.assertEqual(report.skipped, ())

    def test_trace_includes_contracts_and_replays(self):
        case = run_case(_event())
        path = self._write(case)
        record = read_trace(path)[0]
        self.assertEqual(record["case"]["contracts"], case.payload()["contracts"])
        self.assertTrue(replay(path).ok)

    def test_replay_detects_contract_tamper(self):
        path = self._write(run_case(_event()))
        record = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
        record["case"]["contracts"]["finding"]["severity"] = "high"
        path.write_text(json.dumps(record, ensure_ascii=False) + "\n",
                        encoding="utf-8")
        report = replay(path)
        self.assertFalse(report.ok)
        self.assertIn("载荷摘要", report.mismatches[0])

    def _tamper_case(self, mutate):
        path = self._write(run_case(_event()))
        record = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
        mutate(record["case"])
        record["case_digest"] = canonical_digest(record["case"])
        path.write_text(json.dumps(record, ensure_ascii=False) + "\n",
                        encoding="utf-8")
        return replay(path)

    def test_replay_detects_contract_verdict_mismatch(self):
        report = self._tamper_case(
            lambda case: case["contracts"]["verdict"].__setitem__("verdict", "benign")
        )
        self.assertFalse(report.ok)
        self.assertIn("契约结论", report.mismatches[0])

    def test_replay_detects_finding_with_unknown_evidence(self):
        report = self._tamper_case(
            lambda case: case["contracts"]["finding"].__setitem__(
                "evidence", ["ev-unknown"]
            )
        )
        self.assertFalse(report.ok)
        self.assertIn("Finding 引用了不存在的契约证据", report.mismatches[0])

    def test_replay_detects_plan_not_dry_run(self):
        report = self._tamper_case(
            lambda case: case["contracts"]["plan"].__setitem__("dry_run", False)
        )
        self.assertFalse(report.ok)
        self.assertIn("干跑", report.mismatches[0])

    def test_replay_detects_plan_finding_mismatch(self):
        report = self._tamper_case(
            lambda case: case["contracts"]["plan"].__setitem__(
                "finding_id", "finding-0000000000000000"
            )
        )
        self.assertFalse(report.ok)
        self.assertIn("Plan 未挂在对应 Finding 上", report.mismatches[0])

    def test_replay_detects_summary_tamper(self):
        path = self._write(run_case(_event()))
        record = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
        record["summary"]["text"] += "\n伪造结论"
        path.write_text(json.dumps(record, ensure_ascii=False) + "\n",
                        encoding="utf-8")
        report = replay(path)
        self.assertFalse(report.ok)
        self.assertIn("摘要", report.mismatches[0])

    def test_replay_detects_evidence_tamper(self):
        path = self._write(run_case(_event()))
        record = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
        record["case"]["evidence"][0]["summary"] = "改过的证据"
        path.write_text(json.dumps(record, ensure_ascii=False) + "\n",
                        encoding="utf-8")
        report = replay(path)
        self.assertFalse(report.ok)
        self.assertIn("摘要不符", report.mismatches[0])

    def test_replay_detects_case_id_tamper(self):
        path = self._write(run_case(_event()))
        record = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
        record["case"]["case_id"] = "case-ffffffffffffffff"
        record["case_digest"] = canonical_digest(record["case"])
        path.write_text(json.dumps(record, ensure_ascii=False) + "\n",
                        encoding="utf-8")
        report = replay(path)
        self.assertIn("case_id", report.mismatches[0])

    def test_replay_detects_forged_evidence_id(self):
        path = self._write(run_case(_event()))
        record = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
        record["case"]["evidence"][0]["evidence_id"] = "forged"
        record["case_digest"] = canonical_digest(record["case"])
        path.write_text(json.dumps(record, ensure_ascii=False) + "\n",
                        encoding="utf-8")
        report = replay(path)
        self.assertIn("证据 ID", report.mismatches[0])

    def test_replay_detects_empty_evidence(self):
        path = self._write(run_case(_event()))
        record = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
        record["case"]["evidence"] = []
        record["case"]["failures"] = []
        record["case_digest"] = canonical_digest(record["case"])
        path.write_text(json.dumps(record, ensure_ascii=False) + "\n",
                        encoding="utf-8")
        report = replay(path)
        self.assertIn("无证据", report.mismatches[0])

    def test_model_summary_is_skipped_not_passed(self):
        class _Good:
            name = "fake-summary"

            def summarize_case(self, case):
                return "模型摘要"

        path = self._write(run_case(_event(), summary_backend=_Good()))
        report = replay(path)
        self.assertTrue(report.ok)
        self.assertEqual(report.matched, 0)
        self.assertEqual(len(report.skipped), 1)

    def test_bad_json_rejected(self):
        path = self.dir / "bad.jsonl"
        path.write_text("{not json}\n", encoding="utf-8")
        with self.assertRaises(TraceError):
            replay(path)

    def test_bad_version_rejected(self):
        path = self._write(run_case(_event()))
        record = json.loads(path.read_text(encoding="utf-8"))
        record["trace_version"] = "case-trace/0"
        path.write_text(json.dumps(record, ensure_ascii=False) + "\n",
                        encoding="utf-8")
        with self.assertRaises(TraceError):
            replay(path)

    def test_empty_file_rejected(self):
        path = self.dir / "empty.jsonl"
        path.write_text("", encoding="utf-8")
        with self.assertRaises(TraceError):
            replay(path)


class CaseCliTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        env = mock.patch.dict(os.environ, {"AUDIT_LOG_DIR": str(self.dir / "audit")})
        env.start()
        self.addCleanup(env.stop)

    def _run(self, argv, stdin=""):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(stdin)), \
                redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def _input(self, text=ATTACK):
        path = self.dir / "alerts.txt"
        path.write_text(text + "\n", encoding="utf-8")
        return path

    def test_case_run_and_trace_replay(self):
        path = self._input()
        trace = self.dir / "out.jsonl"
        code, out, _ = self._run(["case", str(path), "--trace", str(trace)])
        self.assertEqual(code, 1)
        self.assertIn("案件 case-", out)
        self.assertIn("证据：", out)
        self.assertNotIn("hunter", out)
        self.assertTrue(trace.is_file())
        code, out, _ = self._run(["case", "--replay", str(trace)])
        self.assertEqual(code, 0)
        self.assertIn("回放通过", out)

    def test_case_cli_audits_policy_checks_metadata_only(self):
        code, _, _ = self._run(["case", str(self._input())])
        self.assertEqual(code, 1)
        files = list((self.dir / "audit").glob("audit-*.jsonl"))
        self.assertEqual(len(files), 1)
        text = files[0].read_text(encoding="utf-8")
        rows = [json.loads(line) for line in text.splitlines()]
        policy_rows = [row for row in rows if row["event"] == "policy_check"]
        self.assertEqual(len(policy_rows), 3)
        self.assertEqual(policy_rows[0]["outcome"], "allowed")
        self.assertEqual(policy_rows[0]["tier"], "read-only")
        self.assertEqual(policy_rows[0]["target"], "unknown")
        self.assertNotIn("Failed password", text)

    def test_default_backend_is_cpu(self):
        import engine.main as main_module

        real = main_module.build_backend
        seen = []

        def spy(**kwargs):
            seen.append(kwargs["backend"])
            return real(**kwargs)

        with mock.patch("engine.main.build_backend", side_effect=spy):
            code, out, _ = self._run(["case", str(self._input(UNKNOWN))])
        self.assertEqual(seen, ["cpu"])
        self.assertEqual(code, 0)
        self.assertIn("转人工复核", out)

    def test_json_output(self):
        code, out, _ = self._run(["case", str(self._input()), "--json"])
        self.assertEqual(code, 1)
        case = json.loads(out.strip())
        self.assertTrue(case["case_id"].startswith("case-"))
        self.assertEqual(case["adjudication"]["verdict"], "attack")
        self.assertEqual(case["summary"]["generated_by"], "template")

    def test_replay_rejects_input(self):
        code, _, err = self._run(["case", "x", "--replay", "y"])
        self.assertEqual(code, 2)
        self.assertIn("不接受 input", err)

    def test_missing_input_usage(self):
        code, _, err = self._run(["case"])
        self.assertEqual(code, 2)
        self.assertIn("需要指定告警文件", err)

    def test_replay_mismatch_exit_code(self):
        path = self._input()
        trace = self.dir / "out.jsonl"
        self._run(["case", str(path), "--trace", str(trace)])
        record = json.loads(trace.read_text(encoding="utf-8").splitlines()[0])
        record["summary"]["text"] = "被改"
        trace.write_text(json.dumps(record, ensure_ascii=False) + "\n",
                         encoding="utf-8")
        code, out, _ = self._run(["case", "--replay", str(trace)])
        self.assertEqual(code, 1)
        self.assertIn("不一致", out)

    def test_missing_trace_file_usage(self):
        code, _, err = self._run(["case", "--replay", str(self.dir / "nope.jsonl")])
        self.assertEqual(code, 2)
        self.assertIn("不可回放", err)


if __name__ == "__main__":
    unittest.main()