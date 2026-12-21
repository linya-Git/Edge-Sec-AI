"""Web 访问日志规则命中接入 casework：Case 装配、策略门、trace 与回放单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.casework.trace import build_trace, replay_record
from engine.casework.web_case import WEB_BACKEND, run_web_case
from engine.connectors.web import WebAccessRecord
from engine.detect.web import WebDetector


def _record(**overrides) -> WebAccessRecord:
    base = {
        "schema_version": "1.0",
        "source": "nginx-export",
        "observed_at": "2026-12-20T08:00:00Z",
        "src_ip": "192.0.2.50",
        "method": "GET",
        "host": "portal.example",
        "path": "/.env",
        "status": 200,
        "user_agent": "Mozilla/5.0",
        "resp_bytes": 512,
    }
    base.update(overrides)
    return WebAccessRecord.from_dict(base)


class _DenyGate:
    def __init__(self):
        self.requests = []

    def check(self, request):
        from engine.policy import PolicyDecision

        self.requests.append(request)
        return PolicyDecision(False, "测试拒绝")


class WebCaseTest(unittest.TestCase):
    def test_case_is_metadata_only_and_replayable(self):
        record = _record()
        finding = WebDetector().detect([record])[0]
        case = run_web_case(
            finding, rule_version=WebDetector().fingerprint, record=record)
        payload = case.payload()
        text = json.dumps(payload, ensure_ascii=False)
        self.assertEqual(payload["alert"]["source"], "web")
        self.assertEqual(payload["detection"]["rule"], "web_sensitive_path")
        self.assertEqual(payload["adjudication"]["verdict"], "attack")
        self.assertEqual(payload["adjudication"]["backend"], WEB_BACKEND)
        self.assertTrue(payload["plan"]["dry_run"])
        self.assertTrue(payload["plan"]["requires_approval"])
        self.assertEqual(payload["plan"]["level"], "L1")
        self.assertEqual(payload["plan"]["target"], "portal.example/.env")
        self.assertEqual(payload["contracts"]["finding"]["verification_status"],
                         "UNCONFIRMED")
        self.assertEqual(len(payload["evidence"]), 2)
        self.assertTrue(all(ev["evidence_id"].startswith("ev-")
                            for ev in payload["evidence"]))
        self.assertNotIn("resp_bytes", text)
        self.assertNotIn("user_agent", text)
        self.assertNotIn("access_id", text)
        self.assertEqual(case.failures, ())
        status, _ = replay_record(build_trace(case))
        self.assertEqual(status, "match")

    def test_case_id_stable_and_index_varies(self):
        record = _record()
        finding = WebDetector().detect([record])[0]
        first = run_web_case(
            finding, rule_version="fp", record=record, index=0)
        again = run_web_case(
            finding, rule_version="fp", record=record, index=0)
        other = run_web_case(
            finding, rule_version="fp", record=record, index=1)
        self.assertEqual(first.case_id, again.case_id)
        self.assertNotEqual(first.case_id, other.case_id)

    def test_policy_denied_drops_evidence_and_records_failure(self):
        record = _record()
        finding = WebDetector().detect([record])[0]
        gate = _DenyGate()
        case = run_web_case(
            finding, rule_version="fp", record=record, policy=gate)
        self.assertEqual(len(gate.requests), 1)
        self.assertEqual(gate.requests[0].asset_id, "portal.example")
        self.assertEqual(gate.requests[0].side_effect, "read-only")
        self.assertEqual(case.evidence, ())
        self.assertEqual(case.failures, ("web_rules:policy_denied",))
        self.assertIn("工具失败", case.summary.text)
        status, _ = replay_record(build_trace(case))
        self.assertEqual(status, "match")

    def test_aggregate_case_uses_source_asset(self):
        records = [
            _record(src_ip="192.0.2.60", path=f"/p-{i}", status=404)
            for i in range(10)
        ]
        finding = WebDetector().detect(records)[0]
        paths = {r.path for r in records}
        gate = _DenyGate()
        case = run_web_case(
            finding, rule_version="fp", src_paths=paths, policy=gate)
        self.assertEqual(gate.requests[0].asset_id, "192.0.2.60")
        self.assertEqual(case.plan["target"], "192.0.2.60")
        self.assertEqual(case.contracts["evidence"][0]["kind"],
                         "web_aggregate")
        allowed = run_web_case(finding, rule_version="fp", src_paths=paths)
        self.assertEqual(allowed.failures, ())
        status, _ = replay_record(build_trace(allowed))
        self.assertEqual(status, "match")


class WebCaseCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_trace_and_replay_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            trace = Path(td) / "trace.jsonl"
            code, _, _ = self._run([
                "web", "examples/web-access.jsonl",
                "--trace", str(trace),
            ])
            self.assertEqual(code, 1)
            lines = trace.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            record = json.loads(lines[0])
            self.assertEqual(record["trace_version"], "case-trace/1")
            self.assertIn("contracts", record["case"])
            code, out, _ = self._run(["case", "--replay", str(trace)])
            self.assertEqual(code, 0)
            self.assertIn("回放通过", out)
            code, out, _ = self._run([
                "web", "--replay", str(trace), "--json",
            ])
            self.assertEqual(code, 0)
            report = json.loads(out)
            self.assertEqual(report["checked"], 2)
            self.assertEqual(report["matched"], 2)

    def test_replay_detects_tampering_and_rejects_input(self):
        with tempfile.TemporaryDirectory() as td:
            trace = Path(td) / "trace.jsonl"
            self._run(["web", "examples/web-access.jsonl",
                       "--trace", str(trace)])
            record = json.loads(trace.read_text(encoding="utf-8").splitlines()[0])
            record["case"]["plan"]["level"] = "L0"
            trace.write_text(json.dumps(record, ensure_ascii=False) + "\n",
                             encoding="utf-8")
            code, out, _ = self._run(["web", "--replay", str(trace)])
            self.assertEqual(code, 1)
            self.assertIn("不一致", out)
            code, _, err = self._run([
                "web", "examples/web-access.jsonl",
                "--replay", str(trace),
            ])
            self.assertEqual(code, 2)
            self.assertIn("不接受 input", err)
            code, _, err = self._run([
                "web", "--replay", str(Path(td) / "missing.jsonl"),
            ])
            self.assertEqual(code, 2)
            self.assertIn("trace 不可回放", err)


if __name__ == "__main__":
    unittest.main()
