"""网络流规则命中接入 casework：Case 装配、策略门、trace 与回放单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.casework.flow_case import FLOW_BACKEND, run_flow_case
from engine.casework.trace import build_trace, replay_record
from engine.connectors.flows import FlowRecord
from engine.detect.flows import FlowDetector


def _flow(**overrides) -> FlowRecord:
    base = {
        "schema_version": "1.0",
        "source": "mirror-port",
        "observed_at": "2026-12-20T08:00:00Z",
        "src_ip": "192.0.2.30",
        "src_port": 51514,
        "dst_ip": "192.0.2.10",
        "dst_port": 23,
        "protocol": "tcp",
        "bytes": 4200,
        "packets": 18,
        "duration_ms": 320,
    }
    base.update(overrides)
    return FlowRecord.from_dict(base)


class _DenyGate:
    def __init__(self):
        self.requests = []

    def check(self, request):
        from engine.policy import PolicyDecision

        self.requests.append(request)
        return PolicyDecision(False, "测试拒绝")


class FlowCaseTest(unittest.TestCase):
    def test_case_is_metadata_only_and_replayable(self):
        flow = _flow()
        finding = FlowDetector().detect([flow])[0]
        case = run_flow_case(
            finding, rule_version=FlowDetector().fingerprint, flow=flow)
        payload = case.payload()
        text = json.dumps(payload, ensure_ascii=False)
        self.assertEqual(payload["alert"]["source"], "flow")
        self.assertEqual(payload["detection"]["rule"], "telnet_flow")
        self.assertEqual(payload["adjudication"]["verdict"], "attack")
        self.assertEqual(payload["adjudication"]["backend"], FLOW_BACKEND)
        self.assertTrue(payload["plan"]["dry_run"])
        self.assertEqual(payload["plan"]["target"], "192.0.2.10")
        self.assertEqual(payload["contracts"]["finding"]["verification_status"],
                         "UNCONFIRMED")
        self.assertEqual(len(payload["evidence"]), 2)
        self.assertNotIn("open_ports", text)
        self.assertNotIn("src_port", text)
        self.assertEqual(case.failures, ())
        status, _ = replay_record(build_trace(case))
        self.assertEqual(status, "match")

    def test_aggregate_case_uses_source_asset_and_replays(self):
        flows = [_flow(dst_port=8080 + i, src_port=50000 + i,
                       dst_ip=f"192.0.2.{50 + i}") for i in range(8)]
        finding = FlowDetector().detect(flows)[0]
        self.assertEqual(finding.rule_id, "port_scan_suspect")
        case = run_flow_case(
            finding, rule_version=FlowDetector().fingerprint, flow=None,
            src_ports={flow.dst_port for flow in flows})
        payload = case.payload()
        self.assertEqual(payload["contracts"]["asset"]["name"], "192.0.2.30")
        self.assertEqual(payload["contracts"]["evidence"][0]["kind"],
                         "flow_aggregate")
        self.assertEqual(payload["plan"]["target"], "192.0.2.30")
        status, _ = replay_record(build_trace(case))
        self.assertEqual(status, "match")

    def test_case_id_stable_and_index_varies(self):
        flow = _flow()
        finding = FlowDetector().detect([flow])[0]
        first = run_flow_case(finding, rule_version="fp", flow=flow, index=0)
        again = run_flow_case(finding, rule_version="fp", flow=flow, index=0)
        other = run_flow_case(finding, rule_version="fp", flow=flow, index=1)
        self.assertEqual(first.case_id, again.case_id)
        self.assertNotEqual(first.case_id, other.case_id)

    def test_policy_denied_drops_evidence_and_records_failure(self):
        flow = _flow()
        finding = FlowDetector().detect([flow])[0]
        gate = _DenyGate()
        case = run_flow_case(
            finding, rule_version="fp", flow=flow, policy=gate)
        self.assertEqual(len(gate.requests), 1)
        self.assertEqual(gate.requests[0].asset_id, "192.0.2.10")
        self.assertEqual(gate.requests[0].side_effect, "read-only")
        self.assertEqual(case.evidence, ())
        self.assertEqual(case.failures, ("flow_rules:policy_denied",))
        self.assertIn("工具失败", case.summary.text)
        status, _ = replay_record(build_trace(case))
        self.assertEqual(status, "match")


class FlowCaseCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_trace_and_replay_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            trace = Path(td) / "trace.jsonl"
            code, _, _ = self._run([
                "flow", "examples/network-flows.jsonl", "--trace", str(trace),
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
                "flow", "--replay", str(trace), "--json",
            ])
            self.assertEqual(code, 0)
            report = json.loads(out)
            self.assertEqual(report["checked"], 2)
            self.assertEqual(report["matched"], 2)

    def test_replay_detects_tampering_and_rejects_input(self):
        with tempfile.TemporaryDirectory() as td:
            trace = Path(td) / "trace.jsonl"
            self._run(["flow", "examples/network-flows.jsonl",
                       "--trace", str(trace)])
            record = json.loads(trace.read_text(encoding="utf-8").splitlines()[0])
            record["case"]["plan"]["level"] = "L0"
            trace.write_text(json.dumps(record, ensure_ascii=False) + "\n",
                             encoding="utf-8")
            code, out, _ = self._run(["flow", "--replay", str(trace)])
            self.assertEqual(code, 1)
            self.assertIn("不一致", out)
            code, _, err = self._run([
                "flow", "examples/network-flows.jsonl", "--replay", str(trace),
            ])
            self.assertEqual(code, 2)
            self.assertIn("不接受 input", err)
            code, _, err = self._run([
                "flow", "--replay", str(Path(td) / "missing.jsonl"),
            ])
            self.assertEqual(code, 2)
            self.assertIn("trace 不可回放", err)


if __name__ == "__main__":
    unittest.main()
