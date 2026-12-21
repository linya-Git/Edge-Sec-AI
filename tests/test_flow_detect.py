"""网络流检测规则单测：规则命中、Finding 契约、CLI 与固定集门禁。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from engine import main as engine_main
from engine.connectors.flows import FlowRecord
from engine.detect.flows import FLOW_RULES, FlowDetector, flow_rules_fingerprint


def _flow(**overrides) -> FlowRecord:
    base = {
        "schema_version": "1.0",
        "source": "mirror-port",
        "observed_at": "2026-12-20T08:00:00Z",
        "src_ip": "192.0.2.30",
        "src_port": 51514,
        "dst_ip": "192.0.2.10",
        "dst_port": 443,
        "protocol": "tcp",
        "bytes": 4200,
        "packets": 18,
        "duration_ms": 320,
    }
    base.update(overrides)
    return FlowRecord.from_dict(base)


class FlowDetectorTest(unittest.TestCase):
    def test_clean_flow_has_no_findings(self):
        self.assertEqual(FlowDetector().detect([_flow()]), ())

    def test_each_rule_matches(self):
        detector = FlowDetector()
        for rule in FLOW_RULES:
            with self.subTest(rule=rule.rule_id):
                if rule.threshold:
                    flows = [
                        _flow(dst_port=8080 + i, src_port=50000 + i,
                              dst_ip=f"192.0.2.{50 + i}")
                        for i in range(rule.threshold)
                    ]
                    hits = [f.rule_id for f in detector.detect(flows)]
                    self.assertIn(rule.rule_id, hits)
                elif rule.ports and rule.min_bytes:
                    hits = [f.rule_id for f in detector.detect(
                        [_flow(dst_port=rule.ports[0], bytes=rule.min_bytes)])]
                    self.assertIn(rule.rule_id, hits)
                elif rule.ports:
                    hits = [f.rule_id for f in detector.detect(
                        [_flow(dst_port=rule.ports[0])])]
                    self.assertIn(rule.rule_id, hits)
                else:
                    hits = [f.rule_id for f in detector.detect(
                        [_flow(bytes=rule.min_bytes)])]
                    self.assertIn(rule.rule_id, hits)

    def test_dns_rule_needs_both_port_and_bytes(self):
        detector = FlowDetector()
        small = _flow(dst_port=53, protocol="udp", bytes=120)
        large_other = _flow(dst_port=443, bytes=6000)
        self.assertEqual(detector.detect([small]), ())
        self.assertEqual(detector.detect([large_other]), ())
        hits = detector.detect([_flow(dst_port=53, protocol="udp", bytes=6000)])
        self.assertEqual([f.rule_id for f in hits], ["dns_large_payload"])
        self.assertIn("字节数 6000", hits[0].evidence)

    def test_port_scan_threshold_boundary(self):
        detector = FlowDetector()
        under = [_flow(dst_port=8080 + i) for i in range(7)]
        at = [_flow(dst_port=8080 + i) for i in range(8)]
        self.assertEqual(detector.detect(under), ())
        findings = detector.detect(at)
        self.assertEqual([f.rule_id for f in findings], ["port_scan_suspect"])
        self.assertEqual(findings[0].flow_id, "")
        self.assertIn("8 个不同目的端口", findings[0].evidence)

    def test_finding_fields_and_unconfirmed(self):
        detector = FlowDetector()
        finding = detector.detect([_flow(dst_port=23)])[0]
        self.assertEqual(finding.rule_id, "telnet_flow")
        self.assertEqual(finding.category, "明文管理服务")
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.verification_status, "UNCONFIRMED")
        self.assertTrue(finding.finding_id.startswith("ff-"))
        self.assertEqual(finding.finding_id,
                         detector.detect([_flow(dst_port=23)])[0].finding_id)
        data = finding.to_dict()
        self.assertEqual(data["verification_status"], "UNCONFIRMED")
        self.assertIn("人工核对", data["recommendation"])

    def test_fingerprint_changes_with_rules(self):
        base = flow_rules_fingerprint()
        changed = tuple(
            replace(rule, severity="low") if rule.rule_id == "telnet_flow" else rule
            for rule in FLOW_RULES
        )
        self.assertNotEqual(flow_rules_fingerprint(changed), base)
        self.assertEqual(FlowDetector().count, len(FLOW_RULES))


class FlowCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_flow_cli_reports_findings_and_exit_code(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "flows.jsonl"
            raw = _flow(dst_port=23).to_dict()
            clean = _flow(dst_port=443).to_dict()
            path.write_text(json.dumps(raw) + "\n" + json.dumps(clean) + "\n",
                            encoding="utf-8")
            code, out, _ = self._run(["flow", str(path)])
            self.assertEqual(code, 1)
            self.assertIn("Telnet 明文管理流量", out)
            self.assertIn("UNCONFIRMED", out)
            self.assertIn("流 2 条 · 发现 1 条", out)
            code, out, _ = self._run(["flow", str(path), "--json"])
            self.assertEqual(code, 1)
            report = json.loads(out)
            self.assertEqual(report["summary"]["flows"], 2)
            self.assertEqual(report["summary"]["findings"], 1)
            self.assertEqual(report["summary"]["by_rule"], {"telnet_flow": 1})
            self.assertEqual(report["detector"]["rules_fingerprint"],
                             FlowDetector().fingerprint)

    def test_flow_cli_clean_snapshot_exits_ok(self):
        code, out, _ = self._run(["flow", "examples/network-flows.jsonl"])
        self.assertEqual(code, 1)
        self.assertIn("发现 2 条", out)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "flows.jsonl"
            path.write_text(json.dumps(_flow().to_dict()) + "\n",
                            encoding="utf-8")
            code, out, _ = self._run(["flow", str(path)])
        self.assertEqual(code, 0)
        self.assertIn("发现 0 条", out)

    def test_flow_cli_usage_and_bad_snapshot(self):
        code, _, err = self._run(["flow"])
        self.assertEqual(code, 2)
        self.assertIn("需要指定网络流快照文件", err)
        code, _, err = self._run(["flow", "/nonexistent/flows.jsonl"])
        self.assertEqual(code, 2)
        self.assertIn("快照不可用", err)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "flows.jsonl"
            path.write_text("{not json secret=abc\n", encoding="utf-8")
            code, _, err = self._run(["flow", str(path)])
            self.assertEqual(code, 2)
            self.assertIn("line 1", err)
            self.assertNotIn("secret=abc", err)
            code, _, err = self._run(
                ["flow", str(path), "--max-records", "0"])
            self.assertEqual(code, 2)
            self.assertIn("必须为正", err)


class FlowGateTest(unittest.TestCase):
    def test_gate_passes_and_covers_every_rule(self):
        from bench.flow_gate import load_cases, run_gate

        result = run_gate()
        self.assertTrue(result["ok"], result["mismatches"])
        self.assertEqual(result["failed"], 0)
        covered = {
            rule_id
            for case in load_cases()
            for rule_id in case["expect_rules"]
        }
        self.assertEqual(covered, {rule.rule_id for rule in FLOW_RULES})

    def test_gate_detects_tampered_expectation(self):
        from bench.flow_gate import load_cases, run_gate

        cases = load_cases()
        cases[0] = {**cases[0], "expect_rules": ["smb_flow"]}
        result = run_gate(cases)
        self.assertFalse(result["ok"])
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["mismatches"][0]["index"], 0)


if __name__ == "__main__":
    unittest.main()
