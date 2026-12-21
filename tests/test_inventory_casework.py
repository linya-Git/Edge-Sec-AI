"""被动发现规则命中接入 casework：Case 装配、策略门、trace 与回放单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.casework.inventory_case import INVENTORY_BACKEND, run_inventory_case
from engine.casework.trace import build_trace, replay_record
from engine.connectors.inventory import DeviceObservation
from engine.detect.inventory import (
    BASELINE_RULE_IDS,
    InventoryDetector,
    baseline_rules_fingerprint,
    build_baseline,
)


def _observation(**overrides) -> DeviceObservation:
    base = {
        "schema_version": "1.0",
        "source": "passive-tap",
        "observed_at": "2026-12-20T08:00:00Z",
        "ip": "192.0.2.20",
        "vendor": "示例医疗",
        "device_class": "输液泵",
        "protocols": [],
        "open_ports": [23],
    }
    base.update(overrides)
    return DeviceObservation.from_dict(base)


class _DenyGate:
    def __init__(self):
        self.requests = []

    def check(self, request):
        from engine.policy import PolicyDecision

        self.requests.append(request)
        return PolicyDecision(False, "测试拒绝")


class InventoryCaseTest(unittest.TestCase):
    def test_case_is_metadata_only_and_replayable(self):
        obs = _observation()
        finding = InventoryDetector().detect(obs)[0]
        case = run_inventory_case(
            obs, finding, rule_version=InventoryDetector().fingerprint)
        payload = case.payload()
        text = json.dumps(payload, ensure_ascii=False)
        self.assertEqual(payload["alert"]["source"], "inventory")
        self.assertEqual(payload["detection"]["rule"], "telnet_exposed")
        self.assertEqual(payload["adjudication"]["verdict"], "attack")
        self.assertEqual(payload["adjudication"]["backend"], INVENTORY_BACKEND)
        self.assertTrue(payload["plan"]["dry_run"])
        self.assertTrue(payload["plan"]["requires_approval"])
        self.assertEqual(payload["plan"]["level"], "L1")
        self.assertEqual(payload["contracts"]["finding"]["verification_status"],
                         "UNCONFIRMED")
        self.assertEqual(len(payload["evidence"]), 2)
        self.assertTrue(all(ev["evidence_id"].startswith("ev-")
                            for ev in payload["evidence"]))
        self.assertNotIn("open_ports", text)
        self.assertNotIn("observation_id", text)
        self.assertNotIn("protocols", text)
        self.assertEqual(case.failures, ())
        self.assertIn("UNCONFIRMED", json.dumps(payload["contracts"]))
        status, _ = replay_record(build_trace(case))
        self.assertEqual(status, "match")

    def test_case_id_stable_and_index_varies(self):
        obs = _observation()
        finding = InventoryDetector().detect(obs)[0]
        first = run_inventory_case(
            obs, finding, rule_version="fp", index=0)
        again = run_inventory_case(
            obs, finding, rule_version="fp", index=0)
        other = run_inventory_case(
            obs, finding, rule_version="fp", index=1)
        self.assertEqual(first.case_id, again.case_id)
        self.assertNotEqual(first.case_id, other.case_id)

    def test_policy_denied_drops_evidence_and_records_failure(self):
        obs = _observation()
        finding = InventoryDetector().detect(obs)[0]
        gate = _DenyGate()
        case = run_inventory_case(
            obs, finding, rule_version="fp", policy=gate)
        self.assertEqual(len(gate.requests), 1)
        self.assertEqual(gate.requests[0].asset_id, "192.0.2.20")
        self.assertEqual(gate.requests[0].side_effect, "read-only")
        self.assertEqual(case.evidence, ())
        self.assertEqual(case.failures, ("inventory_rules:policy_denied",))
        self.assertIn("工具失败", case.summary.text)
        status, _ = replay_record(build_trace(case))
        self.assertEqual(status, "match")

    def test_baseline_drift_case_uses_baseline_rule_fingerprint(self):
        baseline = build_baseline([_observation(open_ports=[80])])
        obs = _observation(open_ports=[80, 23])
        findings = InventoryDetector().detect(obs, baseline=baseline)
        drift = [f for f in findings if f.rule_id in BASELINE_RULE_IDS][0]
        case = run_inventory_case(
            obs, drift, rule_version=baseline_rules_fingerprint())
        rule_ev = case.contracts["evidence"][1]
        self.assertEqual(rule_ev["rule_version"], baseline_rules_fingerprint())
        self.assertEqual(case.detection["category"], "基线漂移")


class InventoryCaseCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_trace_and_replay_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            trace = Path(td) / "trace.jsonl"
            code, _, _ = self._run([
                "inventory", "examples/passive-devices.jsonl",
                "--trace", str(trace),
            ])
            self.assertEqual(code, 1)
            lines = trace.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 4)
            record = json.loads(lines[0])
            self.assertEqual(record["trace_version"], "case-trace/1")
            self.assertIn("contracts", record["case"])
            code, out, _ = self._run(["case", "--replay", str(trace)])
            self.assertEqual(code, 0)
            self.assertIn("回放通过", out)
            code, out, _ = self._run([
                "inventory", "--replay", str(trace), "--json",
            ])
            self.assertEqual(code, 0)
            report = json.loads(out)
            self.assertEqual(report["checked"], 4)
            self.assertEqual(report["matched"], 4)

    def test_replay_detects_tampering_and_rejects_input(self):
        with tempfile.TemporaryDirectory() as td:
            trace = Path(td) / "trace.jsonl"
            self._run(["inventory", "examples/passive-devices.jsonl",
                       "--trace", str(trace)])
            record = json.loads(trace.read_text(encoding="utf-8").splitlines()[0])
            record["case"]["plan"]["level"] = "L0"
            trace.write_text(json.dumps(record, ensure_ascii=False) + "\n",
                             encoding="utf-8")
            code, out, _ = self._run(["inventory", "--replay", str(trace)])
            self.assertEqual(code, 1)
            self.assertIn("不一致", out)
            code, _, err = self._run([
                "inventory", "examples/passive-devices.jsonl",
                "--replay", str(trace),
            ])
            self.assertEqual(code, 2)
            self.assertIn("不接受 input", err)
            code, _, err = self._run([
                "inventory", "--replay", str(Path(td) / "missing.jsonl"),
            ])
            self.assertEqual(code, 2)
            self.assertIn("trace 不可回放", err)


if __name__ == "__main__":
    unittest.main()
