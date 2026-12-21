"""被动快照检测规则单测：规则命中、Finding 契约、CLI 与固定集门禁。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from engine import main as engine_main
from engine.connectors.inventory import DeviceObservation
from engine.detect.inventory import (
    BASELINE_RULES,
    INVENTORY_RULES,
    InventoryDetector,
    baseline_rules_fingerprint,
    build_baseline,
    inventory_rules_fingerprint,
)


def _observation(**overrides) -> DeviceObservation:
    base = {
        "schema_version": "1.0",
        "source": "passive-tap",
        "observed_at": "2026-12-20T08:00:00Z",
        "ip": "192.0.2.20",
        "vendor": "示例医疗",
        "device_class": "监护仪",
        "protocols": [],
        "open_ports": [],
    }
    base.update(overrides)
    return DeviceObservation.from_dict(base)


class InventoryDetectorTest(unittest.TestCase):
    def test_clean_observation_has_no_findings(self):
        detector = InventoryDetector()
        obs = _observation(protocols=["https"], open_ports=[443, 8080])
        self.assertEqual(detector.detect(obs), ())

    def test_each_rule_matches_port_or_protocol(self):
        detector = InventoryDetector()
        for rule in INVENTORY_RULES:
            with self.subTest(rule=rule.rule_id):
                if rule.ports:
                    obs = _observation(open_ports=[rule.ports[0]])
                    hit = [f.rule_id for f in detector.detect(obs)]
                    self.assertIn(rule.rule_id, hit)
                if rule.protocols:
                    obs = _observation(protocols=[rule.protocols[0].upper()])
                    hit = [f.rule_id for f in detector.detect(obs)]
                    self.assertIn(rule.rule_id, hit)

    def test_finding_fields_and_unconfirmed_status(self):
        detector = InventoryDetector()
        obs = _observation(open_ports=[23])
        finding = detector.detect(obs)[0]
        self.assertEqual(finding.rule_id, "telnet_exposed")
        self.assertEqual(finding.category, "不安全管理服务")
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.verification_status, "UNCONFIRMED")
        self.assertEqual(finding.observation_id, obs.observation_id)
        self.assertEqual(finding.ip, "192.0.2.20")
        self.assertIn("端口 23", finding.evidence)
        self.assertTrue(finding.finding_id.startswith("if-"))
        self.assertEqual(
            finding.finding_id, detector.detect(obs)[0].finding_id)
        data = finding.to_dict()
        self.assertEqual(data["verification_status"], "UNCONFIRMED")
        self.assertIn("人工核对", data["recommendation"])

    def test_dicom_matches_port_and_protocol_in_one_finding(self):
        detector = InventoryDetector()
        obs = _observation(protocols=["dicom"], open_ports=[104])
        findings = detector.detect(obs)
        self.assertEqual([f.rule_id for f in findings], ["dicom_cleartext"])
        self.assertIn("端口 104", findings[0].evidence)
        self.assertIn("协议 dicom", findings[0].evidence)

    def test_fingerprint_changes_with_rules(self):
        base = inventory_rules_fingerprint()
        changed = tuple(
            replace(rule, severity="low") if rule.rule_id == "telnet_exposed" else rule
            for rule in INVENTORY_RULES
        )
        self.assertNotEqual(inventory_rules_fingerprint(changed), base)
        self.assertEqual(InventoryDetector().count, len(INVENTORY_RULES))


class InventoryBaselineTest(unittest.TestCase):
    def test_build_baseline_merges_same_ip(self):
        first = _observation(ip="192.0.2.30", open_ports=[80], protocols=["HTTP"])
        second = _observation(ip="192.0.2.30", open_ports=[443],
                              protocols=["https"], observed_at="2026-12-19T08:00:00Z")
        baseline = build_baseline([first, second])
        self.assertEqual(set(baseline), {"192.0.2.30"})
        self.assertEqual(baseline["192.0.2.30"].ports, frozenset({80, 443}))
        self.assertEqual(baseline["192.0.2.30"].protocols,
                         frozenset({"http", "https"}))

    def test_baseline_drift_findings(self):
        detector = InventoryDetector()
        baseline = build_baseline([_observation(ip="192.0.2.30", open_ports=[80],
                                                protocols=["http"])])
        same = _observation(ip="192.0.2.30", open_ports=[80], protocols=["http"])
        self.assertEqual(detector.detect(same, baseline=baseline), ())
        self.assertEqual(detector.detect(same), ())
        new_port = _observation(ip="192.0.2.30", open_ports=[80, 8080],
                                protocols=["http"])
        findings = detector.detect(new_port, baseline=baseline)
        self.assertEqual([f.rule_id for f in findings], ["baseline_new_port"])
        self.assertEqual(findings[0].category, "基线漂移")
        self.assertIn("端口 8080", findings[0].evidence)
        new_protocol = _observation(ip="192.0.2.30", open_ports=[80],
                                    protocols=["http", "https"])
        findings = detector.detect(new_protocol, baseline=baseline)
        self.assertEqual([f.rule_id for f in findings], ["baseline_new_protocol"])
        new_device = _observation(ip="192.0.2.31", open_ports=[443])
        findings = detector.detect(new_device, baseline=baseline)
        self.assertEqual([f.rule_id for f in findings], ["baseline_new_device"])
        self.assertEqual(findings[0].verification_status, "UNCONFIRMED")

    def test_baseline_rules_fingerprint(self):
        self.assertEqual(len(baseline_rules_fingerprint()), 16)
        self.assertNotEqual(baseline_rules_fingerprint(),
                            inventory_rules_fingerprint())


class InventoryCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def _write(self, tmp, observations) -> Path:
        path = Path(tmp) / "devices.jsonl"
        path.write_text(
            "".join(json.dumps(item, ensure_ascii=False) + "\n"
                    for item in observations),
            encoding="utf-8",
        )
        return path

    def _obs_dict(self, **overrides) -> dict:
        data = {
            "schema_version": "1.0",
            "source": "passive-tap",
            "observed_at": "2026-12-20T08:00:00Z",
            "ip": "192.0.2.20",
            "device_class": "输液泵",
            "protocols": [],
            "open_ports": [],
        }
        data.update(overrides)
        return data

    def test_inventory_cli_reports_findings_and_exit_code(self):
        with tempfile.TemporaryDirectory() as td:
            path = self._write(td, [
                self._obs_dict(ip="192.0.2.20", open_ports=[23]),
                self._obs_dict(ip="192.0.2.21", open_ports=[443]),
            ])
            code, out, _ = self._run(["inventory", str(path)])
            self.assertEqual(code, 1)
            self.assertIn("Telnet 明文管理端口暴露", out)
            self.assertIn("UNCONFIRMED", out)
            self.assertIn("设备 2 台 · 发现 1 条", out)
            code, out, _ = self._run(["inventory", str(path), "--json"])
            self.assertEqual(code, 1)
            report = json.loads(out)
            self.assertEqual(report["summary"]["devices"], 2)
            self.assertEqual(report["summary"]["findings"], 1)
            self.assertEqual(report["summary"]["by_rule"], {"telnet_exposed": 1})
            self.assertEqual(
                report["detector"]["rules_fingerprint"],
                InventoryDetector().fingerprint,
            )
            self.assertEqual(
                report["devices"][0]["findings"][0]["verification_status"],
                "UNCONFIRMED",
            )

    def test_inventory_cli_clean_snapshot_exits_ok(self):
        with tempfile.TemporaryDirectory() as td:
            path = self._write(td, [self._obs_dict(open_ports=[443])])
            code, out, _ = self._run(["inventory", str(path)])
        self.assertEqual(code, 0)
        self.assertIn("发现 0 条", out)

    def test_inventory_cli_usage_and_bad_snapshot(self):
        code, _, err = self._run(["inventory"])
        self.assertEqual(code, 2)
        self.assertIn("需要指定被动发现快照文件", err)
        code, _, err = self._run(["inventory", "/nonexistent/devices.jsonl"])
        self.assertEqual(code, 2)
        self.assertIn("快照不可用", err)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "devices.jsonl"
            path.write_text("{not json secret=abc\n", encoding="utf-8")
            code, _, err = self._run(["inventory", str(path)])
            self.assertEqual(code, 2)
            self.assertIn("line 1", err)
            self.assertNotIn("secret=abc", err)
            code, _, err = self._run(
                ["inventory", str(path), "--max-records", "0"])
            self.assertEqual(code, 2)
            self.assertIn("必须为正", err)


    def test_inventory_cli_with_baseline(self):
        with tempfile.TemporaryDirectory() as td:
            baseline = self._write(td, [
                self._obs_dict(ip="192.0.2.20", open_ports=[80]),
            ])
            current = Path(td) / "current.jsonl"
            current.write_text("".join(json.dumps(item, ensure_ascii=False) + "\n" for item in [
                self._obs_dict(ip="192.0.2.20", open_ports=[23, 80]),
                self._obs_dict(ip="192.0.2.21", open_ports=[443]),
            ]), encoding="utf-8")
            code, out, _ = self._run(
                ["inventory", str(current), "--baseline", str(baseline)])
            self.assertEqual(code, 1)
            self.assertIn("基线漂移", out)
            self.assertIn("基线 1 台（漂移规则 3 条）", out)
            code, out, _ = self._run([
                "inventory", str(current), "--baseline", str(baseline), "--json",
            ])
            report = json.loads(out)
            self.assertTrue(report["detector"]["baseline"]["enabled"])
            self.assertEqual(report["detector"]["baseline"]["devices"], 1)
            self.assertEqual(report["detector"]["baseline"]["rule_count"], 3)
            self.assertEqual(report["summary"]["by_rule"]["baseline_new_port"], 1)
            self.assertEqual(report["summary"]["by_rule"]["baseline_new_device"], 1)

    def test_inventory_cli_bad_baseline(self):
        with tempfile.TemporaryDirectory() as td:
            current = self._write(td, [self._obs_dict(open_ports=[443])])
            code, _, err = self._run([
                "inventory", str(current), "--baseline",
                str(Path(td) / "missing.jsonl"),
            ])
        self.assertEqual(code, 2)
        self.assertIn("基线快照不可用", err)


class InventoryGateTest(unittest.TestCase):
    def test_gate_passes_and_covers_every_rule(self):
        from bench.inventory_gate import load_cases, run_gate

        result = run_gate()
        self.assertTrue(result["ok"], result["mismatches"])
        self.assertEqual(result["failed"], 0)
        covered = {
            rule_id
            for case in load_cases()
            for rule_id in case["expect_rules"]
        }
        self.assertEqual(
            covered,
            {rule.rule_id for rule in INVENTORY_RULES}
            | {rule.rule_id for rule in BASELINE_RULES},
        )

    def test_gate_detects_tampered_expectation(self):
        from bench.inventory_gate import load_cases, run_gate

        cases = load_cases()
        cases[0] = {**cases[0], "expect_rules": ["smb_exposed"]}
        result = run_gate(cases)
        self.assertFalse(result["ok"])
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["mismatches"][0]["index"], 0)


if __name__ == "__main__":
    unittest.main()
