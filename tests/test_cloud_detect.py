"""云配置检测规则单测：规则命中、Finding 契约、CLI 与固定集门禁。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from engine import main as engine_main
from engine.connectors.cloud import CloudResource
from engine.detect.cloud import (
    CLOUD_RULES,
    CloudDetector,
    cloud_rules_fingerprint,
)


def _resource(**overrides) -> CloudResource:
    base = {
        "schema_version": "1.0",
        "source": "cloud-export",
        "observed_at": "2026-12-20T08:00:00Z",
        "provider": "generic",
        "account_id": "acct-demo",
        "resource_id": "vm-1",
        "resource_type": "instance",
        "region": "cn-demo-1",
        "name": "示例资源",
        "public": False,
        "encryption": "kms",
        "open_ports": [443],
    }
    base.update(overrides)
    return CloudResource.from_dict(base)


class CloudDetectorTest(unittest.TestCase):
    def test_clean_resource_has_no_findings(self):
        self.assertEqual(CloudDetector().detect([_resource()]), ())

    def test_each_rule_matches(self):
        detector = CloudDetector()
        for rule in CLOUD_RULES:
            with self.subTest(rule=rule.rule_id):
                overrides: dict = {}
                if rule.resource_types:
                    overrides["resource_type"] = rule.resource_types[0]
                if rule.require_public:
                    overrides["public"] = True
                if rule.require_encryption:
                    overrides["encryption"] = rule.require_encryption
                if rule.ports:
                    overrides["open_ports"] = [rule.ports[0]]
                hits = [f.rule_id for f in detector.detect(
                    [_resource(**overrides)])]
                self.assertIn(rule.rule_id, hits)

    def test_public_requires_public_true(self):
        detector = CloudDetector()
        self.assertEqual(detector.detect(
            [_resource(resource_type="storage_bucket", public=False)]), ())
        hits = detector.detect(
            [_resource(resource_type="storage_bucket", public=True)])
        self.assertEqual([f.rule_id for f in hits], ["public_storage"])
        self.assertIn("public=true", hits[0].evidence)

    def test_unencrypted_requires_explicit_none(self):
        detector = CloudDetector()
        self.assertEqual(detector.detect(
            [_resource(resource_type="storage_bucket", encryption="")]), ())
        hits = detector.detect(
            [_resource(resource_type="storage_bucket", encryption="none")])
        self.assertEqual([f.rule_id for f in hits], ["unencrypted_storage"])

    def test_port_rules_only_match_listed_ports(self):
        detector = CloudDetector()
        clean = _resource(resource_type="security_group", open_ports=[80, 443])
        self.assertEqual(detector.detect([clean]), ())
        admin = _resource(resource_type="security_group", open_ports=[22, 3306])
        hits = [f.rule_id for f in detector.detect([admin])]
        self.assertEqual(hits, ["open_admin_port", "open_database_port"])

    def test_finding_fields_and_unconfirmed(self):
        detector = CloudDetector()
        finding = detector.detect(
            [_resource(resource_type="storage_bucket", public=True,
                       encryption="none")])[0]
        self.assertEqual(finding.rule_id, "public_storage")
        self.assertEqual(finding.category, "公共存储暴露")
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.verification_status, "UNCONFIRMED")
        self.assertTrue(finding.finding_id.startswith("cf-"))
        self.assertEqual(
            finding.finding_id,
            detector.detect([_resource(resource_type="storage_bucket",
                                       public=True, encryption="none")])[0].finding_id)
        data = finding.to_dict()
        self.assertEqual(data["resource_id"], "vm-1")
        self.assertIn("人工核对", data["recommendation"])

    def test_fingerprint_changes_with_rules(self):
        base = cloud_rules_fingerprint()
        changed = tuple(
            replace(rule, severity="low") if rule.rule_id == "public_storage" else rule
            for rule in CLOUD_RULES
        )
        self.assertNotEqual(cloud_rules_fingerprint(changed), base)
        self.assertEqual(CloudDetector().count, len(CLOUD_RULES))


class CloudCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_cloud_cli_reports_findings_and_exit_code(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "cloud.jsonl"
            dirty = _resource(resource_type="storage_bucket", public=True).to_dict()
            clean = _resource().to_dict()
            path.write_text(json.dumps(dirty) + "\n" + json.dumps(clean) + "\n",
                            encoding="utf-8")
            code, out, _ = self._run(["cloud", str(path)])
            self.assertEqual(code, 1)
            self.assertIn("存储桶公网可访问", out)
            self.assertIn("UNCONFIRMED", out)
            self.assertIn("资源 2 条 · 发现 1 条", out)
            code, out, _ = self._run(["cloud", str(path), "--json"])
            self.assertEqual(code, 1)
            report = json.loads(out)
            self.assertEqual(report["summary"]["resources"], 2)
            self.assertEqual(report["summary"]["findings"], 1)
            self.assertEqual(report["summary"]["by_rule"], {"public_storage": 1})
            self.assertEqual(report["detector"]["rules_fingerprint"],
                             CloudDetector().fingerprint)

    def test_cloud_cli_clean_snapshot_exits_ok(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "cloud.jsonl"
            path.write_text(json.dumps(_resource().to_dict()) + "\n",
                            encoding="utf-8")
            code, out, _ = self._run(["cloud", str(path)])
        self.assertEqual(code, 0)
        self.assertIn("发现 0 条", out)

    def test_cloud_cli_usage_and_bad_snapshot(self):
        code, _, err = self._run(["cloud"])
        self.assertEqual(code, 2)
        self.assertIn("需要指定云配置快照文件", err)
        code, _, err = self._run(["cloud", "/nonexistent/cloud.jsonl"])
        self.assertEqual(code, 2)
        self.assertIn("快照不可用", err)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "cloud.jsonl"
            path.write_text("{not json secret=abc\n", encoding="utf-8")
            code, _, err = self._run(["cloud", str(path)])
            self.assertEqual(code, 2)
            self.assertIn("line 1", err)
            self.assertNotIn("secret=abc", err)
            code, _, err = self._run(
                ["cloud", str(path), "--max-records", "0"])
            self.assertEqual(code, 2)
            self.assertIn("必须为正", err)


class CloudGateTest(unittest.TestCase):
    def test_gate_passes_and_covers_every_rule(self):
        from bench.cloud_gate import load_cases, run_gate

        result = run_gate()
        self.assertTrue(result["ok"], result["mismatches"])
        self.assertEqual(result["failed"], 0)
        covered = {
            rule_id
            for case in load_cases()
            for rule_id in case["expect_rules"]
        }
        self.assertEqual(covered, {rule.rule_id for rule in CLOUD_RULES})

    def test_gate_detects_tampered_expectation(self):
        from bench.cloud_gate import load_cases, run_gate

        cases = load_cases()
        cases[0] = {**cases[0], "expect_rules": ["public_database"]}
        result = run_gate(cases)
        self.assertFalse(result["ok"])
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["mismatches"][0]["index"], 0)


if __name__ == "__main__":
    unittest.main()
