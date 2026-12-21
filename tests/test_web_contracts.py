"""Web 访问日志规则发现接入 V1.0 契约对象单测。"""
from __future__ import annotations

import contextlib
import io
import json
import unittest

from engine import main as engine_main
from engine.connectors.web import WebAccessRecord
from engine.contracts import Asset, Finding, Plan, Verdict
from engine.contracts.web import web_asset, web_contracts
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


class WebContractsTest(unittest.TestCase):
    def test_asset_is_stable_and_kind_web_host(self):
        first = web_asset(_record())
        again = web_asset(_record(path="/other"))
        other = web_asset(_record(host="other.example"))
        self.assertEqual(first.asset_id, again.asset_id)
        self.assertNotEqual(first.asset_id, other.asset_id)
        self.assertEqual(first.kind, "web_host")
        self.assertEqual(first.identifiers, ("portal.example",))
        self.assertEqual(first.name, "portal.example")
        blank = web_asset(_record(host=""))
        self.assertEqual(blank.identifiers, ("web",))

    def test_contract_bundle_is_consistent(self):
        record = _record()
        finding = WebDetector().detect([record])[0]
        bundle = web_contracts(
            finding, rule_version=WebDetector().fingerprint, record=record)
        self.assertEqual(set(bundle),
                         {"asset", "evidence", "verdict", "finding", "plan"})
        self.assertEqual(bundle["verdict"]["verdict"], "attack")
        self.assertEqual(bundle["verdict"]["verification_status"], "UNKNOWN")
        self.assertEqual(bundle["finding"]["verification_status"], "UNCONFIRMED")
        evidence_ids = [ev["evidence_id"] for ev in bundle["evidence"]]
        self.assertEqual(bundle["finding"]["evidence"], evidence_ids)
        self.assertEqual(bundle["plan"]["finding_id"],
                         bundle["finding"]["finding_id"])
        self.assertTrue(bundle["plan"]["dry_run"])
        self.assertEqual(bundle["plan"]["actions"][0]["command_text"], "")
        self.assertEqual(bundle["plan"]["actions"][0]["target"],
                         "portal.example/.env")
        self.assertTrue(all(action["requires_approval"]
                            for action in bundle["plan"]["actions"]))
        self.assertEqual(bundle["evidence"][1]["rule_version"],
                         WebDetector().fingerprint)
        json.dumps(bundle, ensure_ascii=False)
        self.assertEqual(Asset.from_dict(bundle["asset"]).to_dict(),
                         bundle["asset"])
        self.assertEqual(Finding.from_dict(bundle["finding"]).to_dict(),
                         bundle["finding"])
        self.assertEqual(Verdict.from_dict(bundle["verdict"]).to_dict(),
                         bundle["verdict"])
        self.assertEqual(Plan.from_dict(bundle["plan"]).to_dict(),
                         bundle["plan"])

    def test_aggregate_finding_uses_source_asset_and_paths(self):
        records = [
            _record(src_ip="192.0.2.60", path=f"/p-{i}", status=404)
            for i in range(10)
        ]
        finding = WebDetector().detect(records)[0]
        self.assertEqual(finding.rule_id, "web_scan_404_aggregate")
        paths = {r.path for r in records}
        bundle = web_contracts(
            finding, rule_version="fp-web", src_paths=paths)
        self.assertEqual(bundle["asset"]["kind"], "host")
        self.assertEqual(bundle["asset"]["identifiers"], ["192.0.2.60"])
        self.assertEqual(bundle["evidence"][0]["kind"], "web_aggregate")
        self.assertIn("10 个", bundle["evidence"][0]["summary"])
        self.assertEqual(bundle["plan"]["actions"][0]["target"], "192.0.2.60")
        self.assertEqual(bundle["finding"]["verification_status"], "UNCONFIRMED")


class WebContractsCliTest(unittest.TestCase):
    def test_web_json_includes_contract_bundles(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = engine_main.run(
                ["web", "examples/web-access.jsonl", "--json"])
        self.assertEqual(code, 1)
        report = json.loads(out.getvalue())
        self.assertTrue(report["findings"])
        for row in report["findings"]:
            contracts = row["contracts"]
            self.assertEqual(
                contracts["finding"]["verification_status"], "UNCONFIRMED")
            self.assertEqual(
                contracts["evidence"][1]["rule_version"],
                report["detector"]["rules_fingerprint"])
            self.assertTrue(contracts["plan"]["dry_run"])
            self.assertTrue(contracts["plan"]["actions"][0]["requires_approval"])


if __name__ == "__main__":
    unittest.main()
