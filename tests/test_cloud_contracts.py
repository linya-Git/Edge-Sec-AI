"""云配置规则发现接入 V1.0 契约对象单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.connectors.cloud import CloudResource
from engine.contracts import Asset, Finding, Plan, Verdict
from engine.contracts.cloud import cloud_contracts, resource_asset
from engine.detect.cloud import CloudDetector


def _resource(**overrides) -> CloudResource:
    base = {
        "schema_version": "1.0",
        "source": "cloud-export",
        "observed_at": "2026-12-20T08:00:00Z",
        "provider": "generic",
        "account_id": "acct-demo",
        "resource_id": "bucket-1",
        "resource_type": "storage_bucket",
        "region": "cn-demo-1",
        "name": "日志桶",
        "public": True,
        "encryption": "none",
        "open_ports": [],
    }
    base.update(overrides)
    return CloudResource.from_dict(base)


class CloudContractsTest(unittest.TestCase):
    def test_asset_is_stable_and_kind_cloud_resource(self):
        first = resource_asset(_resource())
        again = resource_asset(_resource(name="改名"))
        other = resource_asset(_resource(resource_id="bucket-2"))
        self.assertEqual(first.asset_id, again.asset_id)
        self.assertNotEqual(first.asset_id, other.asset_id)
        self.assertEqual(first.kind, "cloud_resource")
        self.assertEqual(first.identifiers, ("generic", "acct-demo", "bucket-1"))
        self.assertEqual(first.name, "日志桶")

    def test_contract_bundle_is_consistent(self):
        resource = _resource()
        finding = CloudDetector().detect([resource])[0]
        bundle = cloud_contracts(
            finding, rule_version=CloudDetector().fingerprint, resource=resource)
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
        self.assertEqual(bundle["plan"]["actions"][0]["target"], "bucket-1")
        self.assertTrue(all(action["requires_approval"]
                            for action in bundle["plan"]["actions"]))
        self.assertEqual(bundle["evidence"][1]["rule_version"],
                         CloudDetector().fingerprint)
        json.dumps(bundle, ensure_ascii=False)
        self.assertEqual(Asset.from_dict(bundle["asset"]).to_dict(),
                         bundle["asset"])
        self.assertEqual(Finding.from_dict(bundle["finding"]).to_dict(),
                         bundle["finding"])
        self.assertEqual(Verdict.from_dict(bundle["verdict"]).to_dict(),
                         bundle["verdict"])
        self.assertEqual(Plan.from_dict(bundle["plan"]).to_dict(),
                         bundle["plan"])


class CloudContractsCliTest(unittest.TestCase):
    def test_cloud_json_includes_contract_bundles(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = engine_main.run(
                ["cloud", "examples/cloud-resources.jsonl", "--json"])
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
