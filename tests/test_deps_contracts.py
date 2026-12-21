"""依赖清单规则发现接入 V1.0 契约对象单测。"""
from __future__ import annotations

import contextlib
import io
import json
import unittest

from engine import main as engine_main
from engine.contracts import Asset, Finding, Plan, Verdict
from engine.contracts.deps import deps_contracts, manifest_asset
from engine.detect.deps import DepsDetector, parse_requirements


class DepsContractsTest(unittest.TestCase):
    def test_asset_is_stable_and_kind_manifest(self):
        first = manifest_asset("requirements.txt")
        again = manifest_asset("requirements.txt")
        other = manifest_asset("svc/package.json")
        self.assertEqual(first.asset_id, again.asset_id)
        self.assertNotEqual(first.asset_id, other.asset_id)
        self.assertEqual(first.kind, "manifest")
        self.assertEqual(first.identifiers, ("requirements.txt",))
        self.assertEqual(first.name, "requirements.txt")

    def test_contract_bundle_is_consistent(self):
        entries = parse_requirements(
            "--index-url http://mirror.example/simple\nflask\n", "requirements.txt")
        detector = DepsDetector()
        finding = detector.detect(entries)[0]
        bundle = deps_contracts(
            finding, rule_version=detector.fingerprint, source_entries=entries)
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
                         "requirements.txt")
        self.assertTrue(all(action["requires_approval"]
                            for action in bundle["plan"]["actions"]))
        self.assertEqual(bundle["evidence"][1]["rule_version"],
                         detector.fingerprint)
        self.assertEqual(bundle["evidence"][0]["kind"], "dependency_manifest")
        self.assertIn("依赖数=1", bundle["evidence"][0]["summary"])
        self.assertIn("明文依赖源=1", bundle["evidence"][0]["summary"])
        json.dumps(bundle, ensure_ascii=False)
        self.assertEqual(Asset.from_dict(bundle["asset"]).to_dict(),
                         bundle["asset"])
        self.assertEqual(Finding.from_dict(bundle["finding"]).to_dict(),
                         bundle["finding"])
        self.assertEqual(Verdict.from_dict(bundle["verdict"]).to_dict(),
                         bundle["verdict"])
        self.assertEqual(Plan.from_dict(bundle["plan"]).to_dict(),
                         bundle["plan"])


class DepsContractsCliTest(unittest.TestCase):
    def test_deps_json_includes_contract_bundles(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = engine_main.run(
                ["deps", "examples/supply-chain", "--json"])
        self.assertEqual(code, 1)
        report = json.loads(out.getvalue())
        self.assertEqual(len(report["findings"]), 6)
        for row in report["findings"]:
            contracts = row["contracts"]
            self.assertEqual(
                contracts["finding"]["verification_status"], "UNCONFIRMED")
            self.assertEqual(
                contracts["evidence"][1]["rule_version"],
                report["detector"]["rules_fingerprint"])
            self.assertEqual(contracts["asset"]["name"], row["source"])
            self.assertEqual(contracts["plan"]["actions"][0]["target"],
                             row["source"])
            self.assertTrue(contracts["plan"]["dry_run"])
            self.assertTrue(contracts["plan"]["actions"][0]["requires_approval"])


if __name__ == "__main__":
    unittest.main()
