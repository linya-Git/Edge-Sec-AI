"""身份/账号快照规则发现接入 V1.0 契约对象单测。"""
from __future__ import annotations

import contextlib
import io
import json
import unittest

from engine import main as engine_main
from engine.connectors.identity import IdentitySnapshot
from engine.contracts import Asset, Finding, Plan, Verdict
from engine.contracts.identity import identity_asset, identity_contracts
from engine.detect.identity import IdentityDetector


def _snapshot(**overrides) -> IdentitySnapshot:
    base = {
        "schema_version": "1.0",
        "source": "iam-export",
        "observed_at": "2026-12-20T08:00:00Z",
        "domain": "hospital.example",
        "idp": "ldap",
        "users": [
            {"name": "admin", "role": "admin", "enabled": True, "mfa": False,
             "password_age_days": 180, "last_login_days": 1},
        ],
        "policy": {"min_password_length": 6, "lockout_threshold": 5,
                   "mfa_required": False, "password_max_age_days": 0},
    }
    base.update(overrides)
    return IdentitySnapshot.from_dict(base)


class IdentityContractsTest(unittest.TestCase):
    def test_asset_is_stable_and_kind_identity_domain(self):
        first = identity_asset(_snapshot())
        again = identity_asset(_snapshot(idp="oidc"))
        other = identity_asset(_snapshot(domain="lab.example"))
        self.assertEqual(first.asset_id, again.asset_id)
        self.assertNotEqual(first.asset_id, other.asset_id)
        self.assertEqual(first.kind, "identity_domain")
        self.assertEqual(first.identifiers, ("hospital.example",))
        self.assertEqual(first.name, "hospital.example")

    def test_contract_bundle_is_consistent(self):
        snapshot = _snapshot()
        detector = IdentityDetector()
        finding = detector.detect([snapshot])[0]
        bundle = identity_contracts(
            finding, rule_version=detector.fingerprint, snapshot=snapshot)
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
                         "hospital.example")
        self.assertTrue(all(action["requires_approval"]
                            for action in bundle["plan"]["actions"]))
        self.assertEqual(bundle["evidence"][1]["rule_version"],
                         detector.fingerprint)
        self.assertEqual(bundle["evidence"][0]["kind"], "identity_snapshot")
        self.assertIn("账号数=1（启用 1）", bundle["evidence"][0]["summary"])
        json.dumps(bundle, ensure_ascii=False)
        self.assertEqual(Asset.from_dict(bundle["asset"]).to_dict(),
                         bundle["asset"])
        self.assertEqual(Finding.from_dict(bundle["finding"]).to_dict(),
                         bundle["finding"])
        self.assertEqual(Verdict.from_dict(bundle["verdict"]).to_dict(),
                         bundle["verdict"])
        self.assertEqual(Plan.from_dict(bundle["plan"]).to_dict(),
                         bundle["plan"])


class IdentityContractsCliTest(unittest.TestCase):
    def test_identity_json_includes_contract_bundles(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = engine_main.run(
                ["identity", "examples/identity-snapshots.jsonl", "--json"])
        self.assertEqual(code, 1)
        report = json.loads(out.getvalue())
        self.assertEqual(len(report["findings"]), 4)
        for row in report["findings"]:
            contracts = row["contracts"]
            self.assertEqual(
                contracts["finding"]["verification_status"], "UNCONFIRMED")
            self.assertEqual(
                contracts["evidence"][1]["rule_version"],
                report["detector"]["rules_fingerprint"])
            self.assertEqual(contracts["asset"]["name"], row["domain"])
            self.assertTrue(contracts["plan"]["dry_run"])
            self.assertTrue(contracts["plan"]["actions"][0]["requires_approval"])


if __name__ == "__main__":
    unittest.main()
