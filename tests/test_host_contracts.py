"""主机快照规则发现接入 V1.0 契约对象单测。"""
from __future__ import annotations

import contextlib
import io
import json
import unittest

from engine import main as engine_main
from engine.connectors.host import HostSnapshot
from engine.contracts import Asset, Finding, Plan, Verdict
from engine.contracts.host import host_asset, host_contracts
from engine.detect.host import HostDetector


def _snapshot(**overrides) -> HostSnapshot:
    base = {
        "schema_version": "1.0",
        "source": "agent-export",
        "observed_at": "2026-12-20T08:00:00Z",
        "hostname": "ward-pc-01.example",
        "os": "linux",
        "kernel": "5.15.0-demo",
        "arch": "x86_64",
        "listening": [{"port": 23, "proto": "tcp", "bind": "0.0.0.0"}],
        "services": [{"name": "telnetd", "state": "running"}],
    }
    base.update(overrides)
    return HostSnapshot.from_dict(base)


class HostContractsTest(unittest.TestCase):
    def test_asset_is_stable_and_kind_host(self):
        first = host_asset(_snapshot())
        again = host_asset(_snapshot(os="other"))
        other = host_asset(_snapshot(hostname="edge-02.example"))
        self.assertEqual(first.asset_id, again.asset_id)
        self.assertNotEqual(first.asset_id, other.asset_id)
        self.assertEqual(first.kind, "host")
        self.assertEqual(first.identifiers, ("ward-pc-01.example",))
        self.assertEqual(first.name, "ward-pc-01.example")

    def test_contract_bundle_is_consistent(self):
        snapshot = _snapshot()
        finding = HostDetector().detect([snapshot])[0]
        bundle = host_contracts(
            finding, rule_version=HostDetector().fingerprint, snapshot=snapshot)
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
                         "ward-pc-01.example")
        self.assertTrue(all(action["requires_approval"]
                            for action in bundle["plan"]["actions"]))
        self.assertEqual(bundle["evidence"][1]["rule_version"],
                         HostDetector().fingerprint)
        self.assertEqual(bundle["evidence"][0]["kind"], "host_snapshot")
        json.dumps(bundle, ensure_ascii=False)
        self.assertEqual(Asset.from_dict(bundle["asset"]).to_dict(),
                         bundle["asset"])
        self.assertEqual(Finding.from_dict(bundle["finding"]).to_dict(),
                         bundle["finding"])
        self.assertEqual(Verdict.from_dict(bundle["verdict"]).to_dict(),
                         bundle["verdict"])
        self.assertEqual(Plan.from_dict(bundle["plan"]).to_dict(),
                         bundle["plan"])


class HostContractsCliTest(unittest.TestCase):
    def test_host_json_includes_contract_bundles(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = engine_main.run(
                ["host", "examples/host-snapshots.jsonl", "--json"])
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
