"""被动发现规则发现 → V1.0 契约对象映射单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.contracts import (
    Asset,
    Evidence,
    Finding,
    Plan,
    Verdict,
    make_evidence_id,
    make_finding_id,
)
from engine.contracts.inventory import (
    device_asset,
    inventory_contracts,
    inventory_finding,
    inventory_plan,
    observation_evidence,
    rule_evidence,
)
from engine.connectors.inventory import DeviceObservation
from engine.detect.inventory import InventoryDetector


def _observation(**overrides) -> DeviceObservation:
    base = {
        "schema_version": "1.0",
        "source": "passive-tap",
        "observed_at": "2026-12-20T08:00:00Z",
        "ip": "192.0.2.20",
        "vendor": "示例医疗",
        "device_class": "输液泵",
        "protocols": ["http"],
        "open_ports": [23, 80],
    }
    base.update(overrides)
    return DeviceObservation.from_dict(base)


def _finding(obs=None):
    obs = obs or _observation()
    return obs, InventoryDetector().detect(obs)[0]


class InventoryContractTest(unittest.TestCase):
    def test_device_asset_is_stable_per_ip(self):
        obs = _observation()
        asset = device_asset(obs)
        self.assertIsInstance(asset, Asset)
        self.assertEqual(asset.kind, "device")
        self.assertEqual(asset.name, "输液泵")
        self.assertEqual(asset.identifiers, ("192.0.2.20",))
        other = device_asset(_observation(device_class="监护仪", open_ports=[80]))
        self.assertEqual(asset.asset_id, other.asset_id)

    def test_observation_and_rule_evidence_are_metadata_only(self):
        obs, finding = _finding()
        obs_ev = observation_evidence(obs)
        rule_ev = rule_evidence(obs, finding, rule_version="fp-1")
        self.assertIsInstance(obs_ev, Evidence)
        self.assertEqual(obs_ev.kind, "device_observation")
        self.assertTrue(obs_ev.input_hash.startswith("sha256:"))
        self.assertIn("设备=192.0.2.20", obs_ev.summary)
        self.assertNotIn("\n", obs_ev.summary)
        self.assertEqual(obs_ev.verification_status, "UNKNOWN")
        self.assertEqual(rule_ev.kind, "inventory_rule_hit")
        self.assertIn("规则 telnet_exposed 命中", rule_ev.summary)
        self.assertEqual(rule_ev.rule_version, "fp-1")
        self.assertEqual(rule_ev.verification_status, "UNKNOWN")
        self.assertEqual(
            obs_ev.evidence_id,
            make_evidence_id(source="inventory", kind="device_observation",
                             input_hash=obs_ev.input_hash),
        )

    def test_finding_references_evidence_and_is_unconfirmed(self):
        obs, finding = _finding()
        asset = device_asset(obs)
        obs_ev = observation_evidence(obs)
        rule_ev = rule_evidence(obs, finding, rule_version="fp-1")
        ids = (obs_ev.evidence_id, rule_ev.evidence_id)
        contract = inventory_finding(obs, finding, asset=asset, evidence_ids=ids)
        self.assertIsInstance(contract, Finding)
        self.assertEqual(contract.asset_id, asset.asset_id)
        self.assertEqual(contract.source, "inventory")
        self.assertEqual(contract.severity, "high")
        self.assertEqual(contract.evidence, ids)
        self.assertEqual(contract.verification_status, "UNCONFIRMED")
        self.assertEqual(
            contract.finding_id,
            make_finding_id(asset_id=asset.asset_id, source="inventory",
                            category=finding.category, evidence=ids),
        )

    def test_plan_is_dry_run_ticket_with_approval(self):
        obs, finding = _finding()
        contract = inventory_finding(
            obs, finding, asset=device_asset(obs),
            evidence_ids=(observation_evidence(obs).evidence_id,
                          rule_evidence(obs, finding, rule_version="fp").evidence_id),
        )
        plan = inventory_plan(obs, finding, finding_id=contract.finding_id)
        self.assertIsInstance(plan, Plan)
        self.assertTrue(plan.dry_run)
        self.assertEqual(plan.approval_level, "L1")
        self.assertEqual(plan.finding_id, contract.finding_id)
        self.assertEqual(len(plan.actions), 1)
        action = plan.actions[0]
        self.assertEqual(action.action, "create_ticket")
        self.assertEqual(action.target, "192.0.2.20")
        self.assertTrue(action.requires_approval)
        self.assertEqual(action.command_text, "")

    def test_bundle_is_deterministic_and_serializable(self):
        obs, finding = _finding()
        first = inventory_contracts(obs, finding, rule_version="fp-1")
        second = inventory_contracts(obs, finding, rule_version="fp-1")
        self.assertEqual(first, second)
        self.assertEqual(
            set(first), {"asset", "evidence", "verdict", "finding", "plan"})
        self.assertEqual(first["verdict"]["verdict"], "attack")
        self.assertEqual(first["verdict"]["verification_status"], "UNKNOWN")
        self.assertEqual(first["finding"]["verification_status"], "UNCONFIRMED")
        evidence_ids = [ev["evidence_id"] for ev in first["evidence"]]
        self.assertEqual(first["finding"]["evidence"], evidence_ids)
        self.assertEqual(first["plan"]["finding_id"], first["finding"]["finding_id"])
        self.assertTrue(first["plan"]["dry_run"])
        self.assertTrue(all(
            action["requires_approval"] for action in first["plan"]["actions"]))
        json.dumps(first, ensure_ascii=False)
        # 契约对象可从 dict 还原（schema 校验通过）
        self.assertEqual(Asset.from_dict(first["asset"]).to_dict(), first["asset"])
        self.assertEqual(
            Finding.from_dict(first["finding"]).to_dict(), first["finding"])
        self.assertEqual(Verdict.from_dict(first["verdict"]).to_dict(),
                         first["verdict"])
        self.assertEqual(Plan.from_dict(first["plan"]).to_dict(), first["plan"])


class InventoryContractsCliTest(unittest.TestCase):
    def test_inventory_json_includes_contract_bundles(self):
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "devices.jsonl"
            path.write_text(json.dumps({
                "schema_version": "1.0",
                "source": "passive-tap",
                "observed_at": "2026-12-20T08:00:00Z",
                "ip": "192.0.2.20",
                "device_class": "输液泵",
                "protocols": [],
                "open_ports": [23],
            }, ensure_ascii=False) + "\n", encoding="utf-8")
            with contextlib.redirect_stdout(out):
                code = engine_main.run(["inventory", str(path), "--json"])
        self.assertEqual(code, 1)
        report = json.loads(out.getvalue())
        finding = report["devices"][0]["findings"][0]
        contracts = finding["contracts"]
        self.assertEqual(contracts["finding"]["verification_status"], "UNCONFIRMED")
        self.assertEqual(contracts["finding"]["finding_id"],
                         Finding.from_dict(contracts["finding"]).finding_id)
        self.assertTrue(contracts["plan"]["dry_run"])
        self.assertEqual(
            contracts["evidence"][1]["rule_version"],
            report["detector"]["rules_fingerprint"],
        )


    def test_baseline_drift_evidence_uses_baseline_rule_fingerprint(self):
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as td:
            baseline = Path(td) / "baseline.jsonl"
            baseline.write_text(json.dumps({
                "schema_version": "1.0",
                "source": "passive-tap",
                "observed_at": "2026-12-19T08:00:00Z",
                "ip": "192.0.2.20",
                "protocols": [],
                "open_ports": [80],
            }) + "\n", encoding="utf-8")
            current = Path(td) / "current.jsonl"
            current.write_text(json.dumps({
                "schema_version": "1.0",
                "source": "passive-tap",
                "observed_at": "2026-12-20T08:00:00Z",
                "ip": "192.0.2.20",
                "protocols": [],
                "open_ports": [80, 23],
            }) + "\n", encoding="utf-8")
            with contextlib.redirect_stdout(out):
                code = engine_main.run([
                    "inventory", str(current), "--baseline", str(baseline),
                    "--json",
                ])
        self.assertEqual(code, 1)
        report = json.loads(out.getvalue())
        baseline_meta = report["detector"]["baseline"]
        self.assertTrue(baseline_meta["enabled"])
        by_rule = {
            finding["rule_id"]: finding
            for finding in report["devices"][0]["findings"]
        }
        self.assertEqual(
            by_rule["baseline_new_port"]["contracts"]["evidence"][1]["rule_version"],
            baseline_meta["rules_fingerprint"],
        )
        self.assertEqual(
            by_rule["telnet_exposed"]["contracts"]["evidence"][1]["rule_version"],
            report["detector"]["rules_fingerprint"],
        )
        self.assertNotEqual(baseline_meta["rules_fingerprint"],
                            report["detector"]["rules_fingerprint"])


if __name__ == "__main__":
    unittest.main()
