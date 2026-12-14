"""契约存储单测：NDJSON 往返、schema 校验、覆盖保护与符号链接拒绝。"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from engine.contracts import (
    Asset,
    Evidence,
    Finding,
    Plan,
    PlanAction,
    PolicyDecision,
    Verdict,
)
from engine.contracts.store import dump_contracts, load_contracts


def _objects():
    asset = Asset(asset_id="asset-1", kind="host", name="sshd")
    evidence = Evidence(
        evidence_id="ev-1", source="detect", kind="rule_hit", tool="rules",
        tool_version="brute_force", input_hash="sha256:abc", summary="规则命中",
    )
    finding = Finding(
        finding_id="finding-1", asset_id="asset-1", source="detect",
        category="暴力破解", cve="", severity="high", evidence=("ev-1",),
    )
    verdict = Verdict(finding_id="finding-1", verdict="attack", confidence="high")
    return asset, evidence, finding, verdict


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "contracts.ndjson"

    def test_roundtrip_all_types(self):
        asset, evidence, finding, verdict = _objects()
        dump_contracts(
            self.path, assets=[asset], evidences=[evidence],
            findings=[finding], verdicts=[verdict],
        )
        loaded = load_contracts(self.path)
        self.assertEqual(loaded["asset"], [asset])
        self.assertEqual(loaded["evidence"], [evidence])
        self.assertEqual(loaded["finding"], [finding])
        self.assertEqual(loaded["verdict"], [verdict])
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o640)

    def test_lines_are_typed(self):
        _, _, finding, _ = _objects()
        dump_contracts(self.path, findings=[finding])
        record = json.loads(self.path.read_text(encoding="utf-8").strip())
        self.assertEqual(record["type"], "finding")
        self.assertEqual(record["data"]["finding_id"], "finding-1")

    def test_refuses_overwrite_without_force(self):
        _, _, finding, _ = _objects()
        dump_contracts(self.path, findings=[finding])
        with self.assertRaises(ValueError):
            dump_contracts(self.path, findings=[finding])
        dump_contracts(self.path, findings=[finding], force=True)

    def test_refuses_symlink(self):
        target = Path(self.tmp.name) / "real.ndjson"
        target.write_text("", encoding="utf-8")
        link = Path(self.tmp.name) / "link.ndjson"
        link.symlink_to(target)
        with self.assertRaises(ValueError):
            dump_contracts(link, findings=[_objects()[2]], force=True)
        self.assertEqual(target.read_text(encoding="utf-8"), "")

    def test_plan_roundtrip(self):
        action = PlanAction(
            action="block_ip", target="10.0.0.5", risk="high",
            command_text="iptables -I INPUT -s 10.0.0.5 -j DROP", level="L1",
        )
        plan = Plan(
            plan_id="plan-1", finding_id="finding-1",
            actions=(action,), approval_level="L1",
        )
        dump_contracts(self.path, plans=[plan])
        loaded = load_contracts(self.path)
        self.assertEqual(loaded["plan"], [plan])
        self.assertEqual(loaded["finding"], [])

    def test_policy_decision_roundtrip(self):
        policy = PolicyDecision(
            plan_id="plan-1", status="needs_approval", approval_level="L1",
            reasons=("处置动作需 L1 人工确认",),
        )
        dump_contracts(self.path, policies=[policy])
        loaded = load_contracts(self.path)
        self.assertEqual(loaded["policy"], [policy])

    def test_rejects_bad_json_line(self):
        self.path.write_text("{not json}\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            load_contracts(self.path)

    def test_rejects_unknown_type(self):
        self.path.write_text(json.dumps({"type": "mystery", "data": {}}) + "\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            load_contracts(self.path)

    def test_rejects_row_with_bad_schema(self):
        bad = {
            "type": "finding",
            "data": {
                "finding_id": "f", "asset_id": "a", "source": "s", "category": "c",
                "cve": "", "severity": "high", "evidence": ["ev-1"],
                "schema_version": "0.9",
            },
        }
        self.path.write_text(json.dumps(bad) + "\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            load_contracts(self.path)


if __name__ == "__main__":
    unittest.main()
