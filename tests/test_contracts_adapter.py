"""契约适配层单测：映射、脱敏、词表、确定性 ID 与空研判降级。"""
from __future__ import annotations

import unittest

from engine.contracts import SCHEMA_VERSION, Asset, Evidence, Finding, Verdict
from engine.contracts.adapter import (
    build_evidence,
    build_finding,
    build_plan,
    build_verdict,
    contract_from_alert,
    default_asset,
)


class _Alert:
    def __init__(self, message="Failed password for root from 203.0.113.5",
                 source="sshd", timestamp="2026-12-14T10:00:00Z", raw=""):
        self.message = message
        self.source = source
        self.timestamp = timestamp
        self.raw = raw


class _Detection:
    def __init__(self, category="暴力破解", reason="多次失败认证", severity="high",
                 rule="brute_force"):
        self.category = category
        self.reason = reason
        self.severity = severity
        self.rule = rule


class _Adjudication:
    def __init__(self, verdict="attack", confidence="high", category="",
                 summary="疑似暴力破解"):
        self.verdict = verdict
        self.confidence = confidence
        self.category = category
        self.summary = summary


class AdapterMappingTest(unittest.TestCase):
    def test_contract_from_alert_shape_and_links(self):
        asset, evidence, finding, verdict = contract_from_alert(
            _Alert(), _Detection(), _Adjudication()
        )
        self.assertIsInstance(asset, Asset)
        self.assertIsInstance(evidence, Evidence)
        self.assertIsInstance(finding, Finding)
        self.assertIsInstance(verdict, Verdict)
        self.assertEqual(finding.evidence, (evidence.evidence_id,))
        self.assertEqual(verdict.finding_id, finding.finding_id)
        self.assertEqual(finding.asset_id, asset.asset_id)
        self.assertEqual(finding.severity, "high")
        self.assertEqual(verdict.verdict, "attack")
        self.assertEqual(finding.schema_version, SCHEMA_VERSION)

    def test_ids_are_deterministic(self):
        one = contract_from_alert(_Alert(), _Detection(), _Adjudication())
        two = contract_from_alert(_Alert(), _Detection(), _Adjudication())
        self.assertEqual(one[1].evidence_id, two[1].evidence_id)
        self.assertEqual(one[2].finding_id, two[2].finding_id)

    def test_finding_id_changes_with_severity(self):
        low = contract_from_alert(_Alert(), _Detection(severity="low"), _Adjudication())
        high = contract_from_alert(_Alert(), _Detection(severity="high"), _Adjudication())
        self.assertNotEqual(low[2].finding_id, high[2].finding_id)


class SecurityAndVocabularyTest(unittest.TestCase):
    def test_evidence_summary_is_masked_and_bounded(self):
        reason = 'password = "hunter2" ' + "x" * 500
        evidence = build_evidence(_Alert(), _Detection(reason=reason))
        self.assertNotIn("hunter2", evidence.summary)
        self.assertLessEqual(len(evidence.summary), 400)

    def test_severity_mapping(self):
        cases = {"critical": "critical", "ERROR": "high", "low": "low",
                 "weird": "unknown", "": "unknown"}
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                finding = build_finding(
                    _Alert(), _Detection(severity=raw),
                    build_evidence(_Alert(), _Detection(severity=raw)),
                )
                self.assertEqual(finding.severity, expected)

    def test_bad_timestamp_is_dropped(self):
        evidence = build_evidence(_Alert(timestamp="昨天"), _Detection())
        self.assertEqual(evidence.timestamp, "")
        finding = build_finding(_Alert(timestamp="昨天"), _Detection(), evidence)
        self.assertEqual(finding.timestamp, "")

    def test_missing_adjudication_degrades_to_unknown(self):
        _, _, finding, verdict = contract_from_alert(_Alert(), _Detection(), None)
        self.assertEqual(verdict.verdict, "unknown")
        self.assertEqual(verdict.confidence, "unknown")
        self.assertEqual(verdict.finding_id, finding.finding_id)

    def test_unknown_verdict_word_is_normalized(self):
        verdict = build_verdict(
            build_finding(_Alert(), _Detection(), build_evidence(_Alert(), _Detection())),
            _Adjudication(verdict="maybe", confidence="certain"),
        )
        self.assertEqual(verdict.verdict, "unknown")
        self.assertEqual(verdict.confidence, "unknown")


class AssetTest(unittest.TestCase):
    def test_default_asset_is_content_derived(self):
        a = default_asset(_Alert(source="sshd"))
        b = default_asset(_Alert(source="sshd"))
        self.assertEqual(a.asset_id, b.asset_id)
        self.assertEqual(a.name, "sshd")
        self.assertNotEqual(default_asset(_Alert(source="waf")).asset_id, a.asset_id)


class PlanAdapterTest(unittest.TestCase):
    def test_l1_plan_maps_with_command(self):
        plan = build_plan(
            {
                "action": "block_ip", "target": "10.0.0.5", "risk": "high",
                "level": "L1", "requires_approval": True,
                "commands": ["iptables -I INPUT -s 10.0.0.5 -j DROP"],
                "rollback": "iptables -D INPUT -s 10.0.0.5 -j DROP",
            },
            finding_id="finding-1",
        )
        self.assertTrue(plan.plan_id.startswith("plan-"))
        self.assertEqual(plan.approval_level, "L1")
        self.assertEqual(plan.actions[0].command_text, "iptables -I INPUT -s 10.0.0.5 -j DROP")

    def test_plan_id_is_deterministic(self):
        data = {"action": "block_ip", "target": "10.0.0.5", "risk": "high",
                "level": "L1", "requires_approval": True, "commands": ["x"]}
        a = build_plan(data, finding_id="finding-1")
        b = build_plan(dict(data), finding_id="finding-1")
        self.assertEqual(a.plan_id, b.plan_id)

    def test_unapproved_action_drops_target(self):
        plan = build_plan(
            {"action": "create_ticket", "target": "asset-1", "risk": "low",
             "level": "L2", "requires_approval": False},
            finding_id="finding-1",
        )
        self.assertEqual(plan.actions[0].target, "")

    def test_requires_finding_id(self):
        with self.assertRaises(ValueError):
            build_plan({"action": "block_ip", "level": "L1"}, finding_id="")


if __name__ == "__main__":
    unittest.main()
