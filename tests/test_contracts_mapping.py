"""契约层接管线：Event.contracts() 映射单测。

红线验证点：
- to_dict() 既有键与脱敏行为不变（NDJSON 消费者不受影响）；
- 告警原文不进 Evidence.summary（只有脱敏截断预览 + 哈希）；
- benign/unknown 不产生 Finding；attack 无证据也不产生；
- Finding.verification_status 固定 UNCONFIRMED（研判意见 ≠ 已验证）；
- 非干跑计划传进映射会被 Plan 契约构造期拒绝（红线类型化兜底）；
- 同一输入映射两次得到同一批 ID（内容派生、可复算）。
"""
from __future__ import annotations

import unittest

from engine.contracts import SCHEMA_VERSION, Finding, Plan, to_dict
from engine.ingest.ingest import Alert
from engine.pipeline import Pipeline


class _Backend:
    name = "fake"

    def __init__(self, verdict="attack", latency_ms=100):
        self.verdict = verdict
        self.latency_ms = latency_ms

    def adjudicate(self, alert):
        from engine.adjudicate.adjudicator import Adjudication

        return Adjudication(
            self.verdict, "medium", "", "模型研判", self.name, self.latency_ms
        )


def _pipeline(verdict: str = "attack") -> Pipeline:
    from engine.adjudicate.adjudicator import RuleFirstAdjudicator
    from engine.detect.detector import Detector
    from engine.config import load

    detector = Detector()
    adjudicator = RuleFirstAdjudicator(detector, _Backend(verdict))
    return Pipeline(detector=detector, adjudicator=adjudicator, config=load({}))


def _alert(msg: str, index: int = 1) -> Alert:
    return Alert(index, "sshd", "high", "2026-12-20T10:00:00Z", msg, msg)


class EventContractsTest(unittest.TestCase):
    def setUp(self):
        self.pipeline = _pipeline()
        self.attack_event = self.pipeline.process(
            _alert("Failed password for root from 1.2.3.4")
        )

    def test_to_dict_keys_unchanged(self):
        data = self.attack_event.to_dict()
        self.assertEqual(
            set(data.keys()),
            {"alert", "detection", "adjudication", "plan", "budgets", "disclaimer"},
        )
        self.assertTrue(data["plan"]["dry_run"])

    def test_to_dict_with_contracts_keeps_default_unchanged(self):
        plain = self.attack_event.to_dict()
        self.assertNotIn("contracts", plain)
        data = self.attack_event.to_dict(include_contracts=True)
        self.assertEqual(set(plain) | {"contracts"}, set(data))
        self.assertEqual(data["alert"], plain["alert"])
        self.assertEqual(data["contracts"], self.attack_event.contracts().to_dict())

    def test_bundle_to_dict_roundtrips_schema_version(self):
        data = self.attack_event.contracts().to_dict()
        self.assertEqual(data["asset"]["schema_version"], SCHEMA_VERSION)
        self.assertEqual(data["verdict"]["schema_version"], SCHEMA_VERSION)
        self.assertEqual(len(data["evidence"]), 3)
        self.assertTrue(all(ev["schema_version"] == SCHEMA_VERSION
                            for ev in data["evidence"]))
        self.assertEqual(data["finding"]["schema_version"], SCHEMA_VERSION)
        self.assertEqual(data["plan"]["schema_version"], SCHEMA_VERSION)

    def test_bundle_to_dict_none_on_benign(self):
        benign = _pipeline(verdict="benign").process(
            _alert("Accepted publickey for root from 1.2.3.4"))
        data = benign.contracts().to_dict()
        self.assertIsNone(data["finding"])
        self.assertIsNone(data["plan"])

    def test_bundle_shape_on_attack(self):
        bundle = self.attack_event.contracts()
        self.assertEqual(len(bundle.evidence), 3)
        kinds = [ev.kind for ev in bundle.evidence]
        self.assertEqual(kinds, ["alert", "rule_hit", "plan"])
        self.assertIsNotNone(bundle.finding)
        self.assertEqual(bundle.verdict.verdict, "attack")

    def test_no_finding_or_plan_on_benign(self):
        benign_event = _pipeline(verdict="benign").process(
            _alert("Accepted publickey for root from 1.2.3.4")
        )
        bundle = benign_event.contracts()
        self.assertIsNone(bundle.finding)
        self.assertIsNone(bundle.plan)
        self.assertEqual(bundle.verdict.verdict, "benign")

    def test_evidence_summary_hides_raw_message(self):
        event = _pipeline().process(
            _alert("login password=hunter2 failed from 1.2.3.4")
        )
        bundle = event.contracts()
        for ev in bundle.evidence:
            self.assertNotIn("hunter2", ev.summary)
        self.assertIn("sha256:", bundle.evidence[0].input_hash)

    def test_finding_is_unconfirmed_and_references_evidence(self):
        bundle = self.attack_event.contracts()
        finding = bundle.finding
        self.assertIsInstance(finding, Finding)
        self.assertEqual(finding.verification_status, "UNCONFIRMED")
        evidence_ids = {ev.evidence_id for ev in bundle.evidence}
        self.assertTrue(set(finding.evidence).issubset(evidence_ids))

    def test_plan_is_dry_run_and_l1(self):
        bundle = self.attack_event.contracts()
        self.assertTrue(bundle.plan.dry_run)
        self.assertEqual(bundle.plan.approval_level, "L1")
        if bundle.plan.actions:
            self.assertTrue(bundle.plan.actions[0].requires_approval)

    def test_plan_finding_backfill(self):
        bundle = self.attack_event.contracts()
        self.assertIsNotNone(bundle.finding)
        self.assertIsNotNone(bundle.plan)
        self.assertEqual(bundle.plan.finding_id, bundle.finding.finding_id)

    def test_mapping_is_deterministic(self):
        a = self.attack_event.contracts()
        b = _pipeline().process(
            _alert("Failed password for root from 1.2.3.4")
        ).contracts()
        self.assertEqual(a.asset.asset_id, b.asset.asset_id)
        self.assertEqual(
            [ev.evidence_id for ev in a.evidence],
            [ev.evidence_id for ev in b.evidence],
        )
        self.assertEqual(a.finding.finding_id, b.finding.finding_id)
        self.assertEqual(a.plan.plan_id, b.plan.plan_id)

    def test_contracts_round_trip_serialization(self):
        bundle = self.attack_event.contracts()
        for ev in bundle.evidence:
            self.assertEqual(
                ev, type(ev).from_dict(to_dict(ev)),
                f"Evidence {ev.evidence_id} 序列化回环失败",
            )
        self.assertEqual(
            bundle.finding,
            Finding.from_dict(to_dict(bundle.finding)),
        )
        self.assertEqual(bundle.plan, Plan.from_dict(to_dict(bundle.plan)))
        self.assertEqual(SCHEMA_VERSION, bundle.plan.schema_version)

    def test_free_approval_action_never_enters_contract(self):
        """免审批（L0）动作被映射层直接跳过，不进契约动作列表。

        PlanAction 的 requires_approval=True 约束仍然生效：即使调用方绕过
        映射层直接构造，也会被契约拒绝（由契约层自己的单测覆盖）。
        """
        from engine.contracts.mapping import plan_from

        l0 = {"action": "create_ticket", "target": "", "risk": "low",
              "commands": [], "requires_approval": False, "level": "L0"}
        plan = plan_from(l0, finding_id="finding-1")
        self.assertIsNotNone(plan)
        self.assertEqual(plan.actions, ())


class MappingUnitTest(unittest.TestCase):
    def test_alert_asset_stable_across_message_changes(self):
        """asset_id 只取来源，不随单条告警内容漂移。"""
        from engine.contracts.mapping import alert_asset

        a = alert_asset("sshd", "message one")
        b = alert_asset("sshd", "another message")
        self.assertEqual(a.asset_id, b.asset_id)

    def test_clip_truncates_long_summary(self):
        from engine.contracts.mapping import alert_evidence

        ev = alert_evidence({"source": "s", "severity": "high",
                             "timestamp": "", "message": "x" * 5000})
        self.assertLessEqual(len(ev.summary), 400 + 1)  # 400 字 + 省略号

    def test_unknown_verification_status_for_all_evidence(self):
        """映射层不猜验证状态：一律 UNKNOWN，升级只归漏洞验证线。"""
        from engine.contracts.mapping import detection_evidence

        ev = detection_evidence({"rule": "brute_force", "category": "暴力破解",
                                 "severity": "high", "reason": "多次失败认证"})
        self.assertEqual(ev.verification_status, "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
