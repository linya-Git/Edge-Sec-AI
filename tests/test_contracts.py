"""V1.0 契约层单测：结构版本、确定性 ID、证据可追溯、干跑约束。

契约层只依赖标准库；先把结构固定下来，再由后续适配层把既有管线映射进来。
"""
import unittest

from engine.contracts import (
    SCHEMA_VERSION,
    Asset,
    Evidence,
    Finding,
    Plan,
    PlanAction,
    Verdict,
    make_evidence_id,
    make_finding_id,
)


def _evidence(**overrides):
    base = dict(
        evidence_id="ev-1",
        source="detect",
        kind="rule_hit",
        tool="rules",
        tool_version="1.0",
        input_hash="sha256:abc",
        summary="规则 brute_force 命中",
    )
    base.update(overrides)
    return Evidence(**base)


def _finding(**overrides):
    base = dict(
        finding_id="finding-1",
        asset_id="asset-1",
        source="detect",
        category="暴力破解",
        cve="",
        severity="high",
        evidence=("ev-1",),
    )
    base.update(overrides)
    return Finding(**base)


class SchemaVersionTest(unittest.TestCase):
    def test_version_constant(self):
        self.assertEqual(SCHEMA_VERSION, "1.0")

    def test_every_contract_carries_version(self):
        contracts = [
            _evidence(),
            _finding(),
            Asset(asset_id="asset-1", kind="host"),
            Verdict(finding_id="finding-1", verdict="attack", confidence="high"),
            PlanAction(action="block_ip", target="10.0.0.1"),
            Plan(plan_id="plan-1", finding_id="finding-1"),
            Plan(
                plan_id="plan-1",
                finding_id="finding-1",
                actions=(PlanAction(action="block_ip"),),
            ),
        ]
        for contract in contracts:
            self.assertEqual(contract.to_dict()["schema_version"], SCHEMA_VERSION)

    def test_from_dict_rejects_unknown_version(self):
        data = _evidence().to_dict()
        data["schema_version"] = "0.9"
        with self.assertRaises(ValueError):
            Evidence.from_dict(data)


class DeterministicIdTest(unittest.TestCase):
    def test_evidence_id_is_content_derived(self):
        args = dict(
            source="detect", kind="rule_hit", tool="rules",
            tool_version="1.0", input_hash="sha256:abc",
        )
        self.assertEqual(make_evidence_id(**args), make_evidence_id(**args))
        changed = dict(args, input_hash="sha256:def")
        self.assertNotEqual(make_evidence_id(**args), make_evidence_id(**changed))

    def test_evidence_id_covers_tool_and_version(self):
        base = dict(source="detect", kind="rule_hit", tool="rules",
                    tool_version="1.0", input_hash="sha256:abc")
        self.assertNotEqual(
            make_evidence_id(**base), make_evidence_id(**dict(base, tool="yara"))
        )
        self.assertNotEqual(
            make_evidence_id(**base),
            make_evidence_id(**dict(base, tool_version="2.0")),
        )

    def test_finding_id_is_content_derived(self):
        args = dict(
            asset_id="asset-1", source="detect", category="暴力破解",
            severity="high", evidence=("ev-1",),
        )
        self.assertEqual(make_finding_id(**args), make_finding_id(**args))
        changed = dict(args, evidence=("ev-1", "ev-2"))
        self.assertNotEqual(make_finding_id(**args), make_finding_id(**changed))

    def test_finding_id_covers_severity_and_cve(self):
        base = dict(asset_id="asset-1", source="detect", category="RCE",
                    severity="high", evidence=("ev-1",))
        self.assertNotEqual(
            make_finding_id(**base), make_finding_id(**dict(base, severity="low"))
        )
        self.assertNotEqual(
            make_finding_id(**base),
            make_finding_id(**dict(base, cve="CVE-2026-0001")),
        )


class SerializationTest(unittest.TestCase):
    def test_evidence_roundtrip(self):
        evidence = _evidence()
        data = evidence.to_dict()
        self.assertIsInstance(data["summary"], str)
        self.assertEqual(Evidence.from_dict(data), evidence)

    def test_finding_evidence_is_id_list(self):
        finding = _finding(evidence=("ev-1", "ev-2"))
        data = finding.to_dict()
        self.assertEqual(data["evidence"], ["ev-1", "ev-2"])
        self.assertEqual(Finding.from_dict(data), finding)

    def test_plan_roundtrip_with_actions(self):
        plan = Plan(
            plan_id="plan-1",
            finding_id="finding-1",
            actions=(
                PlanAction(
                    action="block_ip", target="10.0.0.1",
                    command_text="iptables -I INPUT -s 10.0.0.1 -j DROP",
                    rollback="iptables -D INPUT -s 10.0.0.1 -j DROP",
                ),
            ),
        )
        data = plan.to_dict()
        self.assertIsInstance(data["actions"], list)
        self.assertEqual(Plan.from_dict(data), plan)


class EvidenceTraceabilityTest(unittest.TestCase):
    def test_requires_tool_version_and_input_hash(self):
        for field in ("tool", "tool_version", "input_hash"):
            with self.assertRaises(ValueError):
                _evidence(**{field: ""})

    def test_summary_is_bounded_preview(self):
        _evidence(summary="x" * 400)
        with self.assertRaises(ValueError):
            _evidence(summary="x" * 401)


class VocabularyTest(unittest.TestCase):
    def test_finding_requires_evidence(self):
        with self.assertRaises(ValueError):
            _finding(evidence=())

    def test_invalid_verification_status_rejected(self):
        with self.assertRaises(ValueError):
            _evidence(verification_status="MAYBE")

    def test_invalid_verdict_rejected(self):
        with self.assertRaises(ValueError):
            Verdict(finding_id="finding-1", verdict="maybe", confidence="high")

    def test_verdict_requires_finding_reference(self):
        with self.assertRaises(ValueError):
            Verdict(finding_id="", verdict="attack", confidence="high")
        self.assertEqual(
            Verdict(finding_id="finding-1", verdict="attack", confidence="high")
            .from_dict(Verdict(finding_id="finding-1", verdict="attack",
                               confidence="high").to_dict())
            .finding_id,
            "finding-1",
        )

    def test_verdicts_are_the_existing_vocabulary(self):
        for verdict in ("attack", "benign", "unknown"):
            self.assertEqual(
                Verdict(finding_id="f", verdict=verdict, confidence="high").verdict,
                verdict,
            )


class DryRunGuardTest(unittest.TestCase):
    def test_plan_is_dry_run_only(self):
        with self.assertRaises(ValueError):
            Plan(plan_id="plan-1", finding_id="finding-1", dry_run=False)
        self.assertTrue(Plan(plan_id="plan-1", finding_id="finding-1").dry_run)

    def test_action_requires_human_approval(self):
        with self.assertRaises(ValueError):
            PlanAction(action="block_ip", requires_approval=False)
        self.assertTrue(PlanAction(action="block_ip").requires_approval)

    def test_advisory_and_ticket_actions_preserve_existing_levels(self):
        for action, level in (("none", "L0"), ("create_ticket", "L2"), ("notify", "L2")):
            with self.subTest(action=action):
                item = PlanAction(action=action, level=level, requires_approval=False)
                plan = Plan(plan_id="p", finding_id="f", actions=(item,), approval_level=level)
                self.assertEqual(Plan.from_dict(plan.to_dict()), plan)

    def test_unapproved_command_or_disruptive_action_rejected(self):
        for action, level, command in (("block_ip", "L2", ""), ("create_ticket", "L2", "rm -rf /")):
            with self.subTest(action=action, command=command):
                with self.assertRaises(ValueError):
                    PlanAction(action=action, level=level, command_text=command, requires_approval=False)

    def test_requires_approval_must_be_bool(self):
        # 非布尔（1/"yes"/0）不得冒充免审批或需审批，必须显式布尔。
        for action, level, value in (
            ("block_ip", "L1", 1),
            ("block_ip", "L1", "yes"),
            ("none", "L0", 0),
        ):
            with self.subTest(action=action, value=value):
                with self.assertRaises(ValueError):
                    PlanAction(action=action, level=level, requires_approval=value)

    def test_dry_run_must_be_bool(self):
        for value in (1, "yes"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    Plan(plan_id="p", finding_id="f", dry_run=value)

    def test_plan_cannot_mislabel_disruptive_action_as_advisory(self):
        with self.assertRaises(ValueError):
            Plan(plan_id="p", finding_id="f", approval_level="L0", actions=(PlanAction(action="block_ip"),))


class VocabularyStrictnessTest(unittest.TestCase):
    def test_free_text_fields_are_vocabularies(self):
        with self.assertRaises(ValueError):
            _finding(severity="SUPER_HIGH")
        with self.assertRaises(ValueError):
            _finding(confidence="certain")
        with self.assertRaises(ValueError):
            Asset(asset_id="a", kind="host", criticality="catastrophic")
        with self.assertRaises(ValueError):
            Verdict(finding_id="f", verdict="attack", confidence="very")

    def test_known_vocabulary_values_accepted(self):
        for severity in ("critical", "high", "medium", "low", "info", "unknown"):
            self.assertEqual(_finding(severity=severity).severity, severity)
        for level in ("critical", "high", "medium", "low", "unknown"):
            self.assertEqual(
                Asset(asset_id="a", kind="host", criticality=level).criticality, level
            )

    def test_timestamps_require_iso_with_timezone(self):
        _finding(timestamp="2026-12-14T10:00:00Z")
        _finding(timestamp="2026-12-14T10:00:00+08:00")
        _finding(timestamp="")  # 未填写允许
        for bad in ("2026-12-14 10:00:00", "2026-12-14T10:00:00", "昨天", "171234"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    _finding(timestamp=bad)
                with self.assertRaises(ValueError):
                    _evidence(timestamp=bad)


class SerdeStrictnessTest(unittest.TestCase):
    def test_non_dict_input_is_value_error(self):
        for bad in ([], "x", None, 3):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    Evidence.from_dict(bad)

    def test_missing_required_field_is_value_error(self):
        data = _finding().to_dict()
        del data["asset_id"]
        with self.assertRaises(ValueError):
            Finding.from_dict(data)

    def test_unknown_field_is_value_error(self):
        data = _evidence().to_dict()
        data["surprise"] = True
        with self.assertRaises(ValueError):
            Evidence.from_dict(data)

    def test_tuple_field_rejects_string_and_null(self):
        data = _finding().to_dict()
        data["evidence"] = "ev-1"
        with self.assertRaises(ValueError):
            Finding.from_dict(data)
        data["evidence"] = None
        with self.assertRaises(ValueError):
            Finding.from_dict(data)

    def test_identifiers_string_does_not_become_char_tuple(self):
        data = Asset(asset_id="a", kind="host").to_dict()
        data["identifiers"] = "10.0.0.1"
        with self.assertRaises(ValueError):
            Asset.from_dict(data)

    def test_nested_dataclass_items_are_validated(self):
        data = Plan(
            plan_id="p", finding_id="f", actions=(PlanAction(action="block_ip"),)
        ).to_dict()
        data["actions"] = ["not-a-dict"]
        with self.assertRaises(ValueError):
            Plan.from_dict(data)


if __name__ == "__main__":
    unittest.main()