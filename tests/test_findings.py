"""Findings 账本：引用完整性、去重、跨源关联与「证据优先于结论」一致性检查。"""
import unittest

from engine.contracts import Asset, Evidence, Finding, Verdict
from engine.findings import build_ledger


def _asset(asset_id="asset-1"):
    return Asset(asset_id=asset_id, kind="host", name="srv")


def _evidence(evidence_id="ev-1", *, source="detect", status="CONFIRMED"):
    return Evidence(
        evidence_id=evidence_id, source=source, kind="rule_hit", tool="rules",
        tool_version="1", input_hash="sha256:x", verification_status=status,
    )


def _finding(finding_id="finding-1", *, asset_id="asset-1", source="rules",
             category="暴力破解", cve="", evidence=("ev-1",)):
    return Finding(
        finding_id=finding_id, asset_id=asset_id, source=source,
        category=category, cve=cve, severity="high", evidence=evidence,
    )


def _verdict(finding_id="finding-1", *, verdict="attack", status="CONFIRMED"):
    return Verdict(finding_id=finding_id, verdict=verdict, confidence="high",
                   verification_status=status)


class BuildLedgerTest(unittest.TestCase):
    def test_valid_ledger(self):
        ledger = build_ledger(
            assets=[_asset()], evidences=[_evidence()],
            findings=[_finding()], verdicts=[_verdict()],
        )
        self.assertEqual(len(ledger.findings), 1)
        self.assertEqual(ledger.findings[0].finding_id, "finding-1")
        self.assertEqual(ledger.inconsistencies, ())

    def test_dedupes_identical_objects(self):
        ledger = build_ledger(findings=[_finding(), _finding()])
        self.assertEqual(len(ledger.findings), 1)

    def test_rejects_conflicting_duplicate_finding(self):
        with self.assertRaises(ValueError):
            build_ledger(
                findings=[_finding(), Finding(
                    finding_id="finding-1", asset_id="asset-1", source="rules",
                    category="另一类", cve="", severity="high", evidence=("ev-1",),
                )]
            )

    def test_rejects_dangling_evidence_ref(self):
        with self.assertRaises(ValueError) as ctx:
            build_ledger(evidences=[_evidence()], findings=[_finding(evidence=("ev-9",))])
        self.assertIn("ev-9", str(ctx.exception))

    def test_rejects_dangling_asset_ref(self):
        with self.assertRaises(ValueError) as ctx:
            build_ledger(assets=[_asset()], findings=[_finding(asset_id="asset-9")])
        self.assertIn("asset-9", str(ctx.exception))

    def test_rejects_verdict_for_unknown_finding(self):
        with self.assertRaises(ValueError):
            build_ledger(findings=[_finding()], verdicts=[_verdict(finding_id="finding-9")])

    def test_rejects_conflicting_verdicts(self):
        with self.assertRaises(ValueError):
            build_ledger(
                findings=[_finding()],
                verdicts=[_verdict(verdict="attack"), _verdict(verdict="benign")],
            )

    def test_confirmed_verdict_needs_confirmed_evidence(self):
        ledger = build_ledger(
            evidences=[_evidence(status="UNCONFIRMED")],
            findings=[_finding()],
            verdicts=[_verdict(status="CONFIRMED")],
        )
        self.assertEqual(len(ledger.inconsistencies), 1)
        self.assertIn("finding-1", ledger.inconsistencies[0])

    def test_confirmed_verdict_with_confirmed_evidence_ok(self):
        ledger = build_ledger(
            evidences=[_evidence(status="CONFIRMED")],
            findings=[_finding()],
            verdicts=[_verdict(status="CONFIRMED")],
        )
        self.assertEqual(ledger.inconsistencies, ())

    def test_unconfirmed_verdict_not_flagged(self):
        ledger = build_ledger(
            evidences=[_evidence(status="UNCONFIRMED")],
            findings=[_finding()],
            verdicts=[_verdict(status="LIKELY")],
        )
        self.assertEqual(ledger.inconsistencies, ())


class CorrelationTest(unittest.TestCase):
    def test_multi_source_group(self):
        ledger = build_ledger(
            findings=[
                _finding("f-rules", source="rules", cve="CVE-2024-1", evidence=("ev-1",)),
                _finding("f-scan", source="codescan", cve="CVE-2024-1", evidence=("ev-1",)),
            ]
        )
        groups = ledger.multi_source_groups()
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0].sources, ("codescan", "rules"))
        self.assertEqual(set(groups[0].finding_ids), {"f-rules", "f-scan"})

    def test_single_source_not_grouped(self):
        ledger = build_ledger(findings=[_finding("f-rules", source="rules")])
        self.assertEqual(ledger.multi_source_groups(), ())

    def test_by_asset(self):
        ledger = build_ledger(
            findings=[_finding("f-1", asset_id="asset-1"), _finding("f-2", asset_id="asset-2")]
        )
        self.assertEqual([f.finding_id for f in ledger.by_asset("asset-1")], ["f-1"])
        self.assertEqual(ledger.by_asset("asset-9"), ())


if __name__ == "__main__":
    unittest.main()
