"""证据层测试：ID 与内容一致性、去重、状态聚合与finding声明比对。"""
import unittest

from engine.contracts import Evidence, Finding, make_evidence_id
from engine.evidence import aggregate_status, build_evidence_book


def _ev(*, source="detect", kind="rule_hit", tool="rules", tool_version="1",
        input_hash="sha256:x", status="CONFIRMED", summary=""):
    return Evidence(
        evidence_id=make_evidence_id(
            source=source, kind=kind, tool=tool, tool_version=tool_version,
            input_hash=input_hash,
        ),
        source=source, kind=kind, tool=tool, tool_version=tool_version,
        input_hash=input_hash, summary=summary, verification_status=status,
    )


def _finding(evidence_ids, *, fid="f1", status="UNKNOWN"):
    return Finding(
        finding_id=fid, asset_id="asset-1", source="detect", category="暴力破解",
        cve="", severity="high", evidence=tuple(evidence_ids),
        verification_status=status,
    )


class EvidenceIntegrityTest(unittest.TestCase):
    def test_derived_id_accepted(self):
        book = build_evidence_book(evidences=[_ev()])
        self.assertEqual(len(book.evidences), 1)

    def test_tampered_id_rejected(self):
        good = _ev()
        bad = Evidence(
            evidence_id="ev-0000000000000000", source=good.source, kind=good.kind,
            tool=good.tool, tool_version=good.tool_version, input_hash=good.input_hash,
        )
        with self.assertRaises(ValueError) as ctx:
            build_evidence_book(evidences=[bad])
        self.assertIn("ID", str(ctx.exception))

    def test_dedupes_identical(self):
        ev = _ev()
        self.assertEqual(len(build_evidence_book(evidences=[ev, ev]).evidences), 1)


class StatusAggregationTest(unittest.TestCase):
    def test_confirmed_wins(self):
        self.assertEqual(aggregate_status(["UNCONFIRMED", "CONFIRMED"]), "CONFIRMED")

    def test_likely_over_unconfirmed(self):
        self.assertEqual(aggregate_status(["UNCONFIRMED", "LIKELY"]), "LIKELY")

    def test_all_not_affected(self):
        self.assertEqual(aggregate_status(["NOT_AFFECTED", "NOT_AFFECTED"]), "NOT_AFFECTED")

    def test_unconfirmed(self):
        self.assertEqual(aggregate_status(["UNCONFIRMED", "UNKNOWN"]), "UNCONFIRMED")

    def test_empty_is_unknown(self):
        self.assertEqual(aggregate_status([]), "UNKNOWN")


class BuildBookTest(unittest.TestCase):
    def test_view_status_from_evidence(self):
        ev = _ev(status="LIKELY")
        book = build_evidence_book(evidences=[ev], findings=[_finding([ev.evidence_id])])
        view = book.views[0]
        self.assertEqual(view.finding_id, "f1")
        self.assertEqual(view.status, "LIKELY")
        self.assertEqual(view.missing, ())

    def test_missing_evidence_reported(self):
        with self.assertRaises(ValueError) as ctx:
            build_evidence_book(evidences=[_ev()], findings=[_finding(["ev-9"])])
        self.assertIn("ev-9", str(ctx.exception))

    def test_mismatch_flagged(self):
        ev = _ev(status="LIKELY")
        book = build_evidence_book(
            evidences=[ev], findings=[_finding([ev.evidence_id], status="CONFIRMED")]
        )
        self.assertEqual(len(book.inconsistencies), 1)
        self.assertIn("f1", book.inconsistencies[0])

    def test_match_not_flagged(self):
        ev = _ev(status="CONFIRMED")
        book = build_evidence_book(
            evidences=[ev], findings=[_finding([ev.evidence_id], status="CONFIRMED")]
        )
        self.assertEqual(book.inconsistencies, ())


if __name__ == "__main__":
    unittest.main()
