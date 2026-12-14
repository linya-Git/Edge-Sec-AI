"""契约报告单测：统计口径、空状态、排序、转义与孤立研判提示。"""
from __future__ import annotations

import unittest

from engine.contracts import Finding, Verdict
from engine.contracts.reporting import DISCLAIMER, render_markdown, summarize_findings


def _finding(fid="f1", severity="high", status="CONFIRMED", category="SQL注入"):
    return Finding(
        finding_id=fid, asset_id="asset-1", source="detect", category=category,
        cve="", severity=severity, evidence=("ev-1",),
        verification_status=status,
    )


def _verdict(fid="f1", verdict="attack"):
    return Verdict(finding_id=fid, verdict=verdict, confidence="high")


class SummarizeTest(unittest.TestCase):
    def test_counts_and_orphans(self):
        findings = [
            _finding("f1", "high", "CONFIRMED"),
            _finding("f2", "low", "UNKNOWN"),
        ]
        verdicts = [_verdict("f1", "attack"), _verdict("f2", "benign"), _verdict("f9", "unknown")]
        summary = summarize_findings(findings, verdicts)
        self.assertEqual(summary["findings"], 2)
        self.assertEqual(summary["verdicts"], 3)
        self.assertEqual(summary["by_severity"]["high"], 1)
        self.assertEqual(summary["by_severity"]["low"], 1)
        self.assertEqual(summary["by_verification"]["CONFIRMED"], 1)
        self.assertEqual(summary["by_verdict"]["attack"], 1)
        self.assertEqual(summary["by_verdict"]["benign"], 1)
        self.assertEqual(summary["orphan_verdicts"], 1)

    def test_accepts_plain_dicts(self):
        summary = summarize_findings([_finding().to_dict()], [_verdict().to_dict()])
        self.assertEqual(summary["findings"], 1)
        self.assertEqual(summary["orphan_verdicts"], 0)


class RenderTest(unittest.TestCase):
    def test_empty_state(self):
        text = render_markdown([], [], generated_at="2026-12-14 12:00:00")
        self.assertIn("未记录任何 Finding", text)
        self.assertIn(DISCLAIMER, text)

    def test_detail_rows_sorted_and_linked(self):
        findings = [_finding("f-low", "low"), _finding("f-crit", "critical")]
        verdicts = [_verdict("f-low", "benign"), _verdict("f-crit", "attack")]
        text = render_markdown(findings, verdicts)
        self.assertLess(text.index("`f-crit`"), text.index("`f-low`"))  # critical 在前
        self.assertIn("| attack |", text)
        self.assertIn("| 1 |", text)  # 证据数
        self.assertIn(DISCLAIMER, text)

    def test_pipe_in_category_is_escaped(self):
        text = render_markdown([_finding(category="A|B<c>")], [_verdict()])
        self.assertIn("A\\|B&lt;c&gt;", text)

    def test_orphan_notice(self):
        text = render_markdown([_finding("f1")], [_verdict("f1"), _verdict("f404")])
        self.assertIn("挂不到任何 Finding", text)

    def test_ledger_sections_render(self):
        from engine.contracts import Evidence
        from engine.findings import build_ledger

        evidence = Evidence(
            evidence_id="ev-1", source="detect", kind="rule_hit", tool="rules",
            tool_version="1", input_hash="sha256:x", verification_status="CONFIRMED",
        )
        a = _finding("f-a", status="CONFIRMED")
        b = Finding(
            finding_id="f-b", asset_id="asset-1", source="codescan", category="SQL注入",
            cve="", severity="high", evidence=("ev-1",), verification_status="CONFIRMED",
        )
        ledger = build_ledger(
            evidences=[evidence], findings=[a, b],
            verdicts=[_verdict("f-a", "attack"), _verdict("f-b", "attack")],
        )
        text = render_markdown([a, b], [_verdict("f-a"), _verdict("f-b")], ledger=ledger)
        self.assertIn("## 跨源关联", text)
        self.assertIn("codescan、detect", text)
        self.assertIn("## 一致性", text)
        self.assertIn("未发现 CONFIRMED 结论缺少 CONFIRMED 证据", text)

    def test_ledger_inconsistency_surfaced(self):
        from engine.contracts import Evidence
        from engine.findings import build_ledger

        evidence = Evidence(
            evidence_id="ev-1", source="detect", kind="rule_hit", tool="rules",
            tool_version="1", input_hash="sha256:x", verification_status="UNCONFIRMED",
        )
        finding = _finding("f1", status="CONFIRMED")
        ledger = build_ledger(evidences=[evidence], findings=[finding], verdicts=[_verdict("f1")])
        text = render_markdown([finding], [_verdict("f1")], ledger=ledger)
        self.assertIn("没有 CONFIRMED 证据支撑", text)


    def test_evidence_book_section(self):
        from engine.contracts import Evidence, make_evidence_id
        from engine.evidence import build_evidence_book

        ev_id = make_evidence_id(
            source="detect", kind="rule_hit", tool="rules",
            tool_version="1", input_hash="sha256:x",
        )
        evidence = Evidence(
            evidence_id=ev_id, source="detect", kind="rule_hit", tool="rules",
            tool_version="1", input_hash="sha256:x", verification_status="LIKELY",
        )
        finding = Finding(
            finding_id="f1", asset_id="asset-1", source="detect", category="SQL注入",
            cve="", severity="high", evidence=(ev_id,), verification_status="CONFIRMED",
        )
        book = build_evidence_book(evidences=[evidence], findings=[finding])
        text = render_markdown([finding], [_verdict("f1")], evidence_book=book)
        self.assertIn("## 证据聚合", text)
        self.assertIn("LIKELY 1", text)
        self.assertIn("声明与证据不符", text)


    def test_asset_names_in_report(self):
        finding = _finding("f1")
        text = render_markdown(
            [finding], [_verdict("f1")], asset_names={"asset-1": "web-01"}
        )
        self.assertIn("web-01", text)
        self.assertIn("资产清单 | 1 项（匹配 1）", text)


    def test_asset_names_unmatched_note(self):
        finding = _finding("f1")
        text = render_markdown(
            [finding], [_verdict("f1")], asset_names={"asset-9": "web-01"}
        )
        self.assertIn("匹配 0", text)
        self.assertIn("未匹配到任何派生资产", text)


    def test_plan_section(self):
        from engine.contracts import Plan, PlanAction

        action = PlanAction(
            action="block_ip", target="10.0.0.5", risk="high", level="L1",
            command_text="iptables -I INPUT -s 10.0.0.5 -j DROP",
        )
        plan = Plan(plan_id="plan-1", finding_id="f1", actions=(action,), approval_level="L1")
        text = render_markdown(
            [_finding("f1")], [_verdict("f1")], plans=[plan],
            plan_decisions={"plan-1": "needs_approval"},
        )
        self.assertIn("## 处置计划", text)
        self.assertIn("block_ip", text)
        self.assertIn("needs_approval", text)

    def test_plan_section_lists_every_action(self):
        from engine.contracts import Plan, PlanAction

        a1 = PlanAction(action="block_ip", target="10.0.0.5", risk="medium", level="L1")
        a2 = PlanAction(action="block_ip", target="10.0.0.6", risk="medium", level="L1")
        plan = Plan(plan_id="plan-2", finding_id="f1", actions=(a1, a2), approval_level="L1")
        text = render_markdown([_finding("f1")], [_verdict("f1")], plans=[plan])
        # 多动作计划每一条都要出现在报告里，不能只显示第一条
        self.assertIn("10.0.0.5", text)
        self.assertIn("10.0.0.6", text)

    def test_plan_section_empty(self):
        text = render_markdown([_finding("f1")], [_verdict("f1")], plans=[])
        self.assertIn("本批无处置计划", text)


if __name__ == "__main__":
    unittest.main()
