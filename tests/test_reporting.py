"""元数据报告（JSON/HTML）单测：只含元数据与契约证据摘要，HTML 转义。"""
from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from engine.config import load
from engine.detect.detector import Detector
from engine.ingest.ingest import Alert
from engine.pipeline import Pipeline
from engine.reporting import build_report, render_html, render_markdown
from engine.reporting.compliance import (
    CATEGORY_CONTROLS,
    CONTROL_TITLES,
    build_compliance,
    category_controls,
)


class _Backend:
    name = "fake"

    def __init__(self, verdict="attack"):
        self.verdict = verdict

    def adjudicate(self, alert):
        from engine.adjudicate.adjudicator import Adjudication

        return Adjudication(
            self.verdict, "medium", "", "模型研判", self.name, 100
        )


def _pipeline(verdict="attack") -> Pipeline:
    from engine.adjudicate.adjudicator import RuleFirstAdjudicator

    detector = Detector()
    adjudicator = RuleFirstAdjudicator(detector, _Backend(verdict))
    return Pipeline(detector=detector, adjudicator=adjudicator, config=load({}))


def _event(pipeline, msg, index=1):
    return pipeline.process(Alert(index, "sshd", "high", "2026-12-20T10:00:00Z", msg, msg))


class BuildReportTest(unittest.TestCase):
    def test_summary_counts_and_detector(self):
        pipeline = _pipeline("attack")
        detector = pipeline.detector
        events = [
            _event(pipeline, "Failed password for root from 1.2.3.4", 1),
            _event(pipeline, "cron job started", 2),
        ]
        report = build_report(events, detector=detector)
        self.assertEqual(report["summary"]["total"], 2)
        self.assertEqual(report["summary"]["verdicts"]["attack"], 2)
        self.assertEqual(
            report["summary"]["detector"]["rule_count"], detector.count)
        self.assertEqual(
            report["summary"]["detector"]["rules_fingerprint"],
            detector.fingerprint)
        self.assertTrue(report["summary"]["plans"]["dry_run_all"])
        self.assertEqual(len(report["events"]), 2)

    def test_no_raw_message_in_report(self):
        pipeline = _pipeline("attack")
        event = _event(pipeline, "login password=hunter2 failed from 1.2.3.4")
        report = build_report([event])
        text = json.dumps(report, ensure_ascii=False)
        self.assertNotIn("hunter2", text)
        self.assertNotIn("message", report["events"][0]["alert"])
        # 证据只带脱敏摘要与哈希
        self.assertTrue(all("input_hash" in ev for ev in report["events"][0]["evidence"]))

    def test_benign_has_no_finding_or_plan(self):
        pipeline = _pipeline("benign")
        report = build_report([_event(pipeline, "Accepted publickey for root")])
        row = report["events"][0]
        self.assertIsNone(row["finding"])
        self.assertIsNone(row["plan"])
        self.assertEqual(report["summary"]["verdicts"]["benign"], 1)

    def test_rows_include_contract_asset_and_verdict(self):
        pipeline = _pipeline("attack")
        event = _event(pipeline, "Failed password for root from 1.2.3.4")
        report = build_report([event])
        row = report["events"][0]
        self.assertEqual(row["asset"], event.contracts().asset.to_dict())
        self.assertTrue(row["asset"]["asset_id"].startswith("asset-"))
        self.assertEqual(row["verdict"]["verification_status"], "UNKNOWN")
        self.assertEqual(row["verdict"]["verdict"], "attack")
        self.assertEqual(row["finding"]["verification_status"], "UNCONFIRMED")
        self.assertEqual(row["verdict"]["reason"],
                         event.contracts().verdict.reason)

    def test_benign_verdict_contract_has_no_finding(self):
        pipeline = _pipeline("benign")
        report = build_report([_event(pipeline, "Accepted publickey for root")])
        row = report["events"][0]
        self.assertEqual(row["verdict"]["verdict"], "benign")
        self.assertEqual(row["verdict"]["verification_status"], "UNKNOWN")
        self.assertIsNone(row["finding"])

    def test_summary_counts_verification_statuses(self):
        pipeline = _pipeline("attack")
        report = build_report(
            [_event(pipeline, "Failed password for root from 1.2.3.4")]
        )
        verification = report["summary"]["verification"]
        self.assertEqual(verification["verdicts"], {"UNKNOWN": 1})
        self.assertEqual(verification["findings"], {"UNCONFIRMED": 1})
        self.assertEqual(verification["evidence"], {"UNKNOWN": 3})
        benign = build_report(
            [_event(_pipeline("benign"), "Accepted publickey for root")]
        )
        self.assertEqual(benign["summary"]["verification"]["findings"], {})


class ComplianceMappingTest(unittest.TestCase):
    def test_all_default_rule_categories_are_mapped_or_explicitly_benign(self):
        detector = Detector()
        categories = {rule.category for rule in detector.rules_snapshot}
        self.assertTrue(categories.issubset(set(CATEGORY_CONTROLS)))
        for category in categories:
            refs = category_controls(category)
            for ref in refs:
                self.assertIn(ref, CONTROL_TITLES)
            if category != "正常公钥登录":
                self.assertTrue(refs, category)

    def test_unknown_category_is_unmapped_not_guessed(self):
        self.assertEqual(category_controls("未知类别"), ())
        result = build_compliance([
            {"verdict": {"verdict": "attack", "category": "未知类别"}},
        ])
        self.assertEqual(result["controls"], {})
        self.assertEqual(result["unmapped_categories"], ["未知类别"])

    def test_report_compliance_counts_only_attack_rows(self):
        pipeline = _pipeline("attack")
        report = build_report(
            [_event(pipeline, "Failed password for root from 1.2.3.4")],
            detector=pipeline.detector,
        )
        compliance = report["compliance"]
        self.assertIn("等保 2.0", compliance["standard"])
        self.assertIn("非合规结论", compliance["standard"])
        control = compliance["controls"]["8.1.4.1 身份鉴别"]
        self.assertEqual(control["count"], 1)
        self.assertEqual(control["categories"], ["暴力破解"])
        self.assertIn("8.1.4.4 入侵防范", compliance["controls"])
        benign = build_report(
            [_event(_pipeline("benign"), "Accepted publickey for root")]
        )
        self.assertEqual(benign["compliance"]["controls"], {})
        self.assertEqual(benign["compliance"]["unmapped_categories"], [])


class RenderHtmlTest(unittest.TestCase):
    def test_html_escapes_alert_and_is_self_contained(self):
        pipeline = _pipeline("attack")
        event = _event(pipeline, "<script>alert(1)</script> password=hunter2")
        report = build_report([event])
        # 报告元数据字段同样必须转义
        report["events"][0]["alert"]["source"] = "<script>alert(1)</script>"
        page = render_html(report)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertNotIn("hunter2", page)
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)
        self.assertIn("Sec-AI 研判报告", page)
        self.assertIn("干跑", page)

    def test_empty_report_renders(self):
        page = render_html(build_report([]))
        self.assertIn("无事件", page)

    def test_html_shows_asset_and_verification_status(self):
        pipeline = _pipeline("attack")
        event = _event(pipeline, "Failed password for root from 1.2.3.4")
        report = build_report([event])
        page = render_html(report)
        self.assertIn(report["events"][0]["asset"]["asset_id"], page)
        self.assertIn("UNCONFIRMED", page)
        self.assertIn("验证状态", page)
        self.assertIn("资产", page)
        self.assertIn("验证状态：Verdict UNKNOWN×1 · Finding UNCONFIRMED×1", page)

    def test_html_shows_escaped_evidence_summaries(self):
        pipeline = _pipeline("attack")
        event = _event(pipeline, "Failed password for root from 1.2.3.4")
        report = build_report([event])
        ev = report["events"][0]["evidence"][0]
        page = render_html(report)
        self.assertIn("证据摘要", page)
        self.assertIn(ev["evidence_id"], page)
        self.assertIn("来源=sshd", page)
        report["events"][0]["evidence"][0]["summary"] = "<script>x</script>|y"
        page = render_html(report)
        self.assertNotIn("<script>x</script>", page)
        self.assertIn("&lt;script&gt;x&lt;/script&gt;|y", page)

    def test_html_shows_compliance_reference_mapping(self):
        pipeline = _pipeline("attack")
        report = build_report(
            [_event(pipeline, "Failed password for root from 1.2.3.4")]
        )
        page = render_html(report)
        self.assertIn("合规参考映射", page)
        self.assertIn("8.1.4.1 身份鉴别", page)
        self.assertIn("非合规结论", page)
        self.assertIn("无映射", render_html(build_report([])))
        report["compliance"]["controls"]["8.1.4.1 身份鉴别"]["categories"] = [
            "<script>x</script>"
        ]
        page = render_html(report)
        self.assertNotIn("<script>x</script>", page)
        self.assertIn("&lt;script&gt;x&lt;/script&gt;", page)


class RenderMarkdownTest(unittest.TestCase):
    def test_markdown_contains_summary_table_and_contract_fields(self):
        pipeline = _pipeline("attack")
        report = build_report(
            [_event(pipeline, "Failed password for root from 1.2.3.4")],
            detector=pipeline.detector,
        )
        page = render_markdown(report)
        self.assertIn("# Sec-AI 研判报告", page)
        self.assertIn("## 汇总", page)
        self.assertIn("| # | 来源 | 资产 |", page)
        self.assertIn(report["events"][0]["asset"]["asset_id"], page)
        self.assertIn("UNCONFIRMED", page)
        self.assertIn("attack", page)
        self.assertIn(pipeline.detector.fingerprint, page)
        self.assertIn("干跑", page)
        self.assertIn("- 验证状态：Verdict UNKNOWN×1 · Finding UNCONFIRMED×1", page)
        self.assertNotIn("hunter2", page)

    def test_markdown_escapes_pipe_and_html(self):
        pipeline = _pipeline("attack")
        report = build_report([_event(pipeline, "password=hunter2 failed")])
        report["events"][0]["alert"]["source"] = "<script>alert(1)</script>|x"
        page = render_markdown(report)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertIn("\\|", page)
        self.assertNotIn("hunter2", page)

    def test_empty_report_markdown(self):
        page = render_markdown(build_report([]))
        self.assertIn("无事件", page)
        self.assertIn("无证据", page)

    def test_markdown_includes_evidence_summaries(self):
        pipeline = _pipeline("attack")
        report = build_report(
            [_event(pipeline, "Failed password for root from 1.2.3.4")]
        )
        ev = report["events"][0]["evidence"][0]
        page = render_markdown(report)
        self.assertIn("## 证据摘要", page)
        self.assertIn(ev["evidence_id"], page)
        self.assertIn("来源=sshd", page)
        report["events"][0]["evidence"][0]["summary"] = "<b>x</b>|y"
        page = render_markdown(report)
        self.assertNotIn("<b>x</b>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;\\|y", page)

    def test_markdown_includes_compliance_reference_mapping(self):
        pipeline = _pipeline("attack")
        report = build_report(
            [_event(pipeline, "Failed password for root from 1.2.3.4")]
        )
        page = render_markdown(report)
        self.assertIn("## 合规参考映射", page)
        self.assertIn("- 8.1.4.1 身份鉴别：1 件（暴力破解）", page)
        self.assertIn("非合规结论", page)
        self.assertIn("无映射", render_markdown(build_report([])))
        report["compliance"]["controls"]["8.1.4.1 身份鉴别"]["categories"] = [
            "<b>x</b>|y"
        ]
        page = render_markdown(report)
        self.assertNotIn("<b>x</b>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;\\|y", page)


class ReportCliTest(unittest.TestCase):
    def _run(self, argv, stdin=""):
        from unittest import mock

        from engine import main

        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(stdin)), \
                redirect_stdout(out), redirect_stderr(err):
            code = main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_report_cli_writes_json_and_html(self):
        with tempfile.TemporaryDirectory() as tmp:
            alerts = Path(tmp) / "alerts.jsonl"
            alerts.write_text(
                '{"source": "auth", "severity": "high", '
                '"message": "Failed password for root from 1.2.3.4"}\n',
                encoding="utf-8",
            )
            out_json = Path(tmp) / "report.json"
            out_html = Path(tmp) / "report.html"
            code, out, err = self._run([
                "report", str(alerts), "--backend", "cpu",
                "--out-json", str(out_json), "--out-html", str(out_html),
            ])
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            report = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["total"], 1)
            self.assertIn("Sec-AI 研判报告", out_html.read_text(encoding="utf-8"))

    def test_report_cli_prints_json_by_default(self):
        code, out, _ = self._run([
            "report", "-", "--backend", "cpu"],
            stdin="Failed password for root from 1.2.3.4\n")
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertEqual(report["summary"]["verdicts"]["attack"], 1)

    def test_report_cli_missing_input(self):
        code, _, err = self._run(["report", "/nonexistent/alerts.jsonl"])
        self.assertEqual(code, 2)
        self.assertIn("错误", err)

    def test_report_cli_writes_markdown(self):
        with tempfile.TemporaryDirectory() as tmp:
            alerts = Path(tmp) / "alerts.jsonl"
            alerts.write_text(
                '{"source": "auth", "severity": "high", '
                '"message": "Failed password for root from 1.2.3.4"}\n',
                encoding="utf-8",
            )
            out_md = Path(tmp) / "report.md"
            code, out, _ = self._run([
                "report", str(alerts), "--backend", "cpu",
                "--out-md", str(out_md),
            ])
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            page = out_md.read_text(encoding="utf-8")
            self.assertIn("# Sec-AI 研判报告", page)
            self.assertIn("attack", page)


if __name__ == "__main__":
    unittest.main()
