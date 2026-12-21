"""Web 访问日志检测报告渲染与合规参考映射单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.detect.web import WEB_RULES
from engine.reporting import render_web_html, render_web_markdown
from engine.reporting.compliance import (
    CONTROL_TITLES,
    build_web_compliance,
    web_category_controls,
)


def _report(findings=None) -> dict:
    return {
        "schema_version": "1.0",
        "generated_at": "2026-12-20T08:00:00+0000",
        "detector": {"rule_count": 6, "rules_fingerprint": "fp-web"},
        "summary": {
            "records": 1, "findings": 1,
            "by_severity": {"high": 1}, "by_rule": {"web_sqli_path": 1},
        },
        "findings": findings if findings is not None else [{
            "finding_id": "wf-1", "access_id": "web-1",
            "rule_id": "web_sqli_path", "category": "Web 注入特征",
            "severity": "high", "reason": "请求路径命中 SQL 注入特征",
            "evidence": "路径 /login?id=1%20OR%201=1 命中特征  or 1=1",
            "src_ip": "192.0.2.50", "method": "GET", "host": "portal.example",
            "path": "/login?id=1%20OR%201=1", "status": 200,
            "user_agent": "Mozilla/5.0",
            "verification_status": "UNCONFIRMED",
        }],
    }


class WebComplianceTest(unittest.TestCase):
    def test_all_web_rule_categories_are_mapped(self):
        for rule in WEB_RULES:
            refs = web_category_controls(rule.category)
            self.assertTrue(refs, rule.category)
            for ref in refs:
                self.assertIn(ref, CONTROL_TITLES)

    def test_compliance_counts_findings_and_marks_unmapped(self):
        result = build_web_compliance([
            {"category": "Web 注入特征"},
            {"category": "异常访问聚合"},
            {"category": "未知类别"},
        ])
        self.assertIn("非合规结论", result["standard"])
        self.assertEqual(result["controls"]["8.1.4.4 入侵防范"]["count"], 2)
        self.assertEqual(result["controls"]["8.1.4.3 安全审计"]["count"], 1)
        self.assertEqual(result["unmapped_categories"], ["未知类别"])
        self.assertEqual(build_web_compliance([])["controls"], {})


class WebReportRenderTest(unittest.TestCase):
    def test_html_shows_findings_and_compliance(self):
        page = render_web_html(_report())
        self.assertIn("Sec-AI Web 访问日志检测报告", page)
        self.assertIn("192.0.2.50 → GET portal.example/login?id=1%20OR%201=1", page)
        self.assertIn("请求路径命中 SQL 注入特征", page)
        self.assertIn("UNCONFIRMED", page)
        self.assertIn("fp-web", page)
        self.assertIn("合规参考映射", page)
        self.assertIn("8.1.4.4 入侵防范", page)
        self.assertIn("非合规结论", page)
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)

    def test_html_escapes_dynamic_text(self):
        report = _report()
        report["findings"][0]["reason"] = "<script>alert(1)</script>"
        report["findings"][0]["evidence"] = "<b>x</b>"
        report["findings"][0]["host"] = "<i>h</i>"
        page = render_web_html(report)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertNotIn("<b>x</b>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", page)
        self.assertNotIn("<i>h</i>", page)
        self.assertIn("&lt;i&gt;h&lt;/i&gt;", page)

    def test_empty_html_renders(self):
        report = _report(findings=[])
        report["summary"] = {"records": 0, "findings": 0}
        page = render_web_html(report)
        self.assertIn("无发现", page)
        self.assertIn("无映射", page)

    def test_aggregate_finding_renders_source_label(self):
        report = _report(findings=[{
            "finding_id": "wf-2", "access_id": "",
            "rule_id": "web_scan_404_aggregate", "category": "异常访问聚合",
            "severity": "high",
            "reason": "同一源地址访问多个不同路径均返回 404（疑似目录/路径扫描）",
            "evidence": "源 192.0.2.60 访问 10 个不同路径均返回 404（阈值 10）",
            "src_ip": "192.0.2.60", "method": "", "host": "",
            "path": "/p-0", "status": 404, "user_agent": "",
            "verification_status": "UNCONFIRMED",
        }])
        self.assertIn("源 192.0.2.60（聚合）", render_web_html(report))
        self.assertIn("源 192.0.2.60（聚合）", render_web_markdown(report))

    def test_long_path_is_clipped_in_target(self):
        report = _report()
        report["findings"][0]["path"] = "/" + "a" * 300
        page = render_web_html(report)
        self.assertIn("…", page)
        self.assertNotIn("a" * 200, page)

    def test_markdown_shows_findings_and_compliance(self):
        page = render_web_markdown(_report())
        self.assertIn("# Sec-AI Web 访问日志检测报告", page)
        self.assertIn("| 级别 | 类别 | 理由 | 依据 | 请求 | 发现 ID | 验证状态 |", page)
        self.assertIn("请求路径命中 SQL 注入特征", page)
        self.assertIn("UNCONFIRMED", page)
        self.assertIn("## 合规参考映射", page)
        self.assertIn("- 8.1.4.4 入侵防范：1 条（Web 注入特征）", page)
        self.assertIn("非合规结论", page)

    def test_markdown_escapes_pipe_and_html(self):
        report = _report()
        report["findings"][0]["reason"] = "<b>x</b>|y"
        report["findings"][0]["evidence"] = "<i>r</i>|z"
        page = render_web_markdown(report)
        self.assertNotIn("<b>x</b>", page)
        self.assertNotIn("<i>r</i>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;\\|y", page)
        self.assertIn("&lt;i&gt;r&lt;/i&gt;\\|z", page)

    def test_empty_markdown_renders(self):
        report = _report(findings=[])
        report["summary"] = {"records": 0, "findings": 0}
        page = render_web_markdown(report)
        self.assertIn("无发现", page)
        self.assertIn("无映射", page)


class WebReportCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_web_cli_writes_html_and_markdown(self):
        with tempfile.TemporaryDirectory() as td:
            html_path = Path(td) / "report.html"
            md_path = Path(td) / "report.md"
            code, _, _ = self._run([
                "web", "examples/web-access.jsonl",
                "--out-html", str(html_path), "--out-md", str(md_path),
            ])
            self.assertEqual(code, 1)
            self.assertIn("Sec-AI Web 访问日志检测报告",
                          html_path.read_text(encoding="utf-8"))
            self.assertIn("Web 注入特征",
                          md_path.read_text(encoding="utf-8"))
            code, out, _ = self._run([
                "web", "examples/web-access.jsonl", "--json"])
            report = json.loads(out)
            self.assertEqual(
                report["compliance"]["controls"]["8.1.4.4 入侵防范"]["count"], 2)

    def test_web_cli_bad_report_path_returns_usage(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "missing-dir" / "report.html"
            code, _, err = self._run([
                "web", "examples/web-access.jsonl", "--out-html", str(bad)])
        self.assertEqual(code, 2)
        self.assertIn("报告写入失败", err)


if __name__ == "__main__":
    unittest.main()
