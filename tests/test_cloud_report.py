"""云配置检测报告渲染与合规参考映射单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.detect.cloud import CLOUD_RULES
from engine.reporting import render_cloud_html, render_cloud_markdown
from engine.reporting.compliance import (
    CONTROL_TITLES,
    build_cloud_compliance,
    cloud_category_controls,
)


def _report(findings=None) -> dict:
    return {
        "schema_version": "1.0",
        "generated_at": "2026-12-20T08:00:00+0000",
        "detector": {"rule_count": 7, "rules_fingerprint": "fp-cloud"},
        "summary": {
            "resources": 1, "findings": 1,
            "by_severity": {"high": 1}, "by_rule": {"public_storage": 1},
        },
        "findings": findings if findings is not None else [{
            "finding_id": "cf-1", "resource_key": "res-1",
            "rule_id": "public_storage", "category": "公共存储暴露",
            "severity": "high", "reason": "存储桶公网可访问",
            "evidence": "public=True", "provider": "generic",
            "account_id": "acct-demo", "resource_id": "bucket-logs-001",
            "resource_type": "storage_bucket",
            "verification_status": "UNCONFIRMED",
        }],
    }


class CloudComplianceTest(unittest.TestCase):
    def test_all_cloud_rule_categories_are_mapped(self):
        for rule in CLOUD_RULES:
            refs = cloud_category_controls(rule.category)
            self.assertTrue(refs, rule.category)
            for ref in refs:
                self.assertIn(ref, CONTROL_TITLES)

    def test_compliance_counts_findings_and_marks_unmapped(self):
        result = build_cloud_compliance([
            {"category": "公共存储暴露"},
            {"category": "存储未加密"},
            {"category": "未知类别"},
        ])
        self.assertIn("非合规结论", result["standard"])
        self.assertEqual(result["controls"]["8.1.4.2 访问控制"]["count"], 1)
        self.assertEqual(result["controls"]["8.1.4.8 数据保密性"]["count"], 2)
        self.assertEqual(result["unmapped_categories"], ["未知类别"])
        self.assertEqual(build_cloud_compliance([])["controls"], {})


class CloudReportRenderTest(unittest.TestCase):
    def test_html_shows_findings_and_compliance(self):
        page = render_cloud_html(_report())
        self.assertIn("Sec-AI 云配置检测报告", page)
        self.assertIn("generic/acct-demo/bucket-logs-001（storage_bucket）", page)
        self.assertIn("存储桶公网可访问", page)
        self.assertIn("UNCONFIRMED", page)
        self.assertIn("fp-cloud", page)
        self.assertIn("合规参考映射", page)
        self.assertIn("8.1.4.2 访问控制", page)
        self.assertIn("非合规结论", page)
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)

    def test_html_escapes_dynamic_text(self):
        report = _report()
        report["findings"][0]["reason"] = "<script>alert(1)</script>"
        report["findings"][0]["evidence"] = "<b>x</b>"
        page = render_cloud_html(report)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertNotIn("<b>x</b>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", page)

    def test_empty_html_renders(self):
        report = _report(findings=[])
        report["summary"] = {"resources": 0, "findings": 0}
        page = render_cloud_html(report)
        self.assertIn("无发现", page)
        self.assertIn("无映射", page)

    def test_target_without_account_shows_dash(self):
        report = _report()
        report["findings"][0]["account_id"] = ""
        report["findings"][0]["resource_type"] = ""
        page = render_cloud_html(report)
        self.assertIn("generic/-/bucket-logs-001", page)
        self.assertNotIn("generic/-/bucket-logs-001（", page)

    def test_markdown_shows_findings_and_compliance(self):
        page = render_cloud_markdown(_report())
        self.assertIn("# Sec-AI 云配置检测报告", page)
        self.assertIn("| 级别 | 类别 | 理由 | 依据 | 资源 | 发现 ID | 验证状态 |", page)
        self.assertIn("存储桶公网可访问", page)
        self.assertIn("UNCONFIRMED", page)
        self.assertIn("## 合规参考映射", page)
        self.assertIn("- 8.1.4.8 数据保密性：1 条（公共存储暴露）", page)
        self.assertIn("非合规结论", page)

    def test_markdown_escapes_pipe_and_html(self):
        report = _report()
        report["findings"][0]["reason"] = "<b>x</b>|y"
        report["findings"][0]["evidence"] = "<i>r</i>|z"
        page = render_cloud_markdown(report)
        self.assertNotIn("<b>x</b>", page)
        self.assertNotIn("<i>r</i>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;\\|y", page)
        self.assertIn("&lt;i&gt;r&lt;/i&gt;\\|z", page)

    def test_empty_markdown_renders(self):
        report = _report(findings=[])
        report["summary"] = {"resources": 0, "findings": 0}
        page = render_cloud_markdown(report)
        self.assertIn("无发现", page)
        self.assertIn("无映射", page)


class CloudReportCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_cloud_cli_writes_html_and_markdown(self):
        with tempfile.TemporaryDirectory() as td:
            html_path = Path(td) / "report.html"
            md_path = Path(td) / "report.md"
            code, _, _ = self._run([
                "cloud", "examples/cloud-resources.jsonl",
                "--out-html", str(html_path), "--out-md", str(md_path),
            ])
            self.assertEqual(code, 1)
            self.assertIn("Sec-AI 云配置检测报告",
                          html_path.read_text(encoding="utf-8"))
            self.assertIn("公共存储暴露",
                          md_path.read_text(encoding="utf-8"))
            code, out, _ = self._run([
                "cloud", "examples/cloud-resources.jsonl", "--json"])
            report = json.loads(out)
            self.assertIn("compliance", report)

    def test_cloud_cli_bad_report_path_returns_usage(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "missing-dir" / "report.html"
            code, _, err = self._run([
                "cloud", "examples/cloud-resources.jsonl", "--out-html", str(bad)])
        self.assertEqual(code, 2)
        self.assertIn("报告写入失败", err)


if __name__ == "__main__":
    unittest.main()
