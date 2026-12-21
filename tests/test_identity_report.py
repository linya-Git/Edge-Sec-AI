"""身份/账号快照检测报告渲染与合规参考映射单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.detect.identity import IDENTITY_RULES
from engine.reporting import render_identity_html, render_identity_markdown
from engine.reporting.compliance import (
    CONTROL_TITLES,
    build_identity_compliance,
    identity_category_controls,
)


def _report(findings=None) -> dict:
    return {
        "schema_version": "1.0",
        "generated_at": "2026-12-20T08:00:00+0000",
        "detector": {"rule_count": 6, "rules_fingerprint": "fp-identity"},
        "summary": {
            "identity_domains": 1, "users": 2, "findings": 1,
            "by_severity": {"high": 1}, "by_rule": {"weak_password_policy": 1},
        },
        "findings": findings if findings is not None else [{
            "finding_id": "idf-1", "identity_key": "idn-1",
            "rule_id": "weak_password_policy", "category": "弱口令策略",
            "severity": "high", "reason": "身份域口令最小长度低于安全基线",
            "evidence": "最小口令长度 6，低于 8",
            "domain": "hospital.example", "idp": "ldap",
            "verification_status": "UNCONFIRMED",
        }],
    }


class IdentityComplianceTest(unittest.TestCase):
    def test_all_identity_rule_categories_are_mapped(self):
        for rule in IDENTITY_RULES:
            refs = identity_category_controls(rule.category)
            self.assertTrue(refs, rule.category)
            for ref in refs:
                self.assertIn(ref, CONTROL_TITLES)

    def test_compliance_counts_findings_and_marks_unmapped(self):
        result = build_identity_compliance([
            {"category": "弱口令策略"},
            {"category": "通用/默认账号启用"},
            {"category": "未知类别"},
        ])
        self.assertIn("非合规结论", result["standard"])
        self.assertEqual(result["controls"]["8.1.4.1 身份鉴别"]["count"], 2)
        self.assertEqual(result["controls"]["8.1.4.2 访问控制"]["count"], 1)
        self.assertEqual(result["unmapped_categories"], ["未知类别"])
        self.assertEqual(build_identity_compliance([])["controls"], {})


class IdentityReportRenderTest(unittest.TestCase):
    def test_html_shows_findings_and_compliance(self):
        page = render_identity_html(_report())
        self.assertIn("Sec-AI 身份/账号快照检测报告", page)
        self.assertIn("hospital.example（ldap）", page)
        self.assertIn("身份域口令最小长度低于安全基线", page)
        self.assertIn("UNCONFIRMED", page)
        self.assertIn("fp-identity", page)
        self.assertIn("合规参考映射", page)
        self.assertIn("8.1.4.1 身份鉴别", page)
        self.assertIn("非合规结论", page)
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)

    def test_html_escapes_dynamic_text(self):
        report = _report()
        report["findings"][0]["reason"] = "<script>alert(1)</script>"
        report["findings"][0]["evidence"] = "<b>x</b>"
        page = render_identity_html(report)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertNotIn("<b>x</b>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", page)

    def test_empty_html_renders(self):
        report = _report(findings=[])
        report["summary"] = {"identity_domains": 0, "users": 0, "findings": 0}
        page = render_identity_html(report)
        self.assertIn("无发现", page)
        self.assertIn("无映射", page)

    def test_target_without_idp_shows_domain_only(self):
        report = _report()
        report["findings"][0]["idp"] = ""
        page = render_identity_html(report)
        self.assertIn("hospital.example", page)
        self.assertNotIn("hospital.example（）", page)

    def test_markdown_shows_findings_and_compliance(self):
        page = render_identity_markdown(_report())
        self.assertIn("# Sec-AI 身份/账号快照检测报告", page)
        self.assertIn("| 级别 | 类别 | 理由 | 依据 | 身份域 | 发现 ID | 验证状态 |", page)
        self.assertIn("最小口令长度 6，低于 8", page)
        self.assertIn("UNCONFIRMED", page)
        self.assertIn("## 合规参考映射", page)
        self.assertIn("- 8.1.4.1 身份鉴别：1 条（弱口令策略）", page)
        self.assertIn("非合规结论", page)

    def test_markdown_escapes_pipe_and_html(self):
        report = _report()
        report["findings"][0]["reason"] = "<b>x</b>|y"
        report["findings"][0]["evidence"] = "<i>r</i>|z"
        page = render_identity_markdown(report)
        self.assertNotIn("<b>x</b>", page)
        self.assertNotIn("<i>r</i>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;\\|y", page)
        self.assertIn("&lt;i&gt;r&lt;/i&gt;\\|z", page)

    def test_empty_markdown_renders(self):
        report = _report(findings=[])
        report["summary"] = {"identity_domains": 0, "users": 0, "findings": 0}
        page = render_identity_markdown(report)
        self.assertIn("无发现", page)
        self.assertIn("无映射", page)


class IdentityReportCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_identity_cli_writes_html_and_markdown(self):
        with tempfile.TemporaryDirectory() as td:
            html_path = Path(td) / "report.html"
            md_path = Path(td) / "report.md"
            code, _, _ = self._run([
                "identity", "examples/identity-snapshots.jsonl",
                "--out-html", str(html_path), "--out-md", str(md_path),
            ])
            self.assertEqual(code, 1)
            self.assertIn("Sec-AI 身份/账号快照检测报告",
                          html_path.read_text(encoding="utf-8"))
            self.assertIn("弱口令策略",
                          md_path.read_text(encoding="utf-8"))
            code, out, _ = self._run([
                "identity", "examples/identity-snapshots.jsonl", "--json"])
            report = json.loads(out)
            self.assertIn("compliance", report)
            self.assertEqual(
                report["compliance"]["controls"]["8.1.4.1 身份鉴别"]["count"], 4)

    def test_identity_cli_bad_report_path_returns_usage(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "missing-dir" / "report.html"
            code, _, err = self._run([
                "identity", "examples/identity-snapshots.jsonl",
                "--out-html", str(bad)])
        self.assertEqual(code, 2)
        self.assertIn("报告写入失败", err)


if __name__ == "__main__":
    unittest.main()
