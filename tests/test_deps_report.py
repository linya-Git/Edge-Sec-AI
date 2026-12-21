"""依赖清单检测报告渲染与合规参考映射单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.detect.deps import DEPENDENCY_RULES
from engine.reporting import render_deps_html, render_deps_markdown
from engine.reporting.compliance import (
    CONTROL_TITLES,
    build_deps_compliance,
    deps_category_controls,
)


def _report(findings=None) -> dict:
    return {
        "schema_version": "1.0",
        "generated_at": "2026-12-20T08:00:00+0000",
        "detector": {"rule_count": 4, "rules_fingerprint": "fp-deps"},
        "summary": {
            "manifests": 1, "skipped_manifests": 0, "dependencies": 2,
            "findings": 1, "by_severity": {"high": 1},
            "by_rule": {"wildcard_dependency": 1},
        },
        "findings": findings if findings is not None else [{
            "finding_id": "df-1", "ecosystem": "npm", "name": "lodash",
            "rule_id": "wildcard_dependency", "category": "依赖版本通配",
            "severity": "high", "reason": "依赖版本声明为通配或空值，无法复现构建",
            "evidence": "lodash 版本声明 *（package.json）",
            "source": "package.json",
            "verification_status": "UNCONFIRMED",
        }],
    }


class DepsComplianceTest(unittest.TestCase):
    def test_all_deps_rule_categories_are_mapped(self):
        for rule in DEPENDENCY_RULES:
            refs = deps_category_controls(rule.category)
            self.assertTrue(refs, rule.category)
            for ref in refs:
                self.assertIn(ref, CONTROL_TITLES)

    def test_advisory_category_is_mapped(self):
        self.assertEqual(deps_category_controls("已知漏洞通告命中"), ("8.1.4.4",))

    def test_compliance_counts_findings_and_marks_unmapped(self):
        result = build_deps_compliance([
            {"category": "明文依赖源"},
            {"category": "依赖版本通配"},
            {"category": "未知类别"},
        ])
        self.assertIn("非合规结论", result["standard"])
        self.assertEqual(result["controls"]["8.1.4.4 入侵防范"]["count"], 2)
        self.assertEqual(result["unmapped_categories"], ["未知类别"])
        self.assertEqual(build_deps_compliance([])["controls"], {})


class DepsReportRenderTest(unittest.TestCase):
    def test_html_shows_findings_and_compliance(self):
        page = render_deps_html(_report())
        self.assertIn("Sec-AI 依赖清单检测报告", page)
        self.assertIn("npm/lodash", page)
        self.assertIn("依赖版本声明为通配或空值，无法复现构建", page)
        self.assertIn("UNCONFIRMED", page)
        self.assertIn("fp-deps", page)
        self.assertIn("合规参考映射", page)
        self.assertIn("8.1.4.4 入侵防范", page)
        self.assertIn("非合规结论", page)
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)

    def test_html_escapes_dynamic_text(self):
        report = _report()
        report["findings"][0]["reason"] = "<script>alert(1)</script>"
        report["findings"][0]["evidence"] = "<b>x</b>"
        page = render_deps_html(report)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertNotIn("<b>x</b>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", page)

    def test_empty_html_renders(self):
        report = _report(findings=[])
        report["summary"] = {"manifests": 0, "dependencies": 0, "findings": 0}
        page = render_deps_html(report)
        self.assertIn("无发现", page)
        self.assertIn("无映射", page)

    def test_plaintext_source_target_is_manifest_path(self):
        report = _report()
        report["findings"][0]["ecosystem"] = ""
        report["findings"][0]["name"] = "mirror.example"
        report["findings"][0]["source"] = "svc/requirements.txt"
        page = render_deps_html(report)
        self.assertIn("svc/requirements.txt", page)
        self.assertNotIn("/mirror.example", page)

    def test_markdown_shows_findings_and_compliance(self):
        page = render_deps_markdown(_report())
        self.assertIn("# Sec-AI 依赖清单检测报告", page)
        self.assertIn("| 级别 | 类别 | 理由 | 依据 | 目标 | 发现 ID | 验证状态 |", page)
        self.assertIn("lodash 版本声明 *（package.json）", page)
        self.assertIn("UNCONFIRMED", page)
        self.assertIn("## 合规参考映射", page)
        self.assertIn("- 8.1.4.4 入侵防范：1 条（依赖版本通配）", page)
        self.assertIn("非合规结论", page)

    def test_markdown_escapes_pipe_and_html(self):
        report = _report()
        report["findings"][0]["reason"] = "<b>x</b>|y"
        report["findings"][0]["evidence"] = "<i>r</i>|z"
        page = render_deps_markdown(report)
        self.assertNotIn("<b>x</b>", page)
        self.assertNotIn("<i>r</i>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;\\|y", page)
        self.assertIn("&lt;i&gt;r&lt;/i&gt;\\|z", page)

    def test_empty_markdown_renders(self):
        report = _report(findings=[])
        report["summary"] = {"manifests": 0, "dependencies": 0, "findings": 0}
        page = render_deps_markdown(report)
        self.assertIn("无发现", page)
        self.assertIn("无映射", page)


class DepsReportCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_deps_cli_writes_html_and_markdown(self):
        with tempfile.TemporaryDirectory() as td:
            html_path = Path(td) / "report.html"
            md_path = Path(td) / "report.md"
            code, _, _ = self._run([
                "deps", "examples/supply-chain",
                "--out-html", str(html_path), "--out-md", str(md_path),
            ])
            self.assertEqual(code, 1)
            self.assertIn("Sec-AI 依赖清单检测报告",
                          html_path.read_text(encoding="utf-8"))
            self.assertIn("明文依赖源",
                          md_path.read_text(encoding="utf-8"))
            code, out, _ = self._run([
                "deps", "examples/supply-chain", "--json"])
            report = json.loads(out)
            self.assertIn("compliance", report)
            self.assertEqual(
                report["compliance"]["controls"]["8.1.4.4 入侵防范"]["count"], 6)

    def test_deps_cli_bad_report_path_returns_usage(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "missing-dir" / "report.html"
            code, _, err = self._run([
                "deps", "examples/supply-chain", "--out-html", str(bad)])
        self.assertEqual(code, 2)
        self.assertIn("报告写入失败", err)


if __name__ == "__main__":
    unittest.main()
