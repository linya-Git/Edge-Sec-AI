"""主机快照检测报告渲染与合规参考映射单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.detect.host import HOST_RULES
from engine.reporting import render_host_html, render_host_markdown
from engine.reporting.compliance import (
    CONTROL_TITLES,
    build_host_compliance,
    host_category_controls,
)


def _report(findings=None) -> dict:
    return {
        "schema_version": "1.0",
        "generated_at": "2026-12-20T08:00:00+0000",
        "detector": {"rule_count": 5, "rules_fingerprint": "fp-host"},
        "summary": {
            "hosts": 1, "findings": 1,
            "by_severity": {"high": 1}, "by_rule": {"plaintext_admin_port": 1},
        },
        "findings": findings if findings is not None else [{
            "finding_id": "hf-1", "host_key": "host-1",
            "rule_id": "plaintext_admin_port", "category": "明文管理端口",
            "severity": "high", "reason": "主机在非回环地址监听明文管理端口",
            "evidence": "暴露监听 23/tcp@0.0.0.0",
            "hostname": "ward-pc-01.example", "os": "linux",
            "verification_status": "UNCONFIRMED",
        }],
    }


class HostComplianceTest(unittest.TestCase):
    def test_all_host_rule_categories_are_mapped(self):
        for rule in HOST_RULES:
            refs = host_category_controls(rule.category)
            self.assertTrue(refs, rule.category)
            for ref in refs:
                self.assertIn(ref, CONTROL_TITLES)

    def test_compliance_counts_findings_and_marks_unmapped(self):
        result = build_host_compliance([
            {"category": "明文管理端口"},
            {"category": "文件共享端口暴露"},
            {"category": "未知类别"},
        ])
        self.assertIn("非合规结论", result["standard"])
        self.assertEqual(result["controls"]["8.1.4.1 身份鉴别"]["count"], 1)
        self.assertEqual(result["controls"]["8.1.4.2 访问控制"]["count"], 1)
        self.assertEqual(result["controls"]["8.1.4.4 入侵防范"]["count"], 2)
        self.assertEqual(result["unmapped_categories"], ["未知类别"])
        self.assertEqual(build_host_compliance([])["controls"], {})


class HostReportRenderTest(unittest.TestCase):
    def test_html_shows_findings_and_compliance(self):
        page = render_host_html(_report())
        self.assertIn("Sec-AI 主机快照检测报告", page)
        self.assertIn("ward-pc-01.example（linux）", page)
        self.assertIn("主机在非回环地址监听明文管理端口", page)
        self.assertIn("UNCONFIRMED", page)
        self.assertIn("fp-host", page)
        self.assertIn("合规参考映射", page)
        self.assertIn("8.1.4.1 身份鉴别", page)
        self.assertIn("非合规结论", page)
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)

    def test_html_uses_shared_dark_theme(self):
        page = render_host_html(_report())
        self.assertIn("#070b14", page)
        self.assertIn("var(--accent)", page)
        self.assertNotIn("#f6f8fa", page)

    def test_html_escapes_dynamic_text(self):
        report = _report()
        report["findings"][0]["reason"] = "<script>alert(1)</script>"
        report["findings"][0]["evidence"] = "<b>x</b>"
        page = render_host_html(report)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertNotIn("<b>x</b>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", page)

    def test_empty_html_renders(self):
        report = _report(findings=[])
        report["summary"] = {"hosts": 0, "findings": 0}
        page = render_host_html(report)
        self.assertIn("无发现", page)
        self.assertIn("无映射", page)

    def test_target_without_os_shows_hostname_only(self):
        report = _report()
        report["findings"][0]["os"] = ""
        page = render_host_html(report)
        self.assertIn("ward-pc-01.example", page)
        self.assertNotIn("ward-pc-01.example（）", page)

    def test_markdown_shows_findings_and_compliance(self):
        page = render_host_markdown(_report())
        self.assertIn("# Sec-AI 主机快照检测报告", page)
        self.assertIn("| 级别 | 类别 | 理由 | 依据 | 主机 | 发现 ID | 验证状态 |", page)
        self.assertIn("暴露监听 23/tcp@0.0.0.0", page)
        self.assertIn("UNCONFIRMED", page)
        self.assertIn("## 合规参考映射", page)
        self.assertIn("- 8.1.4.1 身份鉴别：1 条（明文管理端口）", page)
        self.assertIn("非合规结论", page)

    def test_markdown_escapes_pipe_and_html(self):
        report = _report()
        report["findings"][0]["reason"] = "<b>x</b>|y"
        report["findings"][0]["evidence"] = "<i>r</i>|z"
        page = render_host_markdown(report)
        self.assertNotIn("<b>x</b>", page)
        self.assertNotIn("<i>r</i>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;\\|y", page)
        self.assertIn("&lt;i&gt;r&lt;/i&gt;\\|z", page)

    def test_empty_markdown_renders(self):
        report = _report(findings=[])
        report["summary"] = {"hosts": 0, "findings": 0}
        page = render_host_markdown(report)
        self.assertIn("无发现", page)
        self.assertIn("无映射", page)


class HostReportCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_host_cli_writes_html_and_markdown(self):
        with tempfile.TemporaryDirectory() as td:
            html_path = Path(td) / "report.html"
            md_path = Path(td) / "report.md"
            code, _, _ = self._run([
                "host", "examples/host-snapshots.jsonl",
                "--out-html", str(html_path), "--out-md", str(md_path),
            ])
            self.assertEqual(code, 1)
            self.assertIn("Sec-AI 主机快照检测报告",
                          html_path.read_text(encoding="utf-8"))
            self.assertIn("明文管理端口",
                          md_path.read_text(encoding="utf-8"))
            code, out, _ = self._run([
                "host", "examples/host-snapshots.jsonl", "--json"])
            report = json.loads(out)
            self.assertIn("compliance", report)

    def test_host_cli_bad_report_path_returns_usage(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "missing-dir" / "report.html"
            code, _, err = self._run([
                "host", "examples/host-snapshots.jsonl", "--out-html", str(bad)])
        self.assertEqual(code, 2)
        self.assertIn("报告写入失败", err)


if __name__ == "__main__":
    unittest.main()
