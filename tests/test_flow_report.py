"""网络流检测报告渲染与合规参考映射单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.detect.flows import FLOW_RULES
from engine.reporting import render_flow_html, render_flow_markdown
from engine.reporting.compliance import (
    CONTROL_TITLES,
    build_flow_compliance,
    flow_category_controls,
)


def _report(findings=None) -> dict:
    return {
        "schema_version": "1.0",
        "generated_at": "2026-12-20T08:00:00+0000",
        "detector": {"rule_count": 9, "rules_fingerprint": "fp-flow"},
        "summary": {
            "flows": 1, "findings": 1,
            "by_severity": {"high": 1}, "by_rule": {"telnet_flow": 1},
        },
        "findings": findings if findings is not None else [{
            "finding_id": "ff-1", "flow_id": "flow-1", "rule_id": "telnet_flow",
            "category": "明文管理服务", "severity": "high",
            "reason": "Telnet 明文管理流量", "evidence": "目的端口 23",
            "src_ip": "192.0.2.30", "dst_ip": "192.0.2.11", "dst_port": 23,
            "protocol": "tcp", "verification_status": "UNCONFIRMED",
        }],
    }


class FlowComplianceTest(unittest.TestCase):
    def test_all_flow_rule_categories_are_mapped(self):
        for rule in FLOW_RULES:
            refs = flow_category_controls(rule.category)
            self.assertTrue(refs, rule.category)
            for ref in refs:
                self.assertIn(ref, CONTROL_TITLES)

    def test_compliance_counts_findings_and_marks_unmapped(self):
        result = build_flow_compliance([
            {"category": "明文管理服务"},
            {"category": "端口探测"},
            {"category": "未知类别"},
        ])
        self.assertIn("非合规结论", result["standard"])
        self.assertEqual(result["controls"]["8.1.4.1 身份鉴别"]["count"], 1)
        self.assertEqual(result["controls"]["8.1.4.4 入侵防范"]["count"], 2)
        self.assertEqual(result["unmapped_categories"], ["未知类别"])
        self.assertEqual(build_flow_compliance([])["controls"], {})


class FlowReportRenderTest(unittest.TestCase):
    def test_html_shows_findings_and_compliance(self):
        page = render_flow_html(_report())
        self.assertIn("Sec-AI 网络流检测报告", page)
        self.assertIn("192.0.2.30 → 192.0.2.11:23", page)
        self.assertIn("Telnet 明文管理流量", page)
        self.assertIn("UNCONFIRMED", page)
        self.assertIn("fp-flow", page)
        self.assertIn("合规参考映射", page)
        self.assertIn("8.1.4.1 身份鉴别", page)
        self.assertIn("非合规结论", page)
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)

    def test_html_escapes_dynamic_text(self):
        report = _report()
        report["findings"][0]["reason"] = "<script>alert(1)</script>"
        report["findings"][0]["evidence"] = "<b>x</b>"
        page = render_flow_html(report)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertNotIn("<b>x</b>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", page)

    def test_empty_html_renders(self):
        report = _report(findings=[])
        report["summary"] = {"flows": 0, "findings": 0}
        page = render_flow_html(report)
        self.assertIn("无发现", page)
        self.assertIn("无映射", page)

    def test_aggregate_finding_renders_source_label(self):
        report = _report(findings=[{
            "finding_id": "ff-2", "flow_id": "", "rule_id": "port_scan_suspect",
            "category": "端口探测", "severity": "high",
            "reason": "同一源地址访问多个不同目的端口（疑似端口扫描）",
            "evidence": "源 192.0.2.30 访问 8 个不同目的端口（阈值 8）",
            "src_ip": "192.0.2.30", "dst_ip": "", "dst_port": 0,
            "protocol": "", "verification_status": "UNCONFIRMED",
        }])
        self.assertIn("源 192.0.2.30（聚合）", render_flow_html(report))
        self.assertIn("源 192.0.2.30（聚合）", render_flow_markdown(report))

    def test_markdown_shows_findings_and_compliance(self):
        page = render_flow_markdown(_report())
        self.assertIn("# Sec-AI 网络流检测报告", page)
        self.assertIn("| 级别 | 类别 | 理由 | 依据 | 源→目的 | 发现 ID | 验证状态 |", page)
        self.assertIn("Telnet 明文管理流量", page)
        self.assertIn("UNCONFIRMED", page)
        self.assertIn("## 合规参考映射", page)
        self.assertIn("- 8.1.4.1 身份鉴别：1 条（明文管理服务）", page)
        self.assertIn("非合规结论", page)

    def test_markdown_escapes_pipe_and_html(self):
        report = _report()
        report["findings"][0]["reason"] = "<b>x</b>|y"
        report["findings"][0]["evidence"] = "<i>r</i>|z"
        page = render_flow_markdown(report)
        self.assertNotIn("<b>x</b>", page)
        self.assertNotIn("<i>r</i>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;\\|y", page)
        self.assertIn("&lt;i&gt;r&lt;/i&gt;\\|z", page)

    def test_empty_markdown_renders(self):
        report = _report(findings=[])
        report["summary"] = {"flows": 0, "findings": 0}
        page = render_flow_markdown(report)
        self.assertIn("无发现", page)
        self.assertIn("无映射", page)


class FlowReportCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_flow_cli_writes_html_and_markdown(self):
        with tempfile.TemporaryDirectory() as td:
            html_path = Path(td) / "report.html"
            md_path = Path(td) / "report.md"
            code, _, _ = self._run([
                "flow", "examples/network-flows.jsonl",
                "--out-html", str(html_path), "--out-md", str(md_path),
            ])
            self.assertEqual(code, 1)
            self.assertIn("Sec-AI 网络流检测报告",
                          html_path.read_text(encoding="utf-8"))
            self.assertIn("DICOM 明文医疗流量",
                          md_path.read_text(encoding="utf-8"))
            code, out, _ = self._run([
                "flow", "examples/network-flows.jsonl", "--json"])
            report = json.loads(out)
            self.assertEqual(
                report["compliance"]["controls"]["8.1.4.4 入侵防范"]["count"], 2)

    def test_flow_cli_bad_report_path_returns_usage(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "missing-dir" / "report.html"
            code, _, err = self._run([
                "flow", "examples/network-flows.jsonl", "--out-html", str(bad)])
        self.assertEqual(code, 2)
        self.assertIn("报告写入失败", err)


if __name__ == "__main__":
    unittest.main()
