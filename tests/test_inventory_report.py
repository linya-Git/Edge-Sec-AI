"""被动发现报告渲染与合规参考映射单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.detect.inventory import BASELINE_RULES, INVENTORY_RULES
from engine.reporting import render_inventory_html, render_inventory_markdown
from engine.reporting.compliance import (
    CONTROL_TITLES,
    build_inventory_compliance,
    inventory_category_controls,
)


def _report(devices=None) -> dict:
    return {
        "schema_version": "1.0",
        "generated_at": "2026-12-20T08:00:00+0000",
        "detector": {"rule_count": 9, "rules_fingerprint": "fp-1"},
        "summary": {
            "devices": 1, "findings": 1,
            "by_severity": {"high": 1}, "by_rule": {"telnet_exposed": 1},
        },
        "devices": devices if devices is not None else [{
            "observation": {
                "observation_id": "obs-1", "ip": "192.0.2.20",
                "device_class": "输液泵", "vendor": "示例医疗",
            },
            "findings": [{
                "finding_id": "if-1", "rule_id": "telnet_exposed",
                "category": "不安全管理服务", "severity": "high",
                "reason": "Telnet 明文管理端口暴露",
                "evidence": "端口 23", "verification_status": "UNCONFIRMED",
            }],
        }],
    }


class InventoryComplianceTest(unittest.TestCase):
    def test_all_inventory_rule_categories_are_mapped(self):
        categories = {
            rule.category for rule in INVENTORY_RULES + BASELINE_RULES
        }
        for category in categories:
            refs = inventory_category_controls(category)
            self.assertTrue(refs, category)
            for ref in refs:
                self.assertIn(ref, CONTROL_TITLES)

    def test_compliance_counts_findings_and_marks_unmapped(self):
        result = build_inventory_compliance([
            {"findings": [
                {"category": "不安全管理服务"},
                {"category": "明文医疗协议"},
                {"category": "未知类别"},
            ]},
        ])
        self.assertIn("非合规结论", result["standard"])
        self.assertEqual(result["controls"]["8.1.4.1 身份鉴别"]["count"], 1)
        self.assertEqual(result["controls"]["8.1.4.4 入侵防范"]["count"], 2)
        self.assertEqual(result["controls"]["8.1.4.8 数据保密性"]["count"], 1)
        self.assertEqual(result["unmapped_categories"], ["未知类别"])
        self.assertEqual(build_inventory_compliance([])["controls"], {})


class InventoryReportRenderTest(unittest.TestCase):
    def test_html_shows_devices_findings_and_compliance(self):
        page = render_inventory_html(_report())
        self.assertIn("Sec-AI 被动发现报告", page)
        self.assertIn("192.0.2.20", page)
        self.assertIn("输液泵", page)
        self.assertIn("Telnet 明文管理端口暴露", page)
        self.assertIn("UNCONFIRMED", page)
        self.assertIn("fp-1", page)
        self.assertIn("合规参考映射", page)
        self.assertIn("8.1.4.1 身份鉴别", page)
        self.assertIn("非合规结论", page)
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)

    def test_html_and_markdown_show_baseline_status(self):
        report = _report()
        page = render_inventory_html(report)
        self.assertIn("基线对比：未启用", page)
        md = render_inventory_markdown(report)
        self.assertIn("基线对比：未启用", md)
        report["detector"]["baseline"] = {
            "enabled": True, "devices": 2, "rule_count": 3,
            "rules_fingerprint": "<fp-b>",
        }
        page = render_inventory_html(report)
        self.assertIn("基线对比：2 台设备 · 漂移规则 3 条", page)
        self.assertNotIn("<fp-b>", page)
        self.assertIn("&lt;fp-b&gt;", page)
        md = render_inventory_markdown(report)
        self.assertIn("基线对比：2 台设备 · 漂移规则 3 条 · 指纹 &lt;fp-b&gt;", md)

    def test_html_escapes_dynamic_text(self):
        report = _report()
        obs = report["devices"][0]["observation"]
        obs["vendor"] = "<script>alert(1)</script>"
        report["devices"][0]["findings"][0]["reason"] = "<b>x</b>"
        page = render_inventory_html(report)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertNotIn("<b>x</b>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", page)

    def test_empty_html_renders(self):
        report = _report(devices=[])
        report["summary"] = {"devices": 0, "findings": 0}
        page = render_inventory_html(report)
        self.assertIn("无设备", page)
        self.assertIn("无映射", page)

    def test_markdown_shows_devices_findings_and_compliance(self):
        page = render_inventory_markdown(_report())
        self.assertIn("# Sec-AI 被动发现报告", page)
        self.assertIn("| 设备 IP | 类别 | 厂商 | 观测 ID | 发现数 |", page)
        self.assertIn("192.0.2.20", page)
        self.assertIn("Telnet 明文管理端口暴露", page)
        self.assertIn("UNCONFIRMED", page)
        self.assertIn("## 合规参考映射", page)
        self.assertIn("- 8.1.4.1 身份鉴别：1 条（不安全管理服务）", page)
        self.assertIn("非合规结论", page)

    def test_markdown_escapes_pipe_and_html(self):
        report = _report()
        report["devices"][0]["observation"]["device_class"] = "<b>x</b>|y"
        report["devices"][0]["findings"][0]["reason"] = "<i>r</i>|z"
        page = render_inventory_markdown(report)
        self.assertNotIn("<b>x</b>", page)
        self.assertNotIn("<i>r</i>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;\\|y", page)
        self.assertIn("&lt;i&gt;r&lt;/i&gt;\\|z", page)

    def test_empty_markdown_renders(self):
        report = _report(devices=[])
        report["summary"] = {"devices": 0, "findings": 0}
        page = render_inventory_markdown(report)
        self.assertIn("无设备", page)
        self.assertIn("无发现", page)
        self.assertIn("无映射", page)


class InventoryReportCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_inventory_cli_writes_html_and_markdown(self):
        with tempfile.TemporaryDirectory() as td:
            snapshot = Path(td) / "devices.jsonl"
            snapshot.write_text(json.dumps({
                "schema_version": "1.0",
                "source": "passive-tap",
                "observed_at": "2026-12-20T08:00:00Z",
                "ip": "192.0.2.20",
                "device_class": "输液泵",
                "protocols": [],
                "open_ports": [23],
            }, ensure_ascii=False) + "\n", encoding="utf-8")
            html_path = Path(td) / "report.html"
            md_path = Path(td) / "report.md"
            code, _, _ = self._run([
                "inventory", str(snapshot),
                "--out-html", str(html_path), "--out-md", str(md_path),
            ])
            self.assertEqual(code, 1)
            self.assertIn("Sec-AI 被动发现报告",
                          html_path.read_text(encoding="utf-8"))
            self.assertIn("Telnet 明文管理端口暴露",
                          md_path.read_text(encoding="utf-8"))
            code, out, _ = self._run(["inventory", str(snapshot), "--json"])
            report = json.loads(out)
            self.assertEqual(report["compliance"]["controls"]["8.1.4.4 入侵防范"]["count"], 1)

    def test_inventory_cli_bad_report_path_returns_usage(self):
        with tempfile.TemporaryDirectory() as td:
            snapshot = Path(td) / "devices.jsonl"
            snapshot.write_text(json.dumps({
                "schema_version": "1.0",
                "source": "passive-tap",
                "observed_at": "2026-12-20T08:00:00Z",
                "ip": "192.0.2.20",
                "protocols": [],
                "open_ports": [443],
            }) + "\n", encoding="utf-8")
            bad = Path(td) / "missing-dir" / "report.html"
            code, _, err = self._run(
                ["inventory", str(snapshot), "--out-html", str(bad)])
            self.assertEqual(code, 2)
            self.assertIn("报告写入失败", err)


if __name__ == "__main__":
    unittest.main()
