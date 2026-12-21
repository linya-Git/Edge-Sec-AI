"""网络流与被动设备快照跨源关联单测（--inventory 设备上下文）。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.reporting import render_flow_html, render_flow_markdown


def _flow(**overrides) -> dict:
    base = {
        "schema_version": "1.0",
        "source": "mirror-port",
        "observed_at": "2026-12-20T08:00:00Z",
        "src_ip": "192.0.2.30",
        "src_port": 51514,
        "dst_ip": "192.0.2.10",
        "dst_port": 23,
        "protocol": "tcp",
        "bytes": 4200,
        "packets": 18,
        "duration_ms": 320,
    }
    base.update(overrides)
    return base


def _device(**overrides) -> dict:
    base = {
        "schema_version": "1.0",
        "source": "passive-tap",
        "observed_at": "2026-12-20T07:59:00Z",
        "ip": "192.0.2.10",
        "vendor": "示例医疗",
        "device_class": "监护仪",
        "protocols": [],
        "open_ports": [23],
    }
    base.update(overrides)
    return base


class FlowCrossSourceCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def _write(self, path: Path, rows: list[dict]) -> Path:
        path.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n"
                                for row in rows), encoding="utf-8")
        return path

    def test_inventory_context_matches_destination_and_aggregate_source(self):
        with tempfile.TemporaryDirectory() as td:
            flows = Path(td) / "flows.jsonl"
            rows = [_flow(dst_port=23), _flow(dst_ip="192.0.2.99", dst_port=443)]
            rows += [_flow(src_ip="192.0.2.20", dst_port=8080 + i,
                           src_port=50000 + i, dst_ip=f"192.0.2.{50 + i}")
                     for i in range(8)]
            self._write(flows, rows)
            devices = self._write(Path(td) / "devices.jsonl", [
                _device(ip="192.0.2.10", device_class="监护仪"),
                _device(ip="192.0.2.20", device_class="输液泵"),
            ])
            code, out, _ = self._run([
                "flow", str(flows), "--inventory", str(devices), "--json",
            ])
            self.assertEqual(code, 1)
            report = json.loads(out)
            by_rule = {row["rule_id"]: row for row in report["findings"]}
            self.assertEqual(by_rule["telnet_flow"]["device"]["device_class"], "监护仪")
            self.assertEqual(by_rule["telnet_flow"]["device"]["vendor"], "示例医疗")
            self.assertEqual(by_rule["port_scan_suspect"]["device"]["device_class"], "输液泵")
            self.assertEqual(report["summary"]["with_device_context"], 2)
            code, out, _ = self._run([
                "flow", str(flows), "--inventory", str(devices),
            ])
            self.assertEqual(code, 1)
            self.assertIn("设备 监护仪", out)
            self.assertIn("设备 输液泵", out)

    def test_without_inventory_has_no_device_context(self):
        with tempfile.TemporaryDirectory() as td:
            flows = self._write(Path(td) / "flows.jsonl", [_flow(dst_port=23)])
            code, out, _ = self._run(["flow", str(flows), "--json"])
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertNotIn("device", report["findings"][0])
        self.assertEqual(report["summary"]["with_device_context"], 0)

    def test_unmatched_device_ip_stays_without_context(self):
        with tempfile.TemporaryDirectory() as td:
            flows = self._write(Path(td) / "flows.jsonl", [_flow(dst_port=23)])
            devices = self._write(Path(td) / "devices.jsonl",
                                  [_device(ip="192.0.2.77")])
            code, out, _ = self._run([
                "flow", str(flows), "--inventory", str(devices), "--json",
            ])
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertNotIn("device", report["findings"][0])
        self.assertEqual(report["summary"]["with_device_context"], 0)

    def test_bad_inventory_path_returns_usage(self):
        with tempfile.TemporaryDirectory() as td:
            flows = self._write(Path(td) / "flows.jsonl", [_flow(dst_port=23)])
            code, _, err = self._run([
                "flow", str(flows), "--inventory",
                str(Path(td) / "missing.jsonl"),
            ])
        self.assertEqual(code, 2)
        self.assertIn("设备快照不可用", err)


class FlowCrossSourceReportTest(unittest.TestCase):
    def test_report_renders_and_escapes_device_label(self):
        report = {
            "schema_version": "1.0",
            "generated_at": "2026-12-20T08:00:00+0000",
            "detector": {"rule_count": 9, "rules_fingerprint": "fp"},
            "summary": {"flows": 1, "findings": 1, "by_severity": {"high": 1}},
            "findings": [{
                "finding_id": "ff-1", "flow_id": "flow-1",
                "rule_id": "telnet_flow", "category": "明文管理服务",
                "severity": "high", "reason": "Telnet 明文管理流量",
                "evidence": "目的端口 23", "src_ip": "192.0.2.30",
                "dst_ip": "192.0.2.10", "dst_port": 23, "protocol": "tcp",
                "verification_status": "UNCONFIRMED",
                "device": {"ip": "192.0.2.10", "device_class": "<b>监护仪</b>",
                           "vendor": "示例医疗", "observation_id": "obs-1"},
            }],
        }
        page = render_flow_html(report)
        self.assertNotIn("<b>监护仪</b>", page)
        self.assertIn("&lt;b&gt;监护仪&lt;/b&gt;", page)
        md = render_flow_markdown(report)
        self.assertNotIn("<b>监护仪</b>", md)
        self.assertIn("&lt;b&gt;监护仪&lt;/b&gt;", md)


if __name__ == "__main__":
    unittest.main()
