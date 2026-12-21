"""Falco 离线告警单测：provider、schema、connector、归类规则、报告、平台与 CLI。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.composition import build_platform
from engine.connectors import (
    FALCO_SCHEMA_VERSION,
    ConnectorError,
    FalcoAlert,
    FalcoConnector,
)
from engine.connectors.falco import MAX_FIELDS, MAX_OUTPUT_CHARS
from engine.detect.falco import (
    FALCO_RULES,
    FalcoDetector,
    falco_rules_fingerprint,
)
from engine.providers import FalcoFileProvider, ProviderError
from engine.reporting import render_falco_html, render_falco_markdown
from engine.reporting.compliance import build_falco_compliance
from bench.falco_gate import run_gate as run_falco_gate


def _alert(**overrides) -> dict:
    base = {
        "uuid": "demo-1",
        "output": "08:00:00: Warning Terminal shell in container secret=TOPSECRET",
        "priority": "Warning",
        "rule": "Terminal shell in container",
        "time": "2026-12-20T08:00:00Z",
        "output_fields": {
            "hostname": "ward-01.example",
            "proc.name": "bash",
            "container.name": "ward-app",
        },
        "source": "syscall",
        "tags": ["mitre_execution", "T1059"],
    }
    base.update(overrides)
    return base


class FalcoProviderTest(unittest.TestCase):
    def test_health_states(self):
        self.assertEqual(FalcoFileProvider().health().status, "unconfigured")
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "nope.jsonl"
            self.assertEqual(FalcoFileProvider(missing).health().status,
                             "unavailable")
            path = Path(td) / "falco.jsonl"
            path.write_text("{}\n", encoding="utf-8")
            self.assertEqual(FalcoFileProvider(path).health().status, "ready")

    def test_read_is_bounded_and_declares_capability(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "falco.jsonl"
            path.write_text("a\nb\nc\n", encoding="utf-8")
            provider = FalcoFileProvider(path, max_lines=2)
            self.assertEqual(provider.read(), ["a", "b"])
            cap = provider.capabilities()[0]
            self.assertEqual(cap.id, "runtime.falco")
            self.assertEqual(cap.side_effect, "read-only")
            self.assertEqual(cap.domains, ("主机/端点",))

    def test_read_unconfigured_raises(self):
        with self.assertRaises(ProviderError):
            FalcoFileProvider().read()


class FalcoAlertTest(unittest.TestCase):
    def test_valid_alert_keeps_metadata_only(self):
        alert = FalcoAlert.from_falco(_alert())
        self.assertEqual(alert.schema_version, FALCO_SCHEMA_VERSION)
        self.assertEqual(alert.alert_id[:6], "falco-")
        self.assertEqual(len(alert.alert_id), 22)
        self.assertEqual(alert.priority, "warning")
        self.assertEqual(alert.severity, "medium")
        self.assertEqual(alert.hostname, "ward-01.example")
        self.assertEqual(alert.process, "bash")
        self.assertEqual(alert.container, "ward-app")
        self.assertEqual(alert.tags, ("mitre_execution", "t1059"))
        self.assertEqual(len(alert.output_sha256), 64)
        data = json.dumps(alert.to_dict(), ensure_ascii=False)
        self.assertNotIn("TOPSECRET", data)
        self.assertNotIn("Terminal shell in container secret", data)
        self.assertEqual(FalcoAlert.from_falco(_alert()).alert_id,
                         alert.alert_id)

    def test_priority_severity_mapping(self):
        expect = {
            "Emergency": "high", "Alert": "high", "Critical": "high",
            "Error": "high", "Warning": "medium", "Notice": "low",
            "Informational": "low", "Debug": "low",
        }
        for priority, severity in expect.items():
            with self.subTest(priority=priority):
                alert = FalcoAlert.from_falco(_alert(priority=priority))
                self.assertEqual(alert.priority, priority.lower())
                self.assertEqual(alert.severity, severity)

    def test_minimal_defaults_and_hostname_fallback(self):
        alert = FalcoAlert.from_falco({
            "rule": "Custom", "priority": "Notice", "time": "2026-12-20T00:00:00Z",
        })
        self.assertEqual((alert.hostname, alert.source, alert.process,
                          alert.container, alert.tags, alert.output_sha256),
                         ("", "", "", "", (), ""))
        self.assertEqual(alert.severity, "low")
        alert = FalcoAlert.from_falco({
            "rule": "Custom", "priority": "Notice",
            "time": "2026-12-20T00:00:00Z",
            "output_fields": {"hostname": "ward-02.example"},
        })
        self.assertEqual(alert.hostname, "ward-02.example")

    def test_tags_normalized_sorted_unique(self):
        alert = FalcoAlert.from_falco(_alert(tags=["T1059", "mitre_execution",
                                                   "t1059"]))
        self.assertEqual(alert.tags, ("mitre_execution", "t1059"))

    def test_alert_id_changes_with_output_and_metadata(self):
        base = FalcoAlert.from_falco(_alert()).alert_id
        changed_output = FalcoAlert.from_falco(
            _alert(output="another output")).alert_id
        changed_rule = FalcoAlert.from_falco(_alert(rule="Another")).alert_id
        self.assertNotEqual(base, changed_output)
        self.assertNotEqual(base, changed_rule)

    def test_structure_rejections(self):
        bad_cases = [
            "not-a-dict",
            _alert(extra=1),
            {k: v for k, v in _alert().items() if k != "rule"},
            {k: v for k, v in _alert().items() if k != "priority"},
            {k: v for k, v in _alert().items() if k != "time"},
            _alert(rule=""),
            _alert(rule=1),
            _alert(rule="x" * 300),
            _alert(priority="info"),
            _alert(priority=1),
            _alert(time=""),
            _alert(time="x" * 100),
            _alert(uuid=1),
            _alert(uuid="x" * 200),
            _alert(output=1),
            _alert(output="x" * (MAX_OUTPUT_CHARS + 1)),
            _alert(source=1),
            _alert(hostname=1),
            _alert(output_fields="x"),
            _alert(output_fields={f"k{i}": "v" for i in range(MAX_FIELDS + 1)}),
            _alert(output_fields={"x" * 200: "v"}),
            _alert(output_fields={"proc.name": 1}),
            _alert(output_fields={"proc.name": "bash\x00"}),
            _alert(output_fields={"container.name": "x" * 200}),
            _alert(output_fields={"hostname": 1}),
            _alert(tags="mitre"),
            _alert(tags=[1]),
            _alert(tags=[""]),
            _alert(tags=["x" * 100]),
            _alert(tags=["t"] * 70),
        ]
        for data in bad_cases:
            with self.subTest(data=str(data)[:60]):
                with self.assertRaises(ConnectorError):
                    FalcoAlert.from_falco(data)

    def test_error_does_not_echo_raw_output_or_rule(self):
        with self.assertRaises(ConnectorError) as ctx:
            FalcoAlert.from_falco(_alert(priority="bogus-TOPSECRET"))
        self.assertNotIn("TOPSECRET", str(ctx.exception))
        with self.assertRaises(ConnectorError) as ctx:
            FalcoAlert.from_falco(_alert(
                output="x" * (MAX_OUTPUT_CHARS + 1) + "TOPSECRET"))
        self.assertNotIn("TOPSECRET", str(ctx.exception))


class FalcoConnectorTest(unittest.TestCase):
    def test_connector_reads_records_and_skips_blank(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "falco.jsonl"
            path.write_text(
                json.dumps(_alert()) + "\n\n"
                + json.dumps(_alert(rule="Write below etc")) + "\n",
                encoding="utf-8")
            connector = FalcoConnector(path)
            records = connector.records()
        self.assertEqual(len(records), 2)
        self.assertEqual(records[1].rule, "Write below etc")

    def test_connector_respects_max_records(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "falco.jsonl"
            path.write_text(
                json.dumps(_alert(rule="Rule 1")) + "\n"
                + json.dumps(_alert(rule="Rule 2")) + "\n"
                + json.dumps(_alert(rule="Rule 3")) + "\n",
                encoding="utf-8")
            records = FalcoConnector(path, max_records=2).records()
        self.assertEqual([r.rule for r in records], ["Rule 1", "Rule 2"])

    def test_connector_error_has_line_number_without_raw(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "falco.jsonl"
            path.write_text(
                json.dumps(_alert()) + "\n{not json secret=TOPSECRET\n",
                encoding="utf-8")
            with self.assertRaises(ConnectorError) as ctx:
                FalcoConnector(path).records()
        self.assertIn("line 2", str(ctx.exception))
        self.assertNotIn("TOPSECRET", str(ctx.exception))

    def test_invalid_record_error_has_line_number_without_raw_output(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "falco.jsonl"
            bad = _alert(priority="bogus")
            path.write_text(json.dumps(bad) + "\n", encoding="utf-8")
            with self.assertRaises(ConnectorError) as ctx:
                FalcoConnector(path).records()
        self.assertIn("line 1", str(ctx.exception))
        self.assertIn("priority", str(ctx.exception))
        self.assertNotIn("TOPSECRET", str(ctx.exception))

    def test_missing_file_raises_connector_error(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ConnectorError):
                FalcoConnector(Path(td) / "nope.jsonl").records()


class FalcoDetectorTest(unittest.TestCase):
    def _detect(self, *rules):
        alerts = [
            FalcoAlert.from_falco(
                _alert(rule=rule, priority="Warning", tags=[]))
            for rule in rules
        ]
        return FalcoDetector().detect(alerts)

    def test_categories_map_expected_rules(self):
        expect = {
            "Terminal shell in container": ("command_execution", "命令执行"),
            "Read sensitive file untrusted": ("credential_access", "凭证访问"),
            "Write below etc": ("system_tamper", "系统文件篡改"),
            "Outbound connection initiated": ("network_activity", "异常网络连接"),
            "Sudo executed in container": ("privilege_escalation", "提权行为"),
            "Cron modified": ("persistence", "持久化行为"),
            "Ward Demo Custom Rule": ("runtime_alert", "运行时告警"),
        }
        for rule, (rule_id, category) in expect.items():
            with self.subTest(rule=rule):
                findings = self._detect(rule)
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0].rule_id, rule_id)
                self.assertEqual(findings[0].category, category)
                self.assertEqual(findings[0].verification_status, "UNCONFIRMED")

    def test_tag_matching_and_rule_order(self):
        alert = FalcoAlert.from_falco(_alert(
            rule="Mystery rule", tags=["T1555"]))
        finding = FalcoDetector().detect([alert])[0]
        self.assertEqual(finding.rule_id, "credential_access")
        both = FalcoAlert.from_falco(_alert(
            rule="Sensitive file terminal shell", tags=[]))
        finding = FalcoDetector().detect([both])[0]
        self.assertEqual(finding.rule_id, "credential_access")

    def test_custom_rules_skip_unmatched(self):
        alerts = [FalcoAlert.from_falco(_alert(rule="whatever"))]
        findings = FalcoDetector(rules=()).detect(alerts)
        self.assertEqual(findings, ())

    def test_finding_evidence_is_metadata_only(self):
        alert = FalcoAlert.from_falco(_alert(priority="Error"))
        finding = FalcoDetector().detect([alert])[0]
        data = json.dumps(finding.to_dict(), ensure_ascii=False)
        self.assertNotIn("TOPSECRET", data)
        self.assertEqual(finding.severity, "high")
        self.assertIn("Falco 规则 Terminal shell in container", finding.evidence)
        self.assertIn("priority=error", finding.evidence)
        self.assertIn("host=ward-01.example", finding.evidence)
        self.assertIn("process=bash", finding.evidence)
        self.assertEqual(finding.hostname, "ward-01.example")
        self.assertEqual(finding.falco_rule, "Terminal shell in container")
        self.assertEqual(finding.alert_id, alert.alert_id)
        self.assertTrue(finding.finding_id.startswith("fr-"))
        self.assertEqual(len(finding.finding_id), 19)

    def test_fingerprint_and_count(self):
        detector = FalcoDetector()
        self.assertEqual(detector.count, 7)
        self.assertEqual(detector.count, len(FALCO_RULES))
        self.assertEqual(detector.fingerprint,
                         falco_rules_fingerprint())
        self.assertEqual(len(detector.fingerprint), 16)
        self.assertNotEqual(detector.fingerprint,
                            falco_rules_fingerprint(FALCO_RULES[:-1]))


class FalcoReportingTest(unittest.TestCase):
    def _report(self, findings=None):
        alerts = [FalcoAlert.from_falco(_alert())]
        rows = [f.to_dict() for f in FalcoDetector().detect(alerts)]
        if findings is not None:
            rows = findings
        return {
            "schema_version": "1.0",
            "generated_at": "2026-12-20T08:00:00+0800",
            "detector": {"rule_count": 7, "rules_fingerprint": "abc"},
            "summary": {"alerts": len(rows), "findings": len(rows),
                        "by_severity": {"medium": len(rows)}},
            "compliance": build_falco_compliance(rows),
            "findings": rows,
        }

    def test_html_escapes_dynamic_fields_and_is_self_contained(self):
        report = self._report()
        report["findings"][0]["reason"] = "<script>alert(1)</script>"
        report["findings"][0]["evidence"] = "<b>x</b>"
        report["findings"][0]["hostname"] = "<img src=x>"
        page = render_falco_html(report)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertNotIn("<b>x</b>", page)
        self.assertNotIn("<img src=x>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)
        self.assertNotIn("TOPSECRET", page)

    def test_markdown_escapes_pipe_and_html(self):
        report = self._report()
        report["findings"][0]["reason"] = "<b>x</b>|y"
        report["findings"][0]["evidence"] = "<i>r</i>|z"
        page = render_falco_markdown(report)
        self.assertNotIn("<b>x</b>", page)
        self.assertNotIn("<i>r</i>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;\\|y", page)
        self.assertIn("&lt;i&gt;r&lt;/i&gt;\\|z", page)
        self.assertNotIn("TOPSECRET", page)

    def test_empty_reports_render(self):
        report = self._report(findings=[])
        report["compliance"] = build_falco_compliance([])
        html_page = render_falco_html(report)
        md_page = render_falco_markdown(report)
        self.assertIn("无发现", html_page)
        self.assertIn("无发现", md_page)
        self.assertIn("无映射", md_page)

    def test_compliance_mapping_categories(self):
        rows = [f.to_dict() for f in FalcoDetector().detect(
            [FalcoAlert.from_falco(_alert())])]
        compliance = build_falco_compliance(rows)
        self.assertEqual(compliance["unmapped_categories"], [])
        self.assertIn("8.1.4.4 入侵防范", compliance["controls"])
        self.assertIn("参考映射", compliance["note"])


class FalcoCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_falco_cli_json_and_report_files(self):
        with tempfile.TemporaryDirectory() as td:
            html_path = Path(td) / "report.html"
            md_path = Path(td) / "report.md"
            code, out, err = self._run([
                "falco", "examples/falco-alerts.jsonl",
                "--out-html", str(html_path), "--out-md", str(md_path),
                "--json",
            ])
            self.assertEqual(code, 1, err)
            report = json.loads(out)
            self.assertEqual(report["summary"]["alerts"], 5)
            self.assertEqual(report["summary"]["findings"], 5)
            self.assertEqual(report["detector"]["rule_count"], 7)
            self.assertIn("compliance", report)
            html_text = html_path.read_text(encoding="utf-8")
            md_text = md_path.read_text(encoding="utf-8")
            self.assertIn("Sec-AI Falco 运行时告警报告", html_text)
            self.assertIn("Sec-AI Falco 运行时告警报告", md_text)
            self.assertNotIn("Terminal shell in container (user=root", html_text)
            self.assertNotIn("Terminal shell in container (user=root", md_text)

    def test_falco_cli_text_output(self):
        code, out, err = self._run(["falco", "examples/falco-alerts.jsonl"])
        self.assertEqual(code, 1, err)
        self.assertIn("告警 5 条 · 发现 5 条", out)
        self.assertIn("UNCONFIRMED", out)

    def test_falco_cli_empty_file_returns_ok(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "empty.jsonl"
            path.write_text("\n", encoding="utf-8")
            code, out, err = self._run(["falco", str(path), "--json"])
            self.assertEqual(code, 0, err)
            report = json.loads(out)
            self.assertEqual(report["summary"]["findings"], 0)

    def test_falco_cli_usage_errors(self):
        code, _, err = self._run(["falco"])
        self.assertEqual(code, 2)
        self.assertIn("需要指定 Falco 告警", err)
        code, _, err = self._run([
            "falco", "examples/falco-alerts.jsonl", "--max-records", "0"])
        self.assertEqual(code, 2)
        self.assertIn("--max-records", err)
        code, _, err = self._run(["falco", "examples/nope.jsonl"])
        self.assertEqual(code, 2)
        self.assertIn("告警不可用", err)

    def test_falco_cli_bad_input_does_not_echo_raw_output(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "bad.jsonl"
            bad = _alert(priority="bogus")
            path.write_text(json.dumps(bad) + "\n", encoding="utf-8")
            code, _, err = self._run(["falco", str(path)])
        self.assertEqual(code, 2)
        self.assertIn("line 1", err)
        self.assertNotIn("TOPSECRET", err)

    def test_falco_cli_bad_report_path_returns_usage(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "missing-dir" / "report.html"
            code, _, err = self._run([
                "falco", "examples/falco-alerts.jsonl", "--out-html", str(bad)])
        self.assertEqual(code, 2)
        self.assertIn("报告写入失败", err)

    def test_overview_with_falco(self):
        code, out, err = self._run([
            "overview", "--falco", "examples/falco-alerts.jsonl", "--json"])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        self.assertEqual(report["summary"]["by_domain"], {"falco": 5})
        domain = report["domains"][0]
        self.assertEqual(domain["domain"], "falco")
        self.assertEqual(domain["label"], "运行时告警（Falco）")
        self.assertEqual(domain["items"], 5)
        self.assertEqual(domain["findings"], 5)
        self.assertNotIn("Terminal shell in container (user=root", out)

    def test_runpack_hospital_edge_accepts_falco_and_code_security_rejects(self):
        code, out, err = self._run([
            "runpack", "hospital-edge",
            "--falco", "examples/falco-alerts.jsonl", "--json",
        ])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        self.assertEqual(report["summary"]["by_domain"], {"falco": 5})
        code, _, err = self._run([
            "runpack", "code-security",
            "--falco", "examples/falco-alerts.jsonl",
        ])
        self.assertEqual(code, 2)
        self.assertIn("不属于包", err)


class FalcoPlatformGateTest(unittest.TestCase):
    def test_doctor_probes_falco_connector(self):
        platform = build_platform(falco_file="examples/falco-alerts.jsonl")
        try:
            report = platform.doctor()
        finally:
            platform.close()
        entry = next(p for p in report["providers"] if p["name"] == "falco")
        self.assertEqual(entry["status"], "ready")
        self.assertTrue(entry["connector"]["ok"])
        self.assertEqual(entry["connector"]["checked"], 5)
        self.assertEqual(entry["connector"]["schema_version"], "1.0")
        pack = next(p for p in report["packs"] if p["id"] == "hospital-edge")
        self.assertIn("falco", pack["providers"])

    def test_doctor_reports_invalid_falco_as_issue(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "falco.jsonl"
            path.write_text("{broken\n", encoding="utf-8")
            platform = build_platform(falco_file=path)
            try:
                report = platform.doctor()
            finally:
                platform.close()
        self.assertFalse(report["ready"])
        self.assertTrue(any("falco" in issue for issue in report["issues"]))

    def test_doctor_and_capabilities_cli_with_falco_file(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run([
                "doctor", "--falco-file", "examples/falco-alerts.jsonl"])
        self.assertEqual(code, 0, err.getvalue())
        self.assertIn("falco: ready", out.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = engine_main.run([
                "capabilities", "--falco-file", "examples/falco-alerts.jsonl",
                "--json",
            ])
        self.assertEqual(code, 0)
        report = json.loads(out.getvalue())
        self.assertIn("runtime.falco", json.dumps(report))

    def test_gate_passes_fixed_cases(self):
        result = run_falco_gate()
        self.assertTrue(result["ok"])
        self.assertEqual(result["rule_count"], 7)
        self.assertEqual(result["case_count"], 9)
        self.assertEqual(result["passed"], 9)
        self.assertEqual(result["failed"], 0)


if __name__ == "__main__":
    unittest.main()
