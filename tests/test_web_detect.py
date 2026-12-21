"""Web 访问日志检测规则单测：规则命中、Finding 契约、CLI 与固定集门禁。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from urllib.parse import quote

from engine import main as engine_main
from engine.connectors.web import WebAccessRecord
from engine.detect.web import (
    WEB_RULES,
    WebDetector,
    web_rules_fingerprint,
)


def _record(**overrides) -> WebAccessRecord:
    base = {
        "schema_version": "1.0",
        "source": "nginx-export",
        "observed_at": "2026-12-20T08:00:00Z",
        "src_ip": "192.0.2.50",
        "method": "GET",
        "host": "portal.example",
        "path": "/",
        "status": 200,
        "user_agent": "Mozilla/5.0",
        "resp_bytes": 512,
    }
    base.update(overrides)
    return WebAccessRecord.from_dict(base)


class WebDetectorTest(unittest.TestCase):
    def test_clean_record_has_no_findings(self):
        self.assertEqual(WebDetector().detect([_record()]), ())

    def test_each_rule_matches(self):
        detector = WebDetector()
        for rule in WEB_RULES:
            with self.subTest(rule=rule.rule_id):
                if rule.threshold:
                    records = [
                        _record(src_ip="192.0.2.60", path=f"/p-{i}", status=404)
                        for i in range(rule.threshold)
                    ]
                elif rule.path_markers:
                    marker = quote(rule.path_markers[0], safe="/.")
                    records = [_record(path="/x/" + marker)]
                else:
                    records = [_record(user_agent=rule.user_agent_markers[0])]
                hits = [f.rule_id for f in detector.detect(records)]
                self.assertIn(rule.rule_id, hits)

    def test_sqli_detection_decodes_plus_and_percent(self):
        detector = WebDetector()
        for path in ("/login?id=1%20OR%201=1",
                     "/item?id=1+UNION+SELECT+password",
                     "/item?id=1';%20--"):
            with self.subTest(path=path):
                hits = [f.rule_id for f in detector.detect([_record(path=path)])]
                self.assertIn("web_sqli_path", hits)

    def test_traversal_detection_double_encoded(self):
        detector = WebDetector()
        hits = [f.rule_id for f in detector.detect(
            [_record(path="/files/%252e%252e%252fsecret")])]
        self.assertEqual(hits, ["web_path_traversal"])

    def test_path_rules_do_not_hit_normal_paths(self):
        detector = WebDetector()
        for path in ("/api/items", "/report?range=2026-12--2026-12",
                     "/docs/select-guide", "/static/app.js"):
            with self.subTest(path=path):
                self.assertEqual(detector.detect([_record(path=path)]), ())

    def test_scanner_ua_is_case_insensitive(self):
        detector = WebDetector()
        hits = detector.detect([_record(user_agent="SQLMap/1.7")])
        self.assertEqual([f.rule_id for f in hits], ["web_scanner_ua"])
        self.assertIn("sqlmap", hits[0].evidence)

    def test_aggregate_requires_distinct_404_paths_at_threshold(self):
        detector = WebDetector()
        below = [_record(src_ip="192.0.2.61", path=f"/p-{i}", status=404)
                 for i in range(9)]
        self.assertEqual(detector.detect(below), ())
        repeated = [_record(src_ip="192.0.2.62", path="/same", status=404)
                    for _ in range(12)]
        self.assertEqual(detector.detect(repeated), ())
        threshold = [_record(src_ip="192.0.2.63", path=f"/p-{i}", status=404)
                     for i in range(10)]
        hits = detector.detect(threshold)
        self.assertEqual([f.rule_id for f in hits], ["web_scan_404_aggregate"])
        self.assertEqual(hits[0].access_id, "")
        self.assertTrue(hits[0].finding_id.startswith("wf-"))
        self.assertIn("10 个不同路径", hits[0].evidence)
        # 200 响应不计入聚合
        ok200 = [_record(src_ip="192.0.2.64", path=f"/p-{i}", status=200)
                 for i in range(10)]
        self.assertEqual(detector.detect(ok200), ())

    def test_finding_fields_and_unconfirmed(self):
        detector = WebDetector()
        finding = detector.detect(
            [_record(path="/.env")])[0]
        self.assertEqual(finding.rule_id, "web_sensitive_path")
        self.assertEqual(finding.category, "敏感路径探测")
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.verification_status, "UNCONFIRMED")
        self.assertTrue(finding.finding_id.startswith("wf-"))
        self.assertEqual(finding.finding_id, detector.detect(
            [_record(path="/.env")])[0].finding_id)
        data = finding.to_dict()
        self.assertEqual(data["src_ip"], "192.0.2.50")
        self.assertEqual(data["path"], "/.env")
        self.assertIn("人工核对", data["recommendation"])

    def test_fingerprint_changes_with_rules(self):
        base = web_rules_fingerprint()
        changed = tuple(
            replace(rule, severity="low") if rule.rule_id == "web_sqli_path" else rule
            for rule in WEB_RULES
        )
        self.assertNotEqual(web_rules_fingerprint(changed), base)
        self.assertEqual(WebDetector().count, len(WEB_RULES))


class WebCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_web_cli_reports_findings_and_exit_code(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "web.jsonl"
            dirty = _record(path="/.env").to_dict()
            clean = _record().to_dict()
            path.write_text(json.dumps(dirty) + "\n" + json.dumps(clean) + "\n",
                            encoding="utf-8")
            code, out, _ = self._run(["web", str(path)])
            self.assertEqual(code, 1)
            self.assertIn("敏感路径探测", out)
            self.assertIn("UNCONFIRMED", out)
            self.assertIn("记录 2 条 · 发现 1 条", out)
            code, out, _ = self._run(["web", str(path), "--json"])
            self.assertEqual(code, 1)
            report = json.loads(out)
            self.assertEqual(report["summary"]["records"], 2)
            self.assertEqual(report["summary"]["findings"], 1)
            self.assertEqual(report["summary"]["by_rule"],
                             {"web_sensitive_path": 1})
            self.assertEqual(report["detector"]["rules_fingerprint"],
                             WebDetector().fingerprint)

    def test_web_cli_clean_snapshot_exits_ok(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "web.jsonl"
            path.write_text(json.dumps(_record().to_dict()) + "\n",
                            encoding="utf-8")
            code, out, _ = self._run(["web", str(path)])
        self.assertEqual(code, 0)
        self.assertIn("发现 0 条", out)

    def test_web_cli_usage_and_bad_snapshot(self):
        code, _, err = self._run(["web"])
        self.assertEqual(code, 2)
        self.assertIn("需要指定 Web 访问日志快照文件", err)
        code, _, err = self._run(["web", "/nonexistent/web.jsonl"])
        self.assertEqual(code, 2)
        self.assertIn("快照不可用", err)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "web.jsonl"
            path.write_text("{not json secret=abc\n", encoding="utf-8")
            code, _, err = self._run(["web", str(path)])
            self.assertEqual(code, 2)
            self.assertIn("line 1", err)
            self.assertNotIn("secret=abc", err)
            code, _, err = self._run(
                ["web", str(path), "--max-records", "0"])
            self.assertEqual(code, 2)
            self.assertIn("必须为正", err)


class WebGateTest(unittest.TestCase):
    def test_gate_passes_and_covers_every_rule(self):
        from bench.web_gate import load_cases, run_gate

        result = run_gate()
        self.assertTrue(result["ok"], result["mismatches"])
        self.assertEqual(result["failed"], 0)
        covered = {
            rule_id
            for case in load_cases()
            for rule_id in case["expect_rules"]
        }
        self.assertEqual(covered, {rule.rule_id for rule in WEB_RULES})

    def test_gate_detects_tampered_expectation(self):
        from bench.web_gate import load_cases, run_gate

        cases = load_cases()
        cases[0] = {**cases[0], "expect_rules": ["web_xss_path"]}
        result = run_gate(cases)
        self.assertFalse(result["ok"])
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["mismatches"][0]["index"], 0)


if __name__ == "__main__":
    unittest.main()
