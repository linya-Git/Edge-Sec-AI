"""主机快照检测规则单测：规则命中、Finding 契约、CLI 与固定集门禁。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from engine import main as engine_main
from engine.connectors.host import HostSnapshot
from engine.detect.host import (
    HOST_RULES,
    HostDetector,
    host_rules_fingerprint,
)


def _snapshot(**overrides) -> HostSnapshot:
    base = {
        "schema_version": "1.0",
        "source": "agent-export",
        "observed_at": "2026-12-20T08:00:00Z",
        "hostname": "ward-pc-01.example",
        "os": "linux",
        "listening": [
            {"port": 22, "proto": "tcp", "bind": "0.0.0.0"},
            {"port": 443, "proto": "tcp", "bind": "0.0.0.0"},
        ],
        "services": [
            {"name": "ssh", "state": "running"},
            {"name": "nginx", "state": "running"},
        ],
    }
    base.update(overrides)
    return HostSnapshot.from_dict(base)


class HostDetectorTest(unittest.TestCase):
    def test_clean_snapshot_has_no_findings(self):
        self.assertEqual(HostDetector().detect([_snapshot()]), ())

    def test_each_rule_matches(self):
        detector = HostDetector()
        for rule in HOST_RULES:
            with self.subTest(rule=rule.rule_id):
                overrides: dict = {}
                if rule.ports:
                    overrides["listening"] = [
                        {"port": rule.ports[0], "proto": "tcp", "bind": "0.0.0.0"}]
                if rule.services:
                    overrides["services"] = [
                        {"name": rule.services[0], "state": "running"}]
                hits = [f.rule_id for f in detector.detect(
                    [_snapshot(**overrides)])]
                self.assertIn(rule.rule_id, hits)

    def test_loopback_bind_is_not_exposed(self):
        detector = HostDetector()
        for bind in ("127.0.0.1", "127.0.0.53", "::1", "[::1]", "localhost"):
            with self.subTest(bind=bind):
                snap = _snapshot(listening=[
                    {"port": 23, "proto": "tcp", "bind": bind},
                    {"port": 3389, "proto": "tcp", "bind": bind},
                ])
                self.assertEqual(detector.detect([snap]), ())

    def test_non_loopback_bind_matches_port_rule_once(self):
        detector = HostDetector()
        snap = _snapshot(listening=[
            {"port": 21, "proto": "tcp", "bind": "0.0.0.0"},
            {"port": 23, "proto": "tcp", "bind": "192.0.2.10"},
        ])
        hits = detector.detect([snap])
        self.assertEqual([f.rule_id for f in hits], ["plaintext_admin_port"])
        self.assertIn("21/tcp@0.0.0.0", hits[0].evidence)
        self.assertIn("23/tcp@192.0.2.10", hits[0].evidence)

    def test_risky_service_requires_running(self):
        detector = HostDetector()
        stopped = _snapshot(services=[{"name": "telnetd", "state": "stopped"}])
        self.assertEqual(detector.detect([stopped]), ())
        running = _snapshot(services=[
            {"name": "telnetd", "state": "running"},
            {"name": "vsftpd", "state": "running"},
        ])
        hits = detector.detect([running])
        self.assertEqual([f.rule_id for f in hits], ["risky_service"])
        self.assertIn("telnetd", hits[0].evidence)
        self.assertIn("vsftpd", hits[0].evidence)

    def test_multi_rule_order_and_fields(self):
        detector = HostDetector()
        snap = _snapshot(
            listening=[{"port": 23, "proto": "tcp", "bind": "0.0.0.0"},
                       {"port": 445, "proto": "tcp", "bind": "0.0.0.0"}],
            services=[{"name": "telnetd", "state": "running"}],
        )
        hits = detector.detect([snap])
        self.assertEqual([f.rule_id for f in hits],
                         ["plaintext_admin_port", "file_share_port", "risky_service"])
        finding = hits[0]
        self.assertEqual(finding.category, "明文管理端口")
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.hostname, "ward-pc-01.example")
        self.assertEqual(finding.verification_status, "UNCONFIRMED")
        self.assertTrue(finding.finding_id.startswith("hf-"))
        self.assertEqual(finding.finding_id, hits[0].finding_id)
        self.assertIn("人工核对", finding.to_dict()["recommendation"])

    def test_finding_id_stable_across_reads(self):
        detector = HostDetector()
        snap = _snapshot(listening=[
            {"port": 3389, "proto": "tcp", "bind": "0.0.0.0"}])
        first = detector.detect([snap])[0].finding_id
        again = detector.detect([_snapshot(listening=[
            {"port": 3389, "proto": "tcp", "bind": "0.0.0.0"}])])[0].finding_id
        self.assertEqual(first, again)

    def test_fingerprint_changes_with_rules(self):
        base = host_rules_fingerprint()
        changed = tuple(
            replace(rule, severity="low") if rule.rule_id == "database_port" else rule
            for rule in HOST_RULES
        )
        self.assertNotEqual(host_rules_fingerprint(changed), base)
        self.assertEqual(HostDetector().count, len(HOST_RULES))


class HostCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_host_cli_reports_findings_and_exit_code(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "host.jsonl"
            dirty = _snapshot(listening=[
                {"port": 23, "proto": "tcp", "bind": "0.0.0.0"}]).to_dict()
            clean = _snapshot(hostname="edge-02.example").to_dict()
            path.write_text(json.dumps(dirty) + "\n" + json.dumps(clean) + "\n",
                            encoding="utf-8")
            code, out, _ = self._run(["host", str(path)])
            self.assertEqual(code, 1)
            self.assertIn("明文管理端口", out)
            self.assertIn("UNCONFIRMED", out)
            self.assertIn("主机 2 台 · 发现 1 条", out)
            code, out, _ = self._run(["host", str(path), "--json"])
            self.assertEqual(code, 1)
            report = json.loads(out)
            self.assertEqual(report["summary"]["hosts"], 2)
            self.assertEqual(report["summary"]["findings"], 1)
            self.assertEqual(report["summary"]["by_rule"],
                             {"plaintext_admin_port": 1})
            self.assertEqual(report["detector"]["rules_fingerprint"],
                             HostDetector().fingerprint)

    def test_host_cli_clean_snapshot_exits_ok(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "host.jsonl"
            path.write_text(json.dumps(_snapshot().to_dict()) + "\n",
                            encoding="utf-8")
            code, out, _ = self._run(["host", str(path)])
        self.assertEqual(code, 0)
        self.assertIn("发现 0 条", out)

    def test_host_cli_usage_and_bad_snapshot(self):
        code, _, err = self._run(["host"])
        self.assertEqual(code, 2)
        self.assertIn("需要指定主机快照文件", err)
        code, _, err = self._run(["host", "/nonexistent/host.jsonl"])
        self.assertEqual(code, 2)
        self.assertIn("快照不可用", err)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "host.jsonl"
            path.write_text("{not json secret=abc\n", encoding="utf-8")
            code, _, err = self._run(["host", str(path)])
            self.assertEqual(code, 2)
            self.assertIn("line 1", err)
            self.assertNotIn("secret=abc", err)
            code, _, err = self._run(
                ["host", str(path), "--max-records", "0"])
            self.assertEqual(code, 2)
            self.assertIn("必须为正", err)


class HostGateTest(unittest.TestCase):
    def test_gate_passes_and_covers_every_rule(self):
        from bench.host_gate import load_cases, run_gate

        result = run_gate()
        self.assertTrue(result["ok"], result["mismatches"])
        self.assertEqual(result["failed"], 0)
        covered = {
            rule_id
            for case in load_cases()
            for rule_id in case["expect_rules"]
        }
        self.assertEqual(covered, {rule.rule_id for rule in HOST_RULES})
        self.assertEqual(result["rule_count"], len(HOST_RULES))
        self.assertEqual(result["fingerprint"], HostDetector().fingerprint)


if __name__ == "__main__":
    unittest.main()
