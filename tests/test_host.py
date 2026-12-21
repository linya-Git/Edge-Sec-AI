"""主机/端点快照单测：provider、HostSnapshot schema、connector、平台装配与 CLI。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.composition import build_platform
from engine.connectors import ConnectorError, HOST_SCHEMA_VERSION, HostSnapshot, HostSnapshotConnector
from engine.providers import HostSnapshotProvider, ProviderError


def _snapshot(**overrides) -> dict:
    base = {
        "schema_version": HOST_SCHEMA_VERSION,
        "source": "agent-export",
        "observed_at": "2026-12-20T08:00:00Z",
        "hostname": "ward-pc-01.example",
        "os": "linux",
        "kernel": "5.15.0-demo",
        "arch": "x86_64",
        "packages": [
            {"name": "curl", "version": "8.5.0"},
            {"name": "openssh-server", "version": "9.6"},
            {"name": "curl", "version": "8.5.0"},
        ],
        "listening": [
            {"port": 22, "proto": "TCP", "bind": "0.0.0.0"},
            {"port": 631, "proto": "tcp", "bind": "127.0.0.1"},
        ],
        "services": [
            {"name": "SSH", "state": "RUNNING"},
            {"name": "cups", "state": "running"},
        ],
    }
    base.update(overrides)
    return base


class HostProviderTest(unittest.TestCase):
    def test_health_states(self):
        self.assertEqual(HostSnapshotProvider().health().status, "unconfigured")
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "nope.jsonl"
            self.assertEqual(HostSnapshotProvider(missing).health().status, "unavailable")
            path = Path(td) / "host.jsonl"
            path.write_text("{}\n", encoding="utf-8")
            self.assertEqual(HostSnapshotProvider(path).health().status, "ready")

    def test_read_is_bounded_and_declares_capability(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "host.jsonl"
            path.write_text("a\nb\nc\n", encoding="utf-8")
            provider = HostSnapshotProvider(path, max_lines=2)
            self.assertEqual(provider.read(), ["a", "b"])
            cap = provider.capabilities()[0]
            self.assertEqual(cap.id, "host.snapshot")
            self.assertEqual(cap.side_effect, "read-only")
            self.assertEqual(cap.domains, ("主机/端点",))

    def test_read_unconfigured_raises(self):
        with self.assertRaises(ProviderError):
            HostSnapshotProvider().read()


class HostSnapshotTest(unittest.TestCase):
    def test_valid_snapshot_derives_key_and_normalizes(self):
        snap = HostSnapshot.from_dict(_snapshot())
        self.assertTrue(snap.host_key.startswith("host-"))
        self.assertEqual(len(snap.host_key), 21)
        self.assertEqual(snap.packages, (
            ("curl", "8.5.0"), ("openssh-server", "9.6")))
        self.assertEqual(snap.listening, (
            (22, "tcp", "0.0.0.0"), (631, "tcp", "127.0.0.1")))
        self.assertEqual(snap.services, (("cups", "running"), ("ssh", "running")))
        again = HostSnapshot.from_dict(_snapshot())
        self.assertEqual(snap.host_key, again.host_key)
        data = snap.to_dict()
        self.assertEqual(HostSnapshot.from_dict(data).host_key, snap.host_key)

    def test_optional_fields_default(self):
        minimal = {
            "schema_version": HOST_SCHEMA_VERSION,
            "source": "agent-export",
            "observed_at": "2026-12-20T08:00:00Z",
            "hostname": "edge-01.example",
        }
        snap = HostSnapshot.from_dict(minimal)
        self.assertEqual((snap.os, snap.kernel, snap.arch), ("", "", ""))
        self.assertEqual((snap.packages, snap.listening, snap.services),
                         ((), (), ()))

    def test_unknown_missing_and_version_rejected(self):
        with self.assertRaises(ConnectorError):
            HostSnapshot.from_dict(_snapshot(extra=1))
        missing = _snapshot()
        missing.pop("hostname")
        with self.assertRaises(ConnectorError):
            HostSnapshot.from_dict(missing)
        with self.assertRaises(ConnectorError):
            HostSnapshot.from_dict(_snapshot(schema_version="9.9"))

    def test_bad_values_rejected(self):
        bad_cases = [
            {"source": ""},
            {"source": "x" * 200},
            {"hostname": ""},
            {"hostname": "x" * 300},
            {"os": 1},
            {"packages": "curl"},
            {"packages": [{"name": "curl"}]},
            {"packages": [{"name": "curl", "version": "8", "extra": 1}]},
            {"packages": [{"name": "", "version": "8"}]},
            {"listening": "22"},
            {"listening": [{"port": 22, "proto": "tcp"}]},
            {"listening": [{"port": True, "proto": "tcp", "bind": "0.0.0.0"}]},
            {"listening": [{"port": 0, "proto": "tcp", "bind": "0.0.0.0"}]},
            {"listening": [{"port": 70000, "proto": "tcp", "bind": "0.0.0.0"}]},
            {"listening": [{"port": 22, "proto": "icmp", "bind": "0.0.0.0"}]},
            {"listening": [{"port": 22, "proto": "tcp", "bind": ""}]},
            {"listening": [{"port": 22, "proto": "tcp", "bind": "0.0.0.0 x"}]},
            {"services": [{"name": "ssh"}]},
            {"services": [{"name": "ssh", "state": "weird"}]},
        ]
        for overrides in bad_cases:
            with self.subTest(overrides=overrides):
                with self.assertRaises(ConnectorError):
                    HostSnapshot.from_dict(_snapshot(**overrides))

    def test_host_key_mismatch_rejected(self):
        with self.assertRaises(ConnectorError):
            HostSnapshot.from_dict(_snapshot(host_key="host-0000000000000000"))


class HostConnectorTest(unittest.TestCase):
    def test_connector_reads_records_and_skips_blank(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "host.jsonl"
            path.write_text(
                json.dumps(_snapshot()) + "\n\n"
                + json.dumps(_snapshot(hostname="edge-02.example")) + "\n",
                encoding="utf-8")
            records = HostSnapshotConnector(path).records()
        self.assertEqual(len(records), 2)
        self.assertEqual(records[1].hostname, "edge-02.example")

    def test_connector_error_has_line_number_without_raw(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "host.jsonl"
            path.write_text(json.dumps(_snapshot()) + "\n{not json secret=abc\n",
                             encoding="utf-8")
            with self.assertRaises(ConnectorError) as ctx:
                HostSnapshotConnector(path).records()
        self.assertIn("line 2", str(ctx.exception))
        self.assertNotIn("secret=abc", str(ctx.exception))


class HostPlatformTest(unittest.TestCase):
    def test_doctor_probes_host_connector(self):
        platform = build_platform(host_file="examples/host-snapshots.jsonl")
        try:
            report = platform.doctor()
        finally:
            platform.close()
        entry = next(p for p in report["providers"] if p["name"] == "host")
        self.assertEqual(entry["status"], "ready")
        self.assertTrue(entry["connector"]["ok"])
        self.assertEqual(entry["connector"]["checked"], 2)
        self.assertEqual(entry["connector"]["schema_version"], "1.0")
        pack = next(p for p in report["packs"] if p["id"] == "hospital-edge")
        self.assertIn("host", pack["providers"])

    def test_doctor_reports_invalid_host_as_issue(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "host.jsonl"
            path.write_text("{broken\n", encoding="utf-8")
            platform = build_platform(host_file=path)
            try:
                report = platform.doctor()
            finally:
                platform.close()
        self.assertFalse(report["ready"])
        self.assertTrue(any("host" in issue for issue in report["issues"]))

    def test_doctor_and_capabilities_with_host_file(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(
                ["doctor", "--host-file", "examples/host-snapshots.jsonl"])
        self.assertEqual(code, 0, err.getvalue())
        self.assertIn("host: ready", out.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = engine_main.run([
                "capabilities", "--host-file", "examples/host-snapshots.jsonl",
                "--json",
            ])
        self.assertEqual(code, 0)
        report = json.loads(out.getvalue())
        self.assertIn("host.snapshot", json.dumps(report))


if __name__ == "__main__":
    unittest.main()
