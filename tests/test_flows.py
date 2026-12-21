"""网络流快照单测：provider、flow schema、connector、平台装配与 CLI。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.composition import build_platform
from engine.connectors import ConnectorError, FlowConnector, FlowRecord
from engine.connectors.flows import FLOW_SCHEMA_VERSION
from engine.providers import FlowFileProvider, ProviderError


def _flow(**overrides) -> dict:
    base = {
        "schema_version": FLOW_SCHEMA_VERSION,
        "source": "mirror-port",
        "observed_at": "2026-12-20T08:00:00Z",
        "src_ip": "192.0.2.30",
        "src_port": 51514,
        "dst_ip": "192.0.2.10",
        "dst_port": 104,
        "protocol": "TCP",
        "bytes": 4200,
        "packets": 18,
        "duration_ms": 320,
    }
    base.update(overrides)
    return base


class FlowProviderTest(unittest.TestCase):
    def test_health_states(self):
        self.assertEqual(FlowFileProvider().health().status, "unconfigured")
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "nope.jsonl"
            self.assertEqual(FlowFileProvider(missing).health().status, "unavailable")
            path = Path(td) / "flows.jsonl"
            path.write_text("{}\n", encoding="utf-8")
            self.assertEqual(FlowFileProvider(path).health().status, "ready")

    def test_read_is_bounded(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "flows.jsonl"
            path.write_text("a\nb\nc\n", encoding="utf-8")
            provider = FlowFileProvider(path, max_lines=2)
            self.assertEqual(provider.read(), ["a", "b"])
            cap = provider.capabilities()[0]
            self.assertEqual(cap.id, "network.flow")
            self.assertEqual(cap.side_effect, "read-only")
            self.assertEqual(cap.domains, ("网络",))

    def test_read_unconfigured_raises(self):
        with self.assertRaises(ProviderError):
            FlowFileProvider().read()


class FlowRecordTest(unittest.TestCase):
    def test_valid_flow_derives_id_and_normalizes_protocol(self):
        flow = FlowRecord.from_dict(_flow())
        self.assertEqual(flow.protocol, "tcp")
        self.assertTrue(flow.flow_id.startswith("flow-"))
        self.assertEqual(len(flow.flow_id), 21)
        again = FlowRecord.from_dict(_flow())
        self.assertEqual(flow.flow_id, again.flow_id)
        data = flow.to_dict()
        self.assertEqual(FlowRecord.from_dict(data).flow_id, flow.flow_id)

    def test_optional_fields_default(self):
        minimal = _flow()
        for key in ("src_port", "bytes", "packets", "duration_ms"):
            minimal.pop(key)
        flow = FlowRecord.from_dict(minimal)
        self.assertEqual((flow.src_port, flow.bytes, flow.packets, flow.duration_ms),
                         (0, 0, 0, 0))

    def test_unknown_missing_and_version_rejected(self):
        with self.assertRaises(ConnectorError):
            FlowRecord.from_dict(_flow(extra=1))
        missing = _flow()
        missing.pop("dst_ip")
        with self.assertRaises(ConnectorError):
            FlowRecord.from_dict(missing)
        with self.assertRaises(ConnectorError):
            FlowRecord.from_dict(_flow(schema_version="9.9"))

    def test_bad_values_rejected(self):
        bad_cases = [
            {"src_ip": "not-an-ip"},
            {"dst_ip": "999.1.1.1"},
            {"dst_port": 0},
            {"dst_port": 70000},
            {"dst_port": True},
            {"src_port": -1},
            {"bytes": -5},
            {"packets": "10"},
            {"protocol": ""},
            {"source": "x" * 200},
        ]
        for overrides in bad_cases:
            with self.subTest(overrides=overrides):
                with self.assertRaises(ConnectorError):
                    FlowRecord.from_dict(_flow(**overrides))

    def test_flow_id_mismatch_rejected(self):
        with self.assertRaises(ConnectorError):
            FlowRecord.from_dict(_flow(flow_id="flow-0000000000000000"))


class FlowConnectorTest(unittest.TestCase):
    def test_connector_reads_records_and_skips_blank(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "flows.jsonl"
            path.write_text(
                json.dumps(_flow()) + "\n\n" + json.dumps(_flow(dst_port=443)) + "\n",
                encoding="utf-8")
            records = FlowConnector(path).records()
        self.assertEqual(len(records), 2)
        self.assertEqual(records[1].dst_port, 443)

    def test_connector_error_has_line_number_without_raw(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "flows.jsonl"
            path.write_text(json.dumps(_flow()) + "\n{not json secret=abc\n",
                             encoding="utf-8")
            with self.assertRaises(ConnectorError) as ctx:
                FlowConnector(path).records()
        self.assertIn("line 2", str(ctx.exception))
        self.assertNotIn("secret=abc", str(ctx.exception))


class FlowPlatformTest(unittest.TestCase):
    def test_doctor_probes_flow_connector(self):
        platform = build_platform(flow_file="examples/network-flows.jsonl")
        try:
            report = platform.doctor()
        finally:
            platform.close()
        entry = next(p for p in report["providers"] if p["name"] == "flow")
        self.assertEqual(entry["status"], "ready")
        self.assertTrue(entry["connector"]["ok"])
        self.assertEqual(entry["connector"]["checked"], 3)
        self.assertEqual(entry["connector"]["schema_version"], "1.0")
        pack = next(p for p in report["packs"] if p["id"] == "hospital-edge")
        self.assertIn("flow", pack["providers"])
        self.assertIn("网络", pack["domains"])

    def test_doctor_reports_invalid_flow_as_issue(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "flows.jsonl"
            path.write_text("{broken\n", encoding="utf-8")
            platform = build_platform(flow_file=path)
            try:
                report = platform.doctor()
            finally:
                platform.close()
        self.assertFalse(report["ready"])
        self.assertTrue(any("flow" in issue for issue in report["issues"]))

    def test_doctor_and_capabilities_with_flow_file(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(
                ["doctor", "--flow-file", "examples/network-flows.jsonl"])
        self.assertEqual(code, 0, err.getvalue())
        self.assertIn("flow: ready", out.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = engine_main.run([
                "capabilities", "--flow-file", "examples/network-flows.jsonl",
                "--json",
            ])
        self.assertEqual(code, 0)
        report = json.loads(out.getvalue())
        self.assertIn("network.flow", json.dumps(report))


if __name__ == "__main__":
    unittest.main()
