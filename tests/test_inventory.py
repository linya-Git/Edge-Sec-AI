"""被动发现设备快照单测：provider、观测 schema、connector、平台装配与 CLI。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.composition import build_platform
from engine.connectors import ConnectorError, InventoryConnector
from engine.connectors.inventory import (
    DeviceObservation,
    OBSERVATION_SCHEMA_VERSION,
)
from engine.providers import InventoryFileProvider, ProviderError


def _observation(**overrides) -> dict:
    base = {
        "schema_version": OBSERVATION_SCHEMA_VERSION,
        "source": "passive-tap",
        "observed_at": "2026-12-20T08:00:00Z",
        "ip": "192.0.2.10",
        "vendor": "示例医疗",
        "device_class": "监护仪",
        "protocols": ["dicom"],
        "open_ports": [104, 80],
    }
    base.update(overrides)
    return base


class InventoryProviderTest(unittest.TestCase):
    def test_health_states(self):
        self.assertEqual(InventoryFileProvider().health().status, "unconfigured")
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "nope.jsonl"
            self.assertEqual(
                InventoryFileProvider(missing).health().status, "unavailable")
            path = Path(td) / "devices.jsonl"
            path.write_text("{}\n", encoding="utf-8")
            self.assertEqual(InventoryFileProvider(path).health().status, "ready")

    def test_read_is_bounded(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "devices.jsonl"
            path.write_text("a\nb\nc\n", encoding="utf-8")
            provider = InventoryFileProvider(path, max_lines=2)
            self.assertEqual(provider.read(), ["a", "b"])
            self.assertEqual(provider.capabilities()[0].id, "inventory.passive")
            self.assertEqual(provider.capabilities()[0].side_effect, "read-only")

    def test_read_unconfigured_raises(self):
        with self.assertRaises(ProviderError):
            InventoryFileProvider().read()


class ObservationSchemaTest(unittest.TestCase):
    def test_valid_observation_derives_id_and_normalizes(self):
        obs = DeviceObservation.from_dict(_observation())
        self.assertEqual(len(obs.observation_id), 16)
        self.assertEqual(obs.open_ports, (80, 104))
        self.assertEqual(obs.to_dict()["open_ports"], [80, 104])
        again = DeviceObservation.from_dict(_observation())
        self.assertEqual(obs.observation_id, again.observation_id)
        data = obs.to_dict()
        self.assertEqual(
            DeviceObservation.from_dict(data).observation_id, obs.observation_id)

    def test_unknown_missing_and_version_rejected(self):
        with self.assertRaises(ConnectorError):
            DeviceObservation.from_dict(_observation(extra=1))
        missing = _observation()
        missing.pop("ip")
        with self.assertRaises(ConnectorError):
            DeviceObservation.from_dict(missing)
        with self.assertRaises(ConnectorError):
            DeviceObservation.from_dict(_observation(schema_version="2.0"))
        with self.assertRaises(ConnectorError):
            DeviceObservation.from_dict([])

    def test_field_validation(self):
        bad = [
            _observation(ip="not-an-ip"),
            _observation(source=""),
            _observation(observed_at=1),
            _observation(mac=1),
            _observation(vendor="x" * 129),
            _observation(protocols="dicom"),
            _observation(protocols=[1]),
            _observation(open_ports="80"),
            _observation(open_ports=[0]),
            _observation(open_ports=[70000]),
            _observation(open_ports=[True]),
            _observation(observation_id="wrong"),
        ]
        for index, data in enumerate(bad):
            with self.subTest(index=index):
                with self.assertRaises(ConnectorError):
                    DeviceObservation.from_dict(data)

    def test_duplicate_protocols_and_ports_are_deduped(self):
        obs = DeviceObservation.from_dict(
            _observation(protocols=["http", "http"], open_ports=[80, 80, 23]))
        self.assertEqual(obs.protocols, ("http",))
        self.assertEqual(obs.open_ports, (23, 80))


class InventoryConnectorTest(unittest.TestCase):
    def _write(self, tmp, lines) -> Path:
        path = Path(tmp) / "devices.jsonl"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def test_records_skip_blank_lines_and_respect_limit(self):
        with tempfile.TemporaryDirectory() as td:
            path = self._write(td, [
                "",
                json.dumps(_observation(ip="192.0.2.10")),
                "   ",
                json.dumps(_observation(ip="192.0.2.11")),
            ])
            records = InventoryConnector(path, max_records=5).records()
            self.assertEqual(len(records), 2)
            self.assertEqual(records[1].ip, "192.0.2.11")

    def test_malformed_line_error_has_no_raw_content(self):
        with tempfile.TemporaryDirectory() as td:
            path = self._write(td, ["{not json secret=abc"])
            with self.assertRaises(ConnectorError) as ctx:
                InventoryConnector(path).records()
        self.assertIn("line 1", str(ctx.exception))
        self.assertNotIn("secret=abc", str(ctx.exception))

    def test_missing_file_raises_connector_error(self):
        with self.assertRaises(ConnectorError):
            InventoryConnector("/nonexistent/devices.jsonl").records()


class InventoryPlatformTest(unittest.TestCase):
    def test_doctor_probes_inventory_connector(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "devices.jsonl"
            path.write_text(
                "\n".join(json.dumps(_observation(ip=f"192.0.2.{i}"))
                          for i in (10, 11)) + "\n",
                encoding="utf-8",
            )
            platform = build_platform(inventory_file=path)
            try:
                report = platform.doctor()
                caps = platform.capabilities()
            finally:
                platform.close()
        entry = next(p for p in report["providers"] if p["name"] == "inventory")
        self.assertEqual(entry["status"], "ready")
        self.assertTrue(entry["connector"]["ok"])
        self.assertEqual(entry["connector"]["checked"], 2)
        self.assertEqual(entry["connector"]["schema_version"], "1.0")
        self.assertTrue(entry["policy"][0]["allowed"])
        pack = next(p for p in report["packs"] if p["id"] == "hospital-edge")
        self.assertIn("inventory", pack["providers"])
        self.assertIn("inventory.passive", caps["providers"]["inventory"][0]["id"])

    def test_doctor_reports_invalid_inventory_as_issue(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "devices.jsonl"
            path.write_text('{"schema_version": "1.0"}\n', encoding="utf-8")
            platform = build_platform(inventory_file=path)
            try:
                report = platform.doctor()
            finally:
                platform.close()
        self.assertFalse(report["ready"])
        self.assertTrue(any("连接器校验失败" in issue for issue in report["issues"]))


class InventoryCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_doctor_and_capabilities_with_inventory_file(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "devices.jsonl"
            path.write_text(
                json.dumps(_observation()) + "\n", encoding="utf-8")
            code, out, _ = self._run(["doctor", "--inventory-file", str(path)])
            self.assertEqual(code, 0)
            self.assertIn("inventory: ready", out)
            self.assertIn("connector schema 1.0 校验 1 条", out)
            code, out, _ = self._run(
                ["capabilities", "--inventory-file", str(path), "--json"])
            self.assertEqual(code, 0)
            report = json.loads(out)
            self.assertIn("inventory.passive", json.dumps(report))


if __name__ == "__main__":
    unittest.main()
