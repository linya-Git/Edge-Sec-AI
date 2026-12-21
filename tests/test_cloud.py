"""云资源配置快照单测：provider、resource schema、connector、平台装配与 CLI。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.composition import build_platform
from engine.connectors import CloudConnector, CloudResource, ConnectorError
from engine.connectors.cloud import CLOUD_SCHEMA_VERSION
from engine.providers import CloudConfigProvider, ProviderError


def _resource(**overrides) -> dict:
    base = {
        "schema_version": CLOUD_SCHEMA_VERSION,
        "source": "cloud-export",
        "observed_at": "2026-12-20T08:00:00Z",
        "provider": "Generic",
        "account_id": "acct-demo",
        "resource_id": "bucket-logs-001",
        "resource_type": "Storage_Bucket",
        "region": "cn-demo-1",
        "name": "公共日志桶",
        "public": True,
        "encryption": "None",
        "open_ports": [443, 80, 80],
    }
    base.update(overrides)
    return base


class CloudProviderTest(unittest.TestCase):
    def test_health_states(self):
        self.assertEqual(CloudConfigProvider().health().status, "unconfigured")
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "nope.jsonl"
            self.assertEqual(CloudConfigProvider(missing).health().status, "unavailable")
            path = Path(td) / "cloud.jsonl"
            path.write_text("{}\n", encoding="utf-8")
            self.assertEqual(CloudConfigProvider(path).health().status, "ready")

    def test_read_is_bounded(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "cloud.jsonl"
            path.write_text("a\nb\nc\n", encoding="utf-8")
            provider = CloudConfigProvider(path, max_lines=2)
            self.assertEqual(provider.read(), ["a", "b"])
            cap = provider.capabilities()[0]
            self.assertEqual(cap.id, "cloud.config")
            self.assertEqual(cap.side_effect, "read-only")
            self.assertEqual(cap.domains, ("云/容器/K8s",))

    def test_read_unconfigured_raises(self):
        with self.assertRaises(ProviderError):
            CloudConfigProvider().read()


class CloudResourceTest(unittest.TestCase):
    def test_valid_resource_derives_key_and_normalizes(self):
        res = CloudResource.from_dict(_resource())
        self.assertEqual(res.provider, "generic")
        self.assertEqual(res.resource_type, "storage_bucket")
        self.assertEqual(res.encryption, "none")
        self.assertEqual(res.open_ports, (80, 443))
        self.assertTrue(res.resource_key.startswith("res-"))
        self.assertEqual(len(res.resource_key), 20)
        again = CloudResource.from_dict(_resource())
        self.assertEqual(res.resource_key, again.resource_key)
        data = res.to_dict()
        self.assertEqual(CloudResource.from_dict(data).resource_key, res.resource_key)

    def test_optional_fields_default(self):
        minimal = {
            "schema_version": CLOUD_SCHEMA_VERSION,
            "source": "cloud-export",
            "observed_at": "2026-12-20T08:00:00Z",
            "provider": "generic",
            "resource_id": "vm-1",
            "resource_type": "instance",
        }
        res = CloudResource.from_dict(minimal)
        self.assertEqual((res.account_id, res.region, res.name), ("", "", ""))
        self.assertFalse(res.public)
        self.assertEqual(res.encryption, "")
        self.assertEqual(res.open_ports, ())

    def test_unknown_missing_and_version_rejected(self):
        with self.assertRaises(ConnectorError):
            CloudResource.from_dict(_resource(extra=1))
        missing = _resource()
        missing.pop("resource_type")
        with self.assertRaises(ConnectorError):
            CloudResource.from_dict(missing)
        with self.assertRaises(ConnectorError):
            CloudResource.from_dict(_resource(schema_version="9.9"))

    def test_bad_values_rejected(self):
        bad_cases = [
            {"provider": ""},
            {"resource_id": ""},
            {"resource_id": "x" * 300},
            {"resource_type": ""},
            {"public": "yes"},
            {"public": 1},
            {"encryption": 1},
            {"open_ports": "80"},
            {"open_ports": [0]},
            {"open_ports": [70000]},
            {"open_ports": [True]},
            {"source": "x" * 200},
        ]
        for overrides in bad_cases:
            with self.subTest(overrides=overrides):
                with self.assertRaises(ConnectorError):
                    CloudResource.from_dict(_resource(**overrides))

    def test_resource_key_mismatch_rejected(self):
        with self.assertRaises(ConnectorError):
            CloudResource.from_dict(_resource(resource_key="res-0000000000000000"))


class CloudConnectorTest(unittest.TestCase):
    def test_connector_reads_records_and_skips_blank(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "cloud.jsonl"
            path.write_text(
                json.dumps(_resource()) + "\n\n"
                + json.dumps(_resource(resource_id="vm-1")) + "\n",
                encoding="utf-8")
            records = CloudConnector(path).records()
        self.assertEqual(len(records), 2)
        self.assertEqual(records[1].resource_id, "vm-1")

    def test_connector_error_has_line_number_without_raw(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "cloud.jsonl"
            path.write_text(json.dumps(_resource()) + "\n{not json secret=abc\n",
                             encoding="utf-8")
            with self.assertRaises(ConnectorError) as ctx:
                CloudConnector(path).records()
        self.assertIn("line 2", str(ctx.exception))
        self.assertNotIn("secret=abc", str(ctx.exception))


class CloudPlatformTest(unittest.TestCase):
    def test_doctor_probes_cloud_connector(self):
        platform = build_platform(cloud_file="examples/cloud-resources.jsonl")
        try:
            report = platform.doctor()
        finally:
            platform.close()
        entry = next(p for p in report["providers"] if p["name"] == "cloud")
        self.assertEqual(entry["status"], "ready")
        self.assertTrue(entry["connector"]["ok"])
        self.assertEqual(entry["connector"]["checked"], 3)
        self.assertEqual(entry["connector"]["schema_version"], "1.0")

    def test_enterprise_pack_includes_cloud_and_flow(self):
        platform = build_platform(cloud_file="examples/cloud-resources.jsonl")
        try:
            report = platform.doctor()
        finally:
            platform.close()
        pack = next(p for p in report["packs"] if p["id"] == "enterprise")
        self.assertEqual(pack["status"], "partial")
        self.assertIn("cloud", pack["providers"])
        self.assertIn("flow", pack["providers"])
        self.assertEqual(pack["evidence_level"], "E1/E2")
        self.assertIn("云/容器/K8s", pack["domains"])

    def test_doctor_reports_invalid_cloud_as_issue(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "cloud.jsonl"
            path.write_text("{broken\n", encoding="utf-8")
            platform = build_platform(cloud_file=path)
            try:
                report = platform.doctor()
            finally:
                platform.close()
        self.assertFalse(report["ready"])
        self.assertTrue(any("cloud" in issue for issue in report["issues"]))

    def test_doctor_and_capabilities_with_cloud_file(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(
                ["doctor", "--cloud-file", "examples/cloud-resources.jsonl"])
        self.assertEqual(code, 0, err.getvalue())
        self.assertIn("cloud: ready", out.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = engine_main.run([
                "capabilities", "--cloud-file", "examples/cloud-resources.jsonl",
                "--json",
            ])
        self.assertEqual(code, 0)
        report = json.loads(out.getvalue())
        self.assertIn("cloud.config", json.dumps(report))


if __name__ == "__main__":
    unittest.main()
