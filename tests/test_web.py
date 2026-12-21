"""Web 访问日志快照单测：provider、record schema、connector、平台装配与 CLI。"""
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
    ConnectorError,
    WEB_SCHEMA_VERSION,
    WebAccessConnector,
    WebAccessRecord,
)
from engine.providers import ProviderError, WebLogProvider


def _record(**overrides) -> dict:
    base = {
        "schema_version": WEB_SCHEMA_VERSION,
        "source": "nginx-export",
        "observed_at": "2026-12-20T08:00:00Z",
        "src_ip": "192.0.2.50",
        "method": "get",
        "host": "Portal.Example",
        "path": "/login?id=1",
        "status": 200,
        "user_agent": "Mozilla/5.0",
        "resp_bytes": 512,
    }
    base.update(overrides)
    return base


class WebProviderTest(unittest.TestCase):
    def test_health_states(self):
        self.assertEqual(WebLogProvider().health().status, "unconfigured")
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "nope.jsonl"
            self.assertEqual(WebLogProvider(missing).health().status, "unavailable")
            path = Path(td) / "web.jsonl"
            path.write_text("{}\n", encoding="utf-8")
            self.assertEqual(WebLogProvider(path).health().status, "ready")

    def test_read_is_bounded(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "web.jsonl"
            path.write_text("a\nb\nc\n", encoding="utf-8")
            provider = WebLogProvider(path, max_lines=2)
            self.assertEqual(provider.read(), ["a", "b"])
            cap = provider.capabilities()[0]
            self.assertEqual(cap.id, "web.log")
            self.assertEqual(cap.side_effect, "read-only")
            self.assertEqual(cap.domains, ("Web",))

    def test_read_unconfigured_raises(self):
        with self.assertRaises(ProviderError):
            WebLogProvider().read()


class WebAccessRecordTest(unittest.TestCase):
    def test_valid_record_derives_id_and_normalizes(self):
        rec = WebAccessRecord.from_dict(_record())
        self.assertEqual(rec.method, "GET")
        self.assertEqual(rec.host, "Portal.Example")
        self.assertTrue(rec.access_id.startswith("web-"))
        self.assertEqual(len(rec.access_id), 20)
        again = WebAccessRecord.from_dict(_record())
        self.assertEqual(rec.access_id, again.access_id)
        data = rec.to_dict()
        self.assertEqual(
            WebAccessRecord.from_dict(data).access_id, rec.access_id)

    def test_optional_fields_default(self):
        minimal = {
            "schema_version": WEB_SCHEMA_VERSION,
            "source": "nginx-export",
            "observed_at": "2026-12-20T08:00:00Z",
            "src_ip": "192.0.2.50",
            "method": "POST",
            "path": "/api/items",
            "status": 204,
        }
        rec = WebAccessRecord.from_dict(minimal)
        self.assertEqual(rec.host, "")
        self.assertEqual(rec.user_agent, "")
        self.assertEqual(rec.resp_bytes, 0)

    def test_unknown_missing_and_version_rejected(self):
        bad = _record(extra="x")
        with self.assertRaises(ConnectorError):
            WebAccessRecord.from_dict(bad)
        missing = _record()
        del missing["path"]
        with self.assertRaises(ConnectorError):
            WebAccessRecord.from_dict(missing)
        with self.assertRaises(ConnectorError):
            WebAccessRecord.from_dict(_record(schema_version="2.0"))
        with self.assertRaises(ConnectorError):
            WebAccessRecord.from_dict(["not", "dict"])  # type: ignore[arg-type]

    def test_bad_values_rejected(self):
        cases = [
            {"src_ip": "not-an-ip"},
            {"method": "BREW"},
            {"path": "/a b"},
            {"path": "relative"},
            {"path": "/a\x00b"},
            {"path": "/" + "a" * 5000},
            {"status": 99},
            {"status": 600},
            {"status": True},
            {"status": "200"},
            {"resp_bytes": -1},
            {"resp_bytes": "512"},
            {"host": 123},
            {"host": "h" * 500},
            {"user_agent": "u" * 500},
            {"source": ""},
            {"observed_at": "x" * 500},
        ]
        for override in cases:
            with self.subTest(override=override):
                with self.assertRaises(ConnectorError):
                    WebAccessRecord.from_dict(_record(**override))

    def test_access_id_mismatch_rejected(self):
        rec = WebAccessRecord.from_dict(_record())
        with self.assertRaises(ConnectorError):
            WebAccessRecord.from_dict(_record(access_id="web-0000000000000000"))
        ok = _record(access_id=rec.access_id)
        self.assertEqual(WebAccessRecord.from_dict(ok).access_id, rec.access_id)


class WebConnectorTest(unittest.TestCase):
    def test_connector_reads_records_and_skips_blank(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "web.jsonl"
            path.write_text(
                "\n" + json.dumps(_record()) + "\n\n" + json.dumps(_record()) + "\n",
                encoding="utf-8")
            records = WebAccessConnector(path).records()
        self.assertEqual(len(records), 2)
        self.assertTrue(all(r.access_id.startswith("web-") for r in records))

    def test_connector_error_has_line_number_without_raw(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "web.jsonl"
            path.write_text(
                json.dumps(_record()) + "\n"
                + json.dumps(_record(path="/secret-token-abc value")) + "\n",
                encoding="utf-8")
            with self.assertRaises(ConnectorError) as ctx:
                WebAccessConnector(path).records()
        self.assertIn("line 2", str(ctx.exception))
        self.assertIn("path", str(ctx.exception))
        self.assertNotIn("secret-token-abc", str(ctx.exception))


class WebPlatformTest(unittest.TestCase):
    def test_doctor_probes_web_connector(self):
        platform = build_platform(web_file="examples/web-access.jsonl")
        try:
            report = platform.doctor()
        finally:
            platform.close()
        entry = next(p for p in report["providers"] if p["name"] == "web")
        self.assertEqual(entry["status"], "ready")
        self.assertTrue(entry["connector"]["ok"])
        self.assertEqual(entry["connector"]["checked"], 3)
        self.assertEqual(entry["connector"]["schema_version"], "1.0")
        pack = next(p for p in report["packs"] if p["id"] == "hospital-edge")
        self.assertIn("web", pack["providers"])
        self.assertIn("Web", pack["domains"])

    def test_doctor_reports_invalid_web_as_issue(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "web.jsonl"
            path.write_text("{broken\n", encoding="utf-8")
            platform = build_platform(web_file=path)
            try:
                report = platform.doctor()
            finally:
                platform.close()
        self.assertFalse(report["ready"])
        self.assertTrue(any("web" in issue for issue in report["issues"]))

    def test_doctor_and_capabilities_with_web_file(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(
                ["doctor", "--web-file", "examples/web-access.jsonl"])
        self.assertEqual(code, 0, err.getvalue())
        self.assertIn("web: ready", out.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = engine_main.run([
                "capabilities", "--web-file", "examples/web-access.jsonl",
                "--json",
            ])
        self.assertEqual(code, 0)
        report = json.loads(out.getvalue())
        self.assertIn("web.log", json.dumps(report))


if __name__ == "__main__":
    unittest.main()
