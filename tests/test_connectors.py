"""Connector SDK 测试：schema 校验、只读离线约束、日志连接器。"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from engine.connectors import (
    ConnectorError,
    LogConnector,
    MAX_RECORD_CHARS,
    RECORD_SCHEMA_VERSION,
    Record,
)
from engine.providers.base import Capability, Provider, ProviderHealth


def _valid(**over):
    data = {
        "schema_version": RECORD_SCHEMA_VERSION,
        "source": "auth",
        "timestamp": "2026-01-01T00:00:00Z",
        "severity": "high",
        "message": "Failed password for root",
    }
    data.update(over)
    return data


class _FakeProvider(Provider):
    name = "fake"

    def __init__(self, side_effect="read-only", offline=True, cap_id="logs.file"):
        self._cap = Capability(id=cap_id, domains=("Web",),
                               side_effect=side_effect, offline=offline,
                               requires_authorization=side_effect == "active")

    def capabilities(self):
        return (self._cap,)

    def health(self):
        return ProviderHealth("ready", "ok")


class RecordSchemaTest(unittest.TestCase):
    def test_valid_record_gets_deterministic_id(self):
        a = Record.from_dict(_valid())
        b = Record.from_dict(_valid())
        self.assertEqual(a.record_id, b.record_id)
        self.assertEqual(len(a.record_id), 16)
        self.assertEqual(a.kind, "alert")
        self.assertEqual(a.schema_version, RECORD_SCHEMA_VERSION)

    def test_id_changes_with_content(self):
        a = Record.from_dict(_valid())
        b = Record.from_dict(_valid(message="Failed password for admin"))
        self.assertNotEqual(a.record_id, b.record_id)

    def test_roundtrip(self):
        rec = Record.from_dict(_valid(raw="raw line"))
        again = Record.from_dict(rec.to_dict())
        self.assertEqual(rec, again)

    def test_rejects_mismatched_record_id(self):
        with self.assertRaises(ConnectorError):
            Record.from_dict(_valid(record_id="0" * 16))

    def test_rejects_unknown_schema_version(self):
        with self.assertRaises(ConnectorError):
            Record.from_dict(_valid(schema_version="9.9"))

    def test_rejects_unknown_kind(self):
        with self.assertRaises(ConnectorError):
            Record.from_dict(_valid(kind="shell"))

    def test_rejects_unknown_field(self):
        with self.assertRaises(ConnectorError):
            Record.from_dict(_valid(command="rm -rf /"))

    def test_rejects_missing_required(self):
        data = _valid()
        del data["message"]
        with self.assertRaises(ConnectorError):
            Record.from_dict(data)

    def test_rejects_empty_message(self):
        with self.assertRaises(ConnectorError):
            Record.from_dict(_valid(message="   "))

    def test_rejects_non_string_field(self):
        with self.assertRaises(ConnectorError):
            Record.from_dict(_valid(source=123))

    def test_rejects_oversized_message_and_raw(self):
        with self.assertRaises(ConnectorError):
            Record.from_dict(_valid(message="x" * (MAX_RECORD_CHARS + 1)))
        with self.assertRaises(ConnectorError):
            Record.from_dict(_valid(raw="x" * (MAX_RECORD_CHARS + 1)))

    def test_error_does_not_echo_message(self):
        try:
            Record.from_dict(_valid(kind="bad", message="SECRET_TOKEN_123"))
        except ConnectorError as exc:
            self.assertNotIn("SECRET_TOKEN_123", str(exc))


class _DummyConnector(LogConnector):
    def __init__(self, provider):
        super(LogConnector, self).__init__(provider, capability_id="logs.file")

    def records(self):
        return []


class ConnectorConstraintTest(unittest.TestCase):
    def test_rejects_active_provider(self):
        with self.assertRaises(ConnectorError):
            _DummyConnector(_FakeProvider("active"))

    def test_rejects_online_provider(self):
        with self.assertRaises(ConnectorError):
            _DummyConnector(_FakeProvider(offline=False))

    def test_rejects_missing_capability(self):
        with self.assertRaises(ConnectorError):
            _DummyConnector(_FakeProvider(cap_id="other"))

    def test_accepts_readonly_offline_provider(self):
        connector = _DummyConnector(_FakeProvider())
        self.assertEqual(connector.capability.id, "logs.file")


class LogConnectorTest(unittest.TestCase):
    def _write(self, tmp, lines):
        path = Path(tmp) / "alerts.jsonl"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def test_reads_jsonl_into_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, [
                json.dumps({"source": "auth", "severity": "high",
                            "timestamp": "2026-01-01T00:00:00Z",
                            "message": "Failed password for root"}),
                json.dumps({"msg": "GET /admin/", "level": "medium"}),
            ])
            records = LogConnector(path).records()
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0].source, "auth")
        self.assertEqual(records[0].severity, "high")
        self.assertEqual(records[1].message, "GET /admin/")
        self.assertEqual(records[1].severity, "medium")

    def test_plain_text_line_becomes_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, ["failed login for bob"])
            records = LogConnector(path).records()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].message, "failed login for bob")
        self.assertEqual(records[0].source, "unknown")

    def test_blank_lines_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, ["a", "", "b"])
            records = LogConnector(path).records()
        self.assertEqual([r.message for r in records], ["a", "b"])

    def test_max_records_limits_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, ["a", "b", "c"])
            records = LogConnector(path, max_records=2).records()
        self.assertEqual([r.message for r in records], ["a", "b"])

    def test_unconfigured_or_missing_path_raises(self):
        with self.assertRaises(ConnectorError):
            LogConnector(None).records()
        with self.assertRaises(ConnectorError):
            LogConnector("/nonexistent/alerts.jsonl").records()

    def test_zero_max_records_rejected(self):
        with self.assertRaises(ValueError):
            LogConnector("x", max_records=0)


if __name__ == "__main__":
    unittest.main()
