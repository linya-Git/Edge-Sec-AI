"""审计日志单测：字段白名单、敏感信息丢弃、按天切分、留存清理。"""
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from engine.audit import AuditLogger


class _Clock:
    def __init__(self, start: datetime):
        self.now = start

    def __call__(self):
        return self.now


class AuditTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name) / "audit"
        self.start = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)

    def _logger(self, clock):
        return AuditLogger(self.dir, 180, clock=clock)

    def test_records_whitelisted_fields(self):
        logger = self._logger(_Clock(self.start))
        logger.record("triage", total=3, confirmed=1, backend="ollama", outcome="ok")
        rows = [json.loads(line) for line in logger._path_for(self.start).read_text().splitlines()]
        self.assertEqual(rows[0]["event"], "triage")
        self.assertEqual(rows[0]["total"], 3)
        self.assertEqual(rows[0]["backend"], "ollama")

    def test_drops_unknown_fields(self):
        logger = self._logger(_Clock(self.start))
        logger.record("triage", secret_token="hunter2", raw_alert="Failed password for root")
        row = json.loads(logger._path_for(self.start).read_text().splitlines()[0])
        self.assertNotIn("secret_token", row)
        self.assertNotIn("raw_alert", row)
        self.assertNotIn("hunter2", str(row))

    def test_int_fields_reject_non_numeric(self):
        logger = self._logger(_Clock(self.start))
        logger.record("triage", total="not-a-number")
        row = json.loads(logger._path_for(self.start).read_text().splitlines()[0])
        self.assertNotIn("total", row)

    def test_records_policy_counts(self):
        logger = self._logger(_Clock(self.start))
        logger.record("policy_check", total=3, allowed=1, needs_approval=1, denied=1)
        row = json.loads(logger._path_for(self.start).read_text().splitlines()[0])
        self.assertEqual(row["allowed"], 1)
        self.assertEqual(row["needs_approval"], 1)
        self.assertEqual(row["denied"], 1)
        self.assertNotIn("command", row)

    def test_records_contracts_report_counts(self):
        logger = self._logger(_Clock(self.start))
        logger.record(
            "contracts_report", findings=5, plans=4,
            ledger_inconsistent=1, evidence_inconsistent=2, outcome="ok",
        )
        row = json.loads(logger._path_for(self.start).read_text().splitlines()[0])
        self.assertEqual(row["findings"], 5)
        self.assertEqual(row["plans"], 4)
        self.assertEqual(row["ledger_inconsistent"], 1)
        self.assertEqual(row["evidence_inconsistent"], 2)

    def test_splits_by_day(self):
        clock = _Clock(self.start)
        logger = self._logger(clock)
        logger.record("triage", total=1)
        clock.now = self.start + timedelta(days=1)
        logger.record("triage", total=2)
        d1 = logger._path_for(self.start)
        d2 = logger._path_for(clock.now)
        self.assertNotEqual(d1, d2)
        self.assertEqual(len(d1.read_text().splitlines()), 1)
        self.assertEqual(len(d2.read_text().splitlines()), 1)

    def test_cleanup_removes_expired(self):
        old = self.start - timedelta(days=200)
        old_dir = self.dir
        old_dir.mkdir(parents=True, exist_ok=True)
        (old_dir / "audit-20260517.jsonl").write_text('{"event":"old"}\n')
        clock = _Clock(self.start)
        logger = self._logger(clock)
        # 跨到第二天才触发 _cleanup（同一天记事件不会触发）
        clock.now = self.start + timedelta(days=1)
        logger.record("triage", total=1)
        self.assertFalse((old_dir / "audit-20260517.jsonl").exists())

    def test_keeps_non_audit_files(self):
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / "notes.txt").write_text("keep me\n")
        logger = self._logger(_Clock(self.start))
        logger.record("triage", total=1)
        self.assertTrue((self.dir / "notes.txt").exists())


if __name__ == "__main__":
    unittest.main()
