"""Security-Gym v4 适配器单测：用临时 SQLite 复刻 schema，不依赖真实数据。

义务：只读打开（不建表/不写回）；字段映射与真值保留正确；截断按 id 顺序；
--malicious-only 只取恶意；坏路径显式报错。
"""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from bench.real.security_gym import (
    load_events,
    summarize,
    to_alert_lines,
    write_jsonl,
    write_labels,
)

SCHEMA = """
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source TEXT NOT NULL,
    raw_line TEXT NOT NULL,
    parsed TEXT,
    is_malicious INTEGER,
    campaign_id TEXT,
    attack_type TEXT,
    attack_stage TEXT,
    severity INTEGER,
    session_id TEXT,
    src_ip TEXT,
    username TEXT,
    service TEXT
)
"""

ROWS = [
    ("2026-01-01T00:00:01Z", "auth_log", "Failed password for root from 10.0.0.9", 1, "c1", "brute_force", "Credential Access", 4),
    ("2026-01-01T00:00:02Z", "auth_log", "Accepted publickey for deploy", 0, None, None, None, None),
    ("2026-01-01T00:00:03Z", "web_access", "GET /index.html 200", 0, None, None, None, None),
    ("2026-01-01T00:00:04Z", "ebpf_process", "execve /bin/sh ppid=1", 1, "c1", "execution", "Execution", 5),
]


def _make_db(path: Path) -> None:
    con = sqlite3.connect(str(path))
    try:
        con.execute(SCHEMA)
        for r in ROWS:
            con.execute(
                "INSERT INTO events(timestamp,source,raw_line,is_malicious,campaign_id,attack_type,attack_stage,severity)"
                " VALUES(?,?,?,?,?,?,?,?)",
                r,
            )
        con.commit()
    finally:
        con.close()


class SecurityGymAdapterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "exp_7d.db"
        _make_db(self.db)

    def test_load_and_map_fields(self):
        events = load_events(self.db)
        self.assertEqual(len(events), 4)
        alerts = to_alert_lines(events)
        self.assertEqual(alerts[0]["source"], "auth")
        self.assertEqual(alerts[0]["severity"], "high")
        self.assertEqual(alerts[0]["_label"], 1)
        self.assertEqual(alerts[3]["source"], "ebpf")
        self.assertEqual(alerts[3]["severity"], "critical")
        self.assertEqual(alerts[1]["_attack_type"], None)

    def test_limit_is_id_order(self):
        events = load_events(self.db, limit=2)
        self.assertEqual([e.raw_line for e in events][0], ROWS[0][2])
        self.assertEqual(len(events), 2)

    def test_malicious_only(self):
        events = load_events(self.db, malicious_only=True)
        self.assertEqual(len(events), 2)
        self.assertTrue(all(e.is_malicious == 1 for e in events))

    def test_summary(self):
        row = summarize(load_events(self.db))
        self.assertEqual(row["total"], 4)
        self.assertEqual(row["malicious"], 2)
        self.assertAlmostEqual(row["malicious_rate"], 0.5)
        self.assertEqual(row["by_attack_type"], {"brute_force": 1, "execution": 1})

    def test_missing_db_raises(self):
        with self.assertRaises(FileNotFoundError):
            load_events(Path(self.tmp.name) / "nope.db")

    def test_export_roundtrip(self):
        events = load_events(self.db)
        out = Path(self.tmp.name) / "alerts.jsonl"
        labels = Path(self.tmp.name) / "labels.json"
        write_jsonl(to_alert_lines(events), out)
        write_labels([e.is_malicious for e in events], labels)
        lines = out.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 4)
        self.assertEqual(json.loads(lines[0])["_label"], 1)
        self.assertEqual(json.loads(labels.read_text(encoding="utf-8")), [1, 0, 0, 1])

    def test_database_not_modified(self):
        before = self.db.stat().st_size
        before_mtime = self.db.stat().st_mtime_ns
        load_events(self.db)
        self.assertEqual(self.db.stat().st_size, before)
        self.assertEqual(self.db.stat().st_mtime_ns, before_mtime)


if __name__ == "__main__":
    unittest.main()