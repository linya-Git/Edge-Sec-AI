"""Security-Gym 评测脚本的纯逻辑单测：时间片选择、加载、时间序切分、告警映射。

重训练与指标计算（需要 sklearn 与真实数据）不在这里跑；那部分由
`python3 -m bench.real.gym_eval <db>` 产出报告，见 bench/real/security-gym-report.md。
"""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from bench.real.gym_eval import (
    SEVERITY_UNIFIED,
    attack_hours,
    load_slice,
    temporal_split,
    to_alert,
)

SCHEMA = """
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL, source TEXT NOT NULL, raw_line TEXT NOT NULL,
    parsed TEXT, is_malicious INTEGER, campaign_id TEXT, attack_type TEXT,
    attack_stage TEXT, severity INTEGER, session_id TEXT, src_ip TEXT,
    username TEXT, service TEXT
)
"""
ROWS = [
    ("2026-01-01T01:00:01Z", "auth_log", "Failed password", 0, None),
    ("2026-01-01T02:00:02Z", "auth_log", "Failed password for root", 1, "brute_force"),
    ("2026-01-01T02:00:03Z", "ebpf_file", "open pid=1 path=/etc/passwd", 0, None),
    ("2026-01-01T03:00:04Z", "web_access", "GET / 200", 0, None),
    ("2026-01-01T02:00:05Z", "journal", "sshd session", 1, "brute_force"),
]


class GymEvalTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "x.db"
        con = sqlite3.connect(str(self.db))
        try:
            con.execute(SCHEMA)
            for ts, src, raw, lab, typ in ROWS:
                con.execute(
                    "INSERT INTO events(timestamp,source,raw_line,is_malicious,attack_type) VALUES(?,?,?,?,?)",
                    (ts, src, raw, lab, typ),
                )
            con.commit()
        finally:
            con.close()

    def test_attack_hours(self):
        self.assertEqual(attack_hours(self.db), ["2026-01-01T02"])

    def test_load_slice_keeps_id_order(self):
        rows = load_slice(self.db, ["2026-01-01T02"])
        self.assertEqual([r["id"] for r in rows], [2, 3, 5])
        self.assertEqual([r["label"] for r in rows], [1, 0, 1])

    def test_empty_hours_raise(self):
        with self.assertRaises(ValueError):
            load_slice(self.db, [])

    def test_temporal_split_is_ordered(self):
        rows = load_slice(self.db, ["2026-01-01T02"])
        train, test = temporal_split(rows, 0.66)
        self.assertEqual([r["id"] for r in train], [2, 3])
        self.assertEqual([r["id"] for r in test], [5])
        with self.assertRaises(ValueError):
            temporal_split(rows, 1.0)

    def test_alert_severity_unified(self):
        alert = to_alert(load_slice(self.db, ["2026-01-01T02"])[0], 0)
        self.assertEqual(alert.severity, SEVERITY_UNIFIED)  # 不用标注器 severity，防泄漏
        self.assertEqual(alert.source, "auth")
        self.assertEqual(alert.raw, "Failed password for root")


if __name__ == "__main__":
    unittest.main()