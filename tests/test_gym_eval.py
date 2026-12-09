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
    hour_folds,
    load_slice,
    select_window_rule,
    to_alert,
    window_metrics,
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

    def test_hour_folds_are_disjoint_and_cover(self):
        rows = [
            {"id": 1, "timestamp": "2026-01-01T01:00:00Z", "label": 0},
            {"id": 2, "timestamp": "2026-01-01T01:10:00Z", "label": 1},
            {"id": 3, "timestamp": "2026-01-01T02:00:00Z", "label": 0},
            {"id": 4, "timestamp": "2026-01-01T03:00:00Z", "label": 1},
        ]
        folds = hour_folds(rows)
        self.assertEqual([f["test_hour"] for f in folds],
                         ["2026-01-01T01", "2026-01-01T02", "2026-01-01T03"])
        seen = []
        for f in folds:
            self.assertNotEqual(f["test_hour"], f["val_hour"])
            train_hours = {r["timestamp"][:13] for r in f["train"]}
            self.assertNotIn(f["test_hour"], train_hours)
            self.assertNotIn(f["val_hour"], train_hours)
            self.assertTrue(f["test"] and f["val"] and f["train"])
            seen.extend(r["id"] for r in f["test"])
        self.assertEqual(sorted(seen), [1, 2, 3, 4])  # 每行恰好做一次测试
        with self.assertRaises(ValueError):
            hour_folds(rows[:3])  # 只有两个不同小时

    def test_window_metrics_aggregate(self):
        rows = [
            {"timestamp": "2026-01-01T01:00:01Z", "label": 1},
            {"timestamp": "2026-01-01T01:02:00Z", "label": 1},   # 与上一条同一 5 分钟窗
            {"timestamp": "2026-01-01T01:06:00Z", "label": 0},
            {"timestamp": "2026-01-01T01:12:00Z", "label": 0},
        ]
        out = window_metrics(rows, [True, False, False, True])
        self.assertEqual(out["windows"], 3)
        self.assertEqual(out["malicious_windows"], 1)
        self.assertEqual(out["benign_windows"], 2)
        self.assertEqual(out["recall"], 1.0)
        self.assertEqual(out["alerted_benign_windows"], 1)
        self.assertEqual(out["false_positive_rate"], 0.5)
        with self.assertRaises(ValueError):
            window_metrics(rows, [True])
        with self.assertRaises(ValueError):
            window_metrics(rows, [True] * 4, minutes=0)
        # 聚合门槛：同一窗口两条命中，≥3 条不算告警
        out3 = window_metrics(rows, [True, True, False, True], min_hits=3)
        self.assertEqual(out3["recall"], 0.0)
        self.assertEqual(out3["alerted_benign_windows"], 0)
        self.assertEqual(out3["min_hits"], 3)

    def test_window_min_share(self):
        rows = [
            {"timestamp": "2026-01-01T01:00:00Z", "label": 0},
            {"timestamp": "2026-01-01T01:00:10Z", "label": 0},
            {"timestamp": "2026-01-01T01:00:20Z", "label": 0},
            {"timestamp": "2026-01-01T01:05:00Z", "label": 0},
        ]
        flags = [True, False, False, False]  # 1/3 vs 0/1
        out = window_metrics(rows, flags, min_hits=1, min_share=0.5)
        self.assertEqual(out["alerted_benign_windows"], 0)
        out2 = window_metrics(rows, flags, min_hits=1, min_share=0.1)
        self.assertEqual(out2["alerted_benign_windows"], 1)
        with self.assertRaises(ValueError):
            window_metrics(rows, flags, min_share=1.0)

    def test_select_window_rule_prefers_recall_under_fpr_target(self):
        # 恶意窗 5/10 命中，良性窗 0/100 命中；0% 误报下 5 条门槛仍保持召回
        rows = ([{"timestamp": "2026-01-01T01:00:00Z", "label": 1}] * 10
                + [{"timestamp": "2026-01-01T01:05:00Z", "label": 0}] * 100)
        flags = [True] * 5 + [False] * 5 + [False] * 100
        rule = select_window_rule(rows, flags, target_fpr=0.0,
                                  grid=((1, 0.0), (5, 0.0), (10, 0.0)))
        self.assertEqual(rule["min_hits"], 5)      # 召回相同，取更保守门槛
        self.assertEqual(rule["val_recall"], 1.0)
        self.assertEqual(rule["val_false_positive_rate"], 0.0)

    def test_select_window_rule_uses_threshold_to_cut_fpr(self):
        # 良性窗 1/10 命中：1 条门槛误报 100%，3 条门槛误报 0，召回不变
        rows = ([{"timestamp": "2026-01-01T01:00:00Z", "label": 1}] * 10
                + [{"timestamp": "2026-01-01T01:05:00Z", "label": 0}] * 10)
        flags = [True] * 4 + [False] * 6 + [True] + [False] * 9
        rule = select_window_rule(rows, flags, target_fpr=0.0,
                                  grid=((1, 0.0), (3, 0.0)))
        self.assertEqual(rule["min_hits"], 3)
        self.assertEqual(rule["val_recall"], 1.0)
        self.assertEqual(rule["val_false_positive_rate"], 0.0)

    def test_select_window_rule_fallback_when_target_unreachable(self):
        # 两个良性窗（9/10、2/10 命中），目标误报 0 达不到：退化为误报最低
        rows = ([{"timestamp": "2026-01-01T01:00:00Z", "label": 0}] * 10
                + [{"timestamp": "2026-01-01T01:05:00Z", "label": 0}] * 10)
        flags = [True] * 9 + [False] + [True] * 2 + [False] * 8
        rule = select_window_rule(rows, flags, target_fpr=0.0,
                                  grid=((1, 0.0), (5, 0.0)))
        self.assertEqual(rule["min_hits"], 5)       # 5 条时只剩一个窗亮
        self.assertAlmostEqual(rule["val_false_positive_rate"], 0.5)

    def test_alert_severity_unified(self):
        alert = to_alert(load_slice(self.db, ["2026-01-01T02"])[0], 0)
        self.assertEqual(alert.severity, SEVERITY_UNIFIED)  # 不用标注器 severity，防泄漏
        self.assertEqual(alert.source, "auth")
        self.assertEqual(alert.raw, "Failed password for root")


if __name__ == "__main__":
    unittest.main()