"""阶段零指标单测：分数带统计与报告取值。

义务：抑制/升级/自动三段互斥且总和等于样本数；高置信段精确率用段内 TP/FP 算；
报告缺字段显式 None，不猜；阈值参数非法时显式报错。
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from bench.metrics import band_summary, render_markdown, stage_zero_from_report


class BandSummaryTest(unittest.TestCase):
    def test_three_bands_partition_and_precision(self):
        scores = [0.10, 0.20, 0.50, 0.90, 0.95]
        labels = [0, 0, 1, 1, 0]
        row = band_summary(scores, labels, low=0.35, high=0.85)
        self.assertEqual(row["n"], 5)
        self.assertEqual(row["suppressed"]["count"], 2)
        self.assertEqual(row["escalated"]["count"], 1)
        self.assertEqual(row["auto_high_conf"]["count"], 2)
        total = row["suppressed"]["count"] + row["escalated"]["count"] + row["auto_high_conf"]["count"]
        self.assertEqual(total, row["n"])
        # 高置信段：1 TP、1 FP → 精确率 0.5
        self.assertAlmostEqual(row["auto_high_conf"]["precision"], 0.5)
        self.assertEqual(row["auto_high_conf"]["false_positive"], 1)

    def test_bad_bands_raise(self):
        with self.assertRaises(ValueError):
            band_summary([0.5], [1], low=0.9, high=0.1)
        with self.assertRaises(ValueError):
            band_summary([], [])
        with self.assertRaises(ValueError):
            band_summary([0.5], [1, 0])


class ReportReaderTest(unittest.TestCase):
    def _write(self, payload: dict) -> str:
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
        json.dump(payload, f, ensure_ascii=False)
        f.close()
        self.addCleanup(lambda: Path(f.name).unlink(missing_ok=True))
        return f.name

    def test_reads_metrics_and_timing(self):
        path = self._write({
            "model": {"class": "X", "threshold": 0.5},
            "metrics_test": {"recall": 0.4781, "f1": 0.5779, "false_positive_rate": 0.0342},
            "timing": {"single_row": {"p50_ms": 2.6, "p95_ms": 3.1, "max_ms": 13.9}},
            "split": {"protocol": "temporal 0.80/0.20"},
            "data_scope": "fixture",
        })
        row = stage_zero_from_report(path)
        self.assertAlmostEqual(row["recall"], 0.4781)
        self.assertAlmostEqual(row["false_positive_rate"], 0.0342)
        self.assertAlmostEqual(row["p95_ms"], 3.1)
        # 报告聚合值推不出逐条带宽数字，必须留 None
        self.assertIsNone(row["suppressed_rate"])
        self.assertIn("P95 延迟", render_markdown(row))

    def test_missing_fields_are_none(self):
        row = stage_zero_from_report(self._write({}))
        self.assertIsNone(row["recall"])
        self.assertIsNone(row["p95_ms"])
        self.assertIsNone(row["recall_ci95"])
        self.assertIn("—", render_markdown(row))

    def test_confusion_adds_wilson_ci(self):
        path = self._write({
            "metrics_test": {
                "recall": 0.5, "false_positive_rate": 0.02,
                "confusion": {"tp": 50, "fn": 50, "fp": 20, "tn": 980},
            },
        })
        row = stage_zero_from_report(path)
        self.assertAlmostEqual(row["recall_ci95"][0], 0.4038, places=3)
        self.assertAlmostEqual(row["fpr_ci95"][1], 0.0305, places=3)
        md = render_markdown(row)
        self.assertIn("95% CI", md)
        self.assertIn("50.00%", md)


if __name__ == "__main__":
    unittest.main()