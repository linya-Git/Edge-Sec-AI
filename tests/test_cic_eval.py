import unittest

import numpy as np

from bench.real.cic_eval import (
    EVIDENCE_LEVEL,
    grouped_metric_ranges,
    grouped_metrics_by_date,
    metrics,
    render_md,
    scan_thresholds,
    threshold_grid,
)


class MetricsTest(unittest.TestCase):
    def test_metrics_with_both_classes(self):
        m = metrics([1, 1, 0, 0], [1, 0, 1, 0])
        self.assertEqual(m["confusion"], {"tp": 1, "tn": 1, "fp": 1, "fn": 1})
        self.assertEqual(m["recall"], 0.5)
        self.assertEqual(m["false_positive_rate"], 0.5)

    def test_no_attack_support_is_not_fake_zero_recall(self):
        m = metrics([0, 0], [0, 1])
        self.assertIsNone(m["recall"])
        self.assertEqual(m["false_positive_rate"], 0.5)
        self.assertEqual(m["support"]["attack"], 0)


class ThresholdGridTest(unittest.TestCase):
    def test_default_grid_includes_endpoints_and_half(self):
        values = threshold_grid(0.05)
        self.assertEqual(values[0], 0.0)
        self.assertEqual(values[-1], 1.0)
        self.assertIn(0.5, values)
        self.assertEqual(len(values), 21)

    def test_non_dividing_step_still_includes_one_and_half(self):
        values = threshold_grid(0.3)
        self.assertIn(0.5, values)
        self.assertIn(1.0, values)
        self.assertEqual(values, sorted(set(values)))

    def test_rejects_invalid_step(self):
        for step in [0, -0.1, 1.1, float("nan")]:
            with self.subTest(step=step), self.assertRaises(ValueError):
                threshold_grid(step)


class ThresholdScanTest(unittest.TestCase):
    def setUp(self):
        self.y = np.array([1, 1, 0, 0], dtype=np.int8)
        self.scores = np.array([0.9, 0.6, 0.4, 0.1])

    def test_recall_and_fpr_change_at_threshold(self):
        rows = scan_thresholds(
            self.y, self.scores, [0.5, 0.8], class_weight="none",
            data_scope="Thursday-01-03 / Infilteration / temporal 80/20",
        )
        self.assertEqual(rows[0]["recall"], 1.0)
        self.assertEqual(rows[0]["false_positive_rate"], 0.0)
        self.assertEqual(rows[1]["recall"], 0.5)

    def test_each_row_has_scope_level_pair_and_boundary(self):
        rows = scan_thresholds(
            self.y, self.scores, [0.5], class_weight="balanced",
            data_scope="Thursday-01-03 / Infilteration / temporal 80/20",
        )
        row = rows[0]
        for key in [
            "threshold", "class_weight", "recall", "false_positive_rate",
            "confusion", "data_scope", "evidence_level",
            "non_extrapolation_statement", "boundary_reference",
        ]:
            self.assertIn(key, row)
        self.assertEqual(row["evidence_level"], EVIDENCE_LEVEL)
        self.assertIn("不代表其他日期或攻击类型", row["non_extrapolation_statement"])
        self.assertIn("recall=", row["non_extrapolation_statement"])
        self.assertIn("FPR=", row["non_extrapolation_statement"])

    def test_no_positive_support_is_none_not_zero(self):
        rows = scan_thresholds(
            [0, 0], [0.8, 0.2], [0.5], class_weight="none", data_scope="tiny fixture",
        )
        self.assertIsNone(rows[0]["recall"])
        self.assertEqual(rows[0]["false_positive_rate"], 0.5)
        self.assertIn("recall=N/A / FPR=0.5000", rows[0]["non_extrapolation_statement"])

    def test_rejects_mismatched_arrays_and_invalid_weights(self):
        with self.assertRaises(ValueError):
            scan_thresholds([0, 1], [0.5], [0.5], class_weight="none", data_scope="x")
        with self.assertRaises(ValueError):
            scan_thresholds([0], [0.5], [0.5], class_weight="other", data_scope="x")

    def test_markdown_keeps_weight_points_adjacent_and_pairwise(self):
        rows = []
        for weight, recall, fpr in [("none", 0.6, 0.02), ("balanced", 0.8, 0.1)]:
            rows.append({
                "threshold": 0.5, "class_weight": weight, "recall": recall,
                "false_positive_rate": fpr, "confusion": {"tp": 6, "tn": 9, "fp": 1, "fn": 4},
                "support": {"attack": 10, "benign": 10}, "data_scope": "day/classes",
                "evidence_level": "E3-", "non_extrapolation_statement": "不外推",
                "boundary_reference": "fixture boundary",
            })
        report = {
            "generated_at": "2026-12-06", "evidence_level": EVIDENCE_LEVEL,
            "evidence_definition": "E3- fixture definition",
            "data": {"files": [{"name": "fixture.csv", "rows": 20, "sha256": "abc"}],
                     "stats": {"labels": {"Benign": 10, "Attack": 10}, "nan_cells": 0}},
            "split": {"protocol": "temporal 0.8/0.2", "train_rows": 16,
                      "test_rows": 4, "train_attack": 8, "test_attack": 2,
                      "train_time": "a .. b", "test_time": "c .. d",
                      "boundary": {"train_max": "b", "test_min": "c"}},
            "model": {"class": "HistGB", "max_iter": 200, "learning_rate": 0.1,
                      "random_state": 42, "early_stopping": False, "class_weight": "none",
                      "threshold": 0.5},
            "metrics_test": {"accuracy": 0.75, "precision": 0.8, "recall": 0.6,
                             "f1": 0.6857, "false_positive_rate": 0.02,
                             "confusion": {"tp": 6, "tn": 9, "fp": 1, "fn": 4}},
            "timing": {"single_row": {"n": 2, "p50_ms": 1.0, "p95_ms": 2.0,
                                      "max_ms": 2.0}},
            "threshold_scan": rows, "caveats": ["fixture only"],
        }
        md = render_md(report)
        self.assertIn("recall / FPR（同格并列）", md)
        self.assertIn("| 0.50 | none | 0.6000 / 0.0200 |", md)
        self.assertIn("| 0.50 | balanced | 0.8000 / 0.1000 |", md)
        self.assertLess(md.index("| 0.50 | none |"), md.index("| 0.50 | balanced |"))
        self.assertIn("不可省略声明", md)


class DateGroupTest(unittest.TestCase):
    def test_groups_by_day_and_keeps_undefined_recall_as_none(self):
        timestamps = [
            "2018-02-22 10:00:00",
            "2018-02-22 11:00:00",
            "2018-03-01 09:00:00",
            "2018-03-01 10:00:00",
        ]
        rows = grouped_metrics_by_date(
            [1, 0, 0, 0], [1, 0, 0, 1], timestamps,
            class_weight="none", threshold=0.5,
        )
        by_date = {row["date"]: row for row in rows}
        self.assertEqual(by_date["2018-02-22"]["rows"], 2)
        self.assertEqual(by_date["2018-02-22"]["attack"], 1)
        self.assertEqual(by_date["2018-02-22"]["recall"], 1.0)
        self.assertEqual(by_date["2018-03-01"]["attack"], 0)
        self.assertIsNone(by_date["2018-03-01"]["recall"])
        self.assertEqual(by_date["2018-03-01"]["false_positive_rate"], 0.5)
        self.assertIn("2018-03-01", by_date["2018-03-01"]["non_extrapolation_statement"])

    def test_ranges_ignore_undefined_groups(self):
        rows = grouped_metrics_by_date(
            [1, 0, 0, 0, 0], [1, 0, 0, 1, 0],
            ["2018-02-22", "2018-02-22", "2018-03-01", "2018-03-01", "2018-03-02"],
            class_weight="balanced", threshold=0.5,
        )
        rg = grouped_metric_ranges(rows)["balanced"]
        self.assertEqual(rg["date_groups"], 3)
        self.assertEqual(rg["recall_defined_groups"], 1)
        self.assertEqual(rg["recall_min"], 1.0)
        self.assertEqual(rg["recall_max"], 1.0)

    def test_rejects_length_mismatch(self):
        with self.assertRaises(ValueError):
            grouped_metrics_by_date([0, 1], [0], ["2018-02-22", "2018-02-23"],
                                    class_weight="none", threshold=0.5)

    def test_markdown_renders_date_table_and_na_note(self):
        rows = grouped_metrics_by_date(
            [1, 0], [1, 0], ["2018-02-22 10:00:00", "2018-03-01 10:00:00"],
            class_weight="none", threshold=0.5,
        )
        report = {
            "generated_at": "2026-12-06", "evidence_level": EVIDENCE_LEVEL,
            "evidence_definition": "E3- fixture definition",
            "data": {"files": [{"name": "fixture.csv", "rows": 2, "sha256": "abc"}],
                     "stats": {"labels": {"Benign": 1, "Attack": 1}, "nan_cells": 0}},
            "split": {"protocol": "temporal", "train_rows": 0, "test_rows": 2,
                      "train_attack": 0, "test_attack": 1, "train_time": "a",
                      "test_time": "b", "boundary": {"train_max": "a", "test_min": "b"}},
            "model": {"class": "HistGB", "max_iter": 200, "learning_rate": 0.1,
                      "random_state": 42, "early_stopping": False, "class_weight": "none",
                      "threshold": 0.5},
            "metrics_test": {"accuracy": 1.0, "precision": 1.0, "recall": 1.0, "f1": 1.0,
                             "false_positive_rate": 0.0,
                             "confusion": {"tp": 1, "tn": 1, "fp": 0, "fn": 0}},
            "timing": {"single_row": {"n": 1, "p50_ms": 1.0, "p95_ms": 1.0, "max_ms": 1.0}},
            "threshold_scan": [], "date_group_scan": rows,
            "grouped_metric_ranges": grouped_metric_ranges(rows),
            "caveats": ["fixture only"],
        }
        md = render_md(report)
        self.assertIn("按测试日分组", md)
        self.assertIn("| 2018-02-22 | none | 0.50 | 1 | 1 |", md)
        self.assertIn("recall 记为 N/A", md)


if __name__ == "__main__":
    unittest.main()
