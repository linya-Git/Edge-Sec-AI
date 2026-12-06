import unittest

import numpy as np

from bench.real.cic_eval import (
    EVIDENCE_LEVEL,
    coverage_summary,
    dedup_indices,
    grouped_metric_ranges,
    grouped_metrics_by_date,
    leakage_probe,
    metrics,
    near_duplicate_probe,
    near_signature,
    per_attack_class_metrics,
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


class CoverageTest(unittest.TestCase):
    def test_absent_attack_class_is_listed_not_dropped(self):
        classes = ["Benign", "Infilteration", "FTP-BruteForce"]
        ids = np.array([0, 1, 0, 2], dtype=np.int16)
        ts = np.array([
            "2018-02-22T10:00:00", "2018-03-01T09:00:00",
            "2018-02-22T11:00:00", "2018-02-22T12:00:00",
        ], dtype="datetime64[s]")
        cov = coverage_summary(ids, classes, ts, train_idx=[0, 3], test_idx=[1, 2])
        self.assertEqual(cov["test_class_counts"]["FTP-BruteForce"], 0)
        self.assertEqual(cov["train_class_counts"]["FTP-BruteForce"], 1)
        self.assertEqual(cov["present_attack_classes"], ["Infilteration"])
        self.assertEqual(cov["absent_attack_classes"], ["FTP-BruteForce"])
        self.assertEqual(cov["test_dates"], ["2018-02-22", "2018-03-01"])
        self.assertEqual(cov["test_date_range"], "2018-02-22 .. 2018-03-01")
        self.assertEqual(cov["test_benign"], 1)
        self.assertEqual(cov["test_attack"], 1)

    def test_nat_rows_are_surfaced_not_silently_dated(self):
        classes = ["Benign", "A"]
        ids = np.array([0, 1], dtype=np.int16)
        ts = np.array(["NaT", "2018-03-01T09:00:00"], dtype="datetime64[s]")
        cov = coverage_summary(ids, classes, ts, train_idx=[], test_idx=[0, 1])
        self.assertIn("NaT", cov["test_dates"])
        self.assertEqual(cov["test_nat_rows"], 1)


class PerAttackClassTest(unittest.TestCase):
    def test_class_level_tp_fn_and_shared_benign_fpr(self):
        rows = per_attack_class_metrics(
            np.array([0, 1, 1, 0, 2], dtype=np.int16),
            ["Benign", "A", "B"],
            np.array([0, 1, 1, 0, 1], dtype=np.int8),
            np.array([0, 1, 0, 1, 1], dtype=np.int8),
            class_weight="none", threshold=0.5,
        )
        by_class = {row["attack_class"]: row for row in rows}
        self.assertEqual(by_class["A"]["tp"], 1)
        self.assertEqual(by_class["A"]["fn"], 1)
        self.assertEqual(by_class["A"]["recall"], 0.5)
        self.assertEqual(by_class["A"]["false_positives_benign"], 1)
        self.assertEqual(by_class["A"]["false_positive_rate"], 0.5)
        self.assertEqual(by_class["B"]["recall"], 1.0)
        self.assertEqual(by_class["B"]["precision"], 0.5)
        self.assertFalse(by_class["A"]["absent_in_test"])

    def test_class_missing_from_test_is_none_not_zero(self):
        rows = per_attack_class_metrics(
            np.array([0, 1], dtype=np.int16),
            ["Benign", "A", "B"],
            np.array([0, 1], dtype=np.int8),
            np.array([0, 1], dtype=np.int8),
            class_weight="balanced", threshold=0.5,
        )
        by_class = {row["attack_class"]: row for row in rows}
        self.assertTrue(by_class["B"]["absent_in_test"])
        self.assertIsNone(by_class["B"]["recall"])
        self.assertIsNone(by_class["B"]["precision"])
        self.assertIsNone(by_class["B"]["false_positive_rate"])
        self.assertEqual(by_class["B"]["support"], 0)
        self.assertIn("测试集无该类样本", by_class["B"]["non_extrapolation_statement"])

    def test_absent_class_before_present_one_keeps_fpr(self):
        rows = per_attack_class_metrics(
            np.array([0, 2], dtype=np.int16),
            ["Benign", "A", "B"],
            np.array([0, 1], dtype=np.int8),
            np.array([0, 1], dtype=np.int8),
            class_weight="none", threshold=0.5,
        )
        by_class = {row["attack_class"]: row for row in rows}
        self.assertIsNone(by_class["A"]["false_positive_rate"])
        self.assertEqual(by_class["B"]["false_positive_rate"], 0.0)
        self.assertEqual(by_class["B"]["recall"], 1.0)

    def test_rejects_length_mismatch(self):
        with self.assertRaises(ValueError):
            per_attack_class_metrics([0], ["Benign"], [0, 1], [0, 1],
                                     class_weight="none", threshold=0.5)


class LeakageProbeTest(unittest.TestCase):
    def test_counts_only_exact_byte_identical_rows(self):
        X = np.array([[1, 2], [3, 4], [1, 2], [5, 6]], dtype=np.float32)
        y = np.array([1, 1, 1, 0], dtype=np.int8)
        probe = leakage_probe(X, y, train_idx=[0], test_idx=[1, 2])
        self.assertEqual(probe["attack_rows"], 3)
        self.assertEqual(probe["unique_attack_vectors"], 2)
        self.assertEqual(probe["test_attack"], 2)
        self.assertEqual(probe["exact_twin_in_train"], 1)

    def test_no_train_attack_means_zero_twins(self):
        X = np.array([[1, 2], [3, 4]], dtype=np.float32)
        y = np.array([0, 1], dtype=np.int8)
        probe = leakage_probe(X, y, train_idx=[0], test_idx=[1])
        self.assertEqual(probe["test_attack"], 1)
        self.assertEqual(probe["exact_twin_in_train"], 0)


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


class RenderCoverageTest(unittest.TestCase):
    def test_report_renders_coverage_and_per_class_sections(self):
        classes = ["Benign", "A", "B"]
        ids = np.array([0, 1, 1, 0, 2], dtype=np.int16)
        ts = np.array(["2018-02-22 10:00:00"] * 5, dtype="datetime64[s]")
        cov = coverage_summary(ids, classes, ts, train_idx=[0, 2, 4], test_idx=[1, 3])
        per_class = per_attack_class_metrics(
            ids[[1, 3]], classes, np.array([1, 0]), np.array([1, 0]),
            class_weight="none", threshold=0.5,
        )
        report = {
            "generated_at": "2026-12-06", "evidence_level": EVIDENCE_LEVEL,
            "evidence_definition": "E3- fixture definition",
            "data": {"files": [{"name": "fixture.csv", "rows": 5, "sha256": "abc"}],
                     "stats": {"labels": {"Benign": 2, "A": 2, "B": 1}, "nan_cells": 0}},
            "split": {"protocol": "temporal", "train_rows": 3, "test_rows": 2,
                      "train_attack": 2, "test_attack": 1, "train_time": "a",
                      "test_time": "b", "boundary": {"train_max": "a", "test_min": "b"}},
            "model": {"class": "HistGB", "max_iter": 200, "learning_rate": 0.1,
                      "random_state": 42, "early_stopping": False, "class_weight": "none",
                      "threshold": 0.5},
            "metrics_test": {"accuracy": 1.0, "precision": 1.0, "recall": 1.0, "f1": 1.0,
                             "false_positive_rate": 0.0,
                             "confusion": {"tp": 1, "tn": 1, "fp": 0, "fn": 0}},
            "timing": {"single_row": {"n": 1, "p50_ms": 1.0, "p95_ms": 1.0, "max_ms": 1.0}},
            "threshold_scan": [], "coverage": cov, "per_attack_class_metrics": per_class,
            "caveats": ["fixture only"],
        }
        md = render_md(report)
        self.assertIn("测试集实际覆盖", md)
        self.assertIn("| B | 1 | 0 |", md)
        self.assertIn("数据集中有、但测试集缺失的攻击类：B", md)
        self.assertIn("按攻击类拆分", md)
        self.assertIn("| B | 0 | N/A |", md)
        self.assertIn("类间混淆不当作误报", md)


class NearDuplicateTest(unittest.TestCase):
    def test_signature_groups_close_values_and_keeps_nan_sentinel(self):
        X = np.array([
            [1.0, 1000.0],
            [1.0001, 1000.2],
            [0.5, np.nan],
        ], dtype=np.float32)
        sig = near_signature(X, 2)
        self.assertTrue(np.array_equal(sig[0], sig[1]))
        self.assertFalse(np.array_equal(sig[0], sig[2]))
        # NaN 统一成哨兵，不同 NaN 位置不会互相“相同”
        self.assertNotEqual(sig[2][1], sig[0][1])

    def test_probe_finds_near_twin_that_exact_probe_misses(self):
        X = np.array([[1.0, 1000.0], [1.0001, 1000.2]], dtype=np.float32)
        y = np.array([1, 1], dtype=np.int8)
        exact = leakage_probe(X, y, train_idx=[0], test_idx=[1])
        near = near_duplicate_probe(X, y, [0], [1], decimals=(2,))
        self.assertEqual(exact["exact_twin_in_train"], 0)
        self.assertEqual(near["twin_in_train"]["2"], 1)
        self.assertEqual(near["unique_signatures"]["2"], 1)

    def test_probe_rejects_bad_decimals(self):
        X = np.array([[1.0, 2.0]], dtype=np.float32)
        y = np.array([1], dtype=np.int8)
        with self.assertRaises(ValueError):
            near_signature(X, -1)

    def test_dedup_exact_keeps_first_and_counts_dropped(self):
        X = np.array([[1, 2], [1, 2], [3, 4]], dtype=np.float32)
        y = np.array([1, 1, 0], dtype=np.int8)
        keep, stats = dedup_indices(X, y, mode="exact")
        self.assertEqual(keep.tolist(), [0, 2])
        self.assertEqual(stats["dropped"], 1)
        self.assertEqual(stats["dropped_attack"], 1)
        self.assertEqual(stats["dropped_benign"], 0)

    def test_dedup_near_merges_close_rows_but_not_across_labels(self):
        X = np.array([[1.0, 2.0], [1.0001, 2.0], [1.0001, 2.0]], dtype=np.float32)
        y = np.array([1, 1, 0], dtype=np.int8)
        keep, stats = dedup_indices(X, y, mode="near", decimals=2)
        self.assertEqual(keep.tolist(), [0, 2])
        self.assertEqual(stats["dropped_attack"], 1)
        self.assertEqual(stats["dropped_benign"], 0)

    def test_dedup_rejects_bad_mode(self):
        with self.assertRaises(ValueError):
            dedup_indices(np.zeros((1, 1)), np.zeros(1), mode="fuzzy")


if __name__ == "__main__":
    unittest.main()
