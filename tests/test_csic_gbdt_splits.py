"""CSIC GBDT 跨切分稳健性的切分工具测试（纯函数，不读数据）。"""
import unittest
from types import SimpleNamespace

from bench.real.csic_gbdt_eval import (
    _select_threshold_benign,
    _select_threshold_mixture,
    _select_threshold_quantile,
    _select_threshold_conservative,
    _precision_at_prevalence,
    _bucket,
    _operating_points,
    _select_threshold,
    _split_by_key,
    _union_at_budget,
    _val_protocol,
)


def _row(text, path="/a"):
    return SimpleNamespace(decoded_text=text, path=path)


class BucketTest(unittest.TestCase):
    def test_bucket_is_deterministic_and_in_range(self):
        values = [_bucket(f"k{i}") for i in range(50)]
        self.assertTrue(all(0 <= v < 5 for v in values))
        self.assertEqual(values, [_bucket(f"k{i}") for i in range(50)])

    def test_salt_changes_assignment(self):
        keys = [f"text-{i}" for i in range(100)]
        a = [_bucket(k, salt="a") for k in keys]
        b = [_bucket(k, salt="b") for k in keys]
        self.assertNotEqual(a, b)


class SplitTest(unittest.TestCase):
    def test_split_partitions_all_rows(self):
        rows = [_row(f"t{i}") for i in range(200)]
        train, test = _split_by_key(rows, lambda r: r.decoded_text)
        self.assertEqual(len(train) + len(test), 200)
        self.assertTrue(test)
        self.assertGreater(len(train), len(test))

    def test_same_key_never_crosses_sides(self):
        rows = [_row("dup", "/same") for _ in range(30)]
        train, test = _split_by_key(rows, lambda r: r.path, salt="p")
        self.assertTrue(not train or not test)

    def test_split_is_order_independent(self):
        rows = [_row(f"t{i}") for i in range(200)]
        train_a, test_a = _split_by_key(rows, lambda r: r.decoded_text)
        train_b, test_b = _split_by_key(
            list(reversed(rows)), lambda r: r.decoded_text)
        self.assertEqual(
            sorted(r.decoded_text for r in test_a),
            sorted(r.decoded_text for r in test_b),
        )
        self.assertEqual(len(train_a), len(train_b))


class OperatingPointsTest(unittest.TestCase):
    def test_zero_fpr_uses_strictly_above_benign_max(self):
        y = [1, 1, 1, 0, 0, 0, 0]
        s = [0.9, 0.6, 0.4, 0.5, 0.3, 0.2, 0.1]
        ops = _operating_points(y, s, targets=(0.0,))
        self.assertEqual(ops["0.00"]["fpr"], 0.0)
        # 正常最高分 0.5，严格高于它的攻击是 0.9 与 0.6
        self.assertAlmostEqual(ops["0.00"]["recall"], 2 / 3)

    def test_target_one_percent_allows_one_benign(self):
        y = [1, 1, 1, 0, 0, 0, 0]
        s = [0.9, 0.6, 0.4, 0.5, 0.3, 0.2, 0.1]
        ops = _operating_points(y, s, targets=(0.01, 0.30))
        # k=floor(0.01*4)=0 -> fpr 0；k=floor(0.30*4)=1 -> 允许 1 个误报（阈值 0.3 之上）
        self.assertEqual(ops["0.01"]["fpr"], 0.0)
        self.assertAlmostEqual(ops["0.01"]["recall"], 2 / 3)
        self.assertAlmostEqual(ops["0.30"]["recall"], 1.0)
        self.assertAlmostEqual(ops["0.30"]["fpr"], 0.25)

    def test_empty_class_returns_empty(self):
        self.assertEqual(_operating_points([1, 1], [0.9, 0.2]), {})
        self.assertEqual(_operating_points([0, 0], [0.9, 0.2]), {})

    def test_actual_fpr_never_exceeds_target_without_ties(self):
        y = [1] * 10 + [0] * 100
        s = [0.95 - 0.01 * i for i in range(10)] + [0.85 - 0.008 * i for i in range(100)]
        ops = _operating_points(y, s, targets=(0.0, 0.01, 0.02, 0.05, 0.10))
        for target, row in ops.items():
            self.assertLessEqual(row["fpr"], float(target) + 1e-9)


class UnionAtBudgetTest(unittest.TestCase):
    def test_union_keeps_rule_hits_and_adds_gbdt(self):
        y = [1, 1, 1, 0, 0]
        rule = [True, False, False, False, False]
        scores = [0.1, 0.9, 0.2, 0.1, 0.05]
        row = _union_at_budget(rule, scores, 0.5, y)
        self.assertAlmostEqual(row["recall"], 2 / 3)
        self.assertEqual(row["fpr"], 0.0)
        # 规则漏检 2 条里，GBDT 补回 1 条
        self.assertAlmostEqual(row["recall_on_rule_missed"], 0.5)

    def test_union_fpr_counts_benign_gbdt_hits(self):
        y = [1, 0, 0]
        rule = [False, False, False]
        scores = [0.9, 0.8, 0.1]
        row = _union_at_budget(rule, scores, 0.5, y)
        self.assertAlmostEqual(row["recall"], 1.0)
        self.assertAlmostEqual(row["fpr"], 0.5)

    def test_no_rule_missed_returns_none_complement(self):
        y = [1]
        row = _union_at_budget([True], [0.1], 0.5, y)
        self.assertIsNone(row["recall_on_rule_missed"])


class SelectThresholdTest(unittest.TestCase):
    def test_threshold_from_validation_labels(self):
        y = [1, 1, 0, 0, 0, 0]
        s = [0.9, 0.7, 0.6, 0.4, 0.2, 0.1]
        # target 0.01 -> k=0，阈值在最高正常分 0.6 之上
        thr = _select_threshold(y, s, 0.01)
        self.assertGreater(thr, 0.6)
        self.assertLessEqual(thr, 0.7)

    def test_missing_class_returns_none(self):
        self.assertIsNone(_select_threshold([0, 0], [0.5, 0.2], 0.01))
        self.assertIsNone(_select_threshold([1, 1], [0.5, 0.2], 0.01))


class ConservativeThresholdTest(unittest.TestCase):
    def test_uses_wilson_upper_bound(self):
        # 1000 正常样本，目标 1%：k=3 时 Wilson 上界 <1%，k=4 时 >1%
        y = [1] + [0] * 1000
        scores = [0.999] + [1.0 - i / 2000 for i in range(1, 1001)]
        thr = _select_threshold_conservative(y, scores, 0.01)
        ben = sorted(scores[1:], reverse=True)
        self.assertGreater(thr, ben[3])
        self.assertLessEqual(thr, ben[2])

    def test_target_zero_is_zero_fp(self):
        y = [1, 0, 0, 0]
        scores = [0.9, 0.8, 0.5, 0.1]
        thr = _select_threshold_conservative(y, scores, 0.0)
        self.assertGreater(thr, 0.8)

    def test_small_val_cannot_meet_target(self):
        # n=10 时 0 误报的 Wilson 上界约 28%，达不到 1%
        self.assertIsNone(_select_threshold_conservative(
            [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0.9, 0.8, 0.7, 0.6, 0.5, 0.4, 0.3, 0.2, 0.1, 0.05, 0.01], 0.01))

    def test_missing_class_returns_none(self):
        self.assertIsNone(_select_threshold_conservative([0, 0], [0.5, 0.2], 0.01))


class BenignThresholdTest(unittest.TestCase):
    def test_point_estimate_budget(self):
        ben = [1.0 - i / 100 for i in range(100)]
        thr = _select_threshold_benign(ben, 0.01)
        # k = floor(0.01*100) = 1 -> 阈值在第二高正常分之上
        self.assertGreater(thr, 0.99)
        self.assertLessEqual(thr, 0.999999999999)

    def test_target_zero_above_max(self):
        thr = _select_threshold_benign([0.9, 0.5, 0.1], 0.0)
        self.assertGreater(thr, 0.9)

    def test_conservative_needs_more_benign(self):
        # 100 个正常样本时 Wilson 上界 >1%，保守模式返回 None
        ben = [1.0 - i / 100 for i in range(100)]
        self.assertIsNone(_select_threshold_benign(ben, 0.01, conservative=True))
        thr = _select_threshold_benign([1.0 - i / 2000 for i in range(1000)],
                                       0.01, conservative=True)
        self.assertIsNotNone(thr)

    def test_empty_returns_none(self):
        self.assertIsNone(_select_threshold_benign([], 0.01))


class QuantileThresholdTest(unittest.TestCase):
    def test_picks_top_fraction(self):
        scores = list(range(100, 0, -1))  # 100..1
        thr = _select_threshold_quantile(scores, 0.05)
        self.assertEqual(thr, 96.0)

    def test_one_always_above(self):
        thr = _select_threshold_quantile([0.2, 0.9, 0.5], 1.0)
        self.assertEqual(thr, 0.2)

    def test_empty_and_invalid(self):
        self.assertIsNone(_select_threshold_quantile([], 0.01))
        with self.assertRaises(ValueError):
            _select_threshold_quantile([0.5], 0.0)
        with self.assertRaises(ValueError):
            _select_threshold_quantile([0.5], 1.5)


class MixtureThresholdTest(unittest.TestCase):
    def test_low_prevalence_threshold_sits_in_benign_tail(self):
        # 100 攻击分数 0.9..0.99，900 正常分数 0.0..0.899；π=1%、budget=1%
        labels = [1] * 100 + [0] * 900
        scores = [0.99 - i * 0.0009 for i in range(100)] + [
            0.899 - i * 0.001 for i in range(900)]
        thr = _select_threshold_mixture(scores, labels, 0.01, 0.01)
        self.assertIsNotNone(thr)
        # 告警权重占比应接近 budget：正常权重 0.99，攻击权重 0.01
        flagged = sum(
            (0.01 / 100 if y else 0.99 / 900)
            for sc, y in zip(scores, labels) if sc >= thr
        )
        self.assertAlmostEqual(flagged, 0.01, places=2)

    def test_invalid_arguments_and_missing_class(self):
        with self.assertRaises(ValueError):
            _select_threshold_mixture([0.5], [1], 0.0, 0.01)
        with self.assertRaises(ValueError):
            _select_threshold_mixture([0.5], [1], 0.5, 0.0)
        self.assertIsNone(_select_threshold_mixture([0.5, 0.4], [0, 0], 0.01, 0.01))


class PrecisionAtPrevalenceTest(unittest.TestCase):
    def test_formula(self):
        # π=1%, R=80%, FPR=1% → 0.008 / (0.008 + 0.0099)
        prec = _precision_at_prevalence(0.8, 0.01, 0.01)
        self.assertAlmostEqual(prec, 0.008 / (0.008 + 0.99 * 0.01))
        self.assertAlmostEqual(_precision_at_prevalence(1.0, 0.0, 0.01), 1.0)

    def test_no_signal_returns_none(self):
        self.assertIsNone(_precision_at_prevalence(0.0, 0.0, 0.01))

    def test_invalid_arguments(self):
        with self.assertRaises(ValueError):
            _precision_at_prevalence(0.5, 0.1, 0.0)
        with self.assertRaises(ValueError):
            _precision_at_prevalence(0.5, 0.1, 1.0)
        with self.assertRaises(ValueError):
            _precision_at_prevalence(1.2, 0.1, 0.01)
        with self.assertRaises(ValueError):
            _precision_at_prevalence(0.5, -0.1, 0.01)


class ValProtocolTest(unittest.TestCase):
    def test_smoke_shape(self):
        import numpy as np

        atk_train = [_row(f"atk-train-{i}-{i % 7}") for i in range(60)]
        ben_train = [_row(f"ben-train-{i}-{i % 5}") for i in range(60)]
        atk_test = [_row(f"atk-test-{i}-{i % 3}") for i in range(10)]
        ben_test = [_row(f"ben-test-{i}-{i % 2}") for i in range(10)]
        y_test = np.array([1] * 10 + [0] * 10, dtype=int)
        rule_pred = np.zeros(len(y_test), dtype=bool)

        def X(rows):
            return np.array([[len(r.decoded_text), sum(map(ord, r.decoded_text)) % 11]
                             for r in rows], dtype=float)

        row = _val_protocol(atk_train, ben_train, atk_test, ben_test,
                            X, rule_pred, y_test)
        self.assertIsNotNone(row)
        self.assertGreater(row["n_val_attack"], 0)
        self.assertGreater(row["n_val_benign"], 0)
        self.assertIn("recall", row["test"])
        self.assertIn("union_fpr", row["test"])
        for key in ("recall_ci95", "fpr_ci95", "union_recall_ci95", "union_fpr_ci95"):
            lo, hi = row["test"][key]
            self.assertGreaterEqual(lo, 0.0)
            self.assertLessEqual(hi, 1.0)
            self.assertLessEqual(lo, hi)
        self.assertLessEqual(row["val_fpr"], 0.2)
        self.assertIsNotNone(row["oracle_on_same_model"])
        self.assertIn("conservative", row)
        self.assertIn("target_calibrated", row)
        self.assertIn("unsupervised", row)
        if row["unsupervised"] is not None:
            self.assertIn("low_prevalence", row["unsupervised"])
            self.assertIn("prevalence_sweep", row["unsupervised"])
            sweep_rows = row["unsupervised"]["prevalence_sweep"]
            self.assertGreaterEqual(len(sweep_rows), 2)
            self.assertIn(0.01, [r["prevalence"] for r in sweep_rows])
            for r in sweep_rows:
                self.assertIn("precision_by_true_prevalence", r)
                self.assertIn("0.001", r["precision_by_true_prevalence"])
                self.assertIn("0.050", r["precision_by_true_prevalence"])
        self.assertEqual(row["salt"], "val")
        other = _val_protocol(atk_train, ben_train, atk_test, ben_test,
                              X, rule_pred, y_test, salt="val-2")
        self.assertEqual(other["salt"], "val-2")
        bigger = _val_protocol(atk_train, ben_train, atk_test, ben_test,
                               X, rule_pred, y_test, salt="val", val_fraction=0.5)
        self.assertIsNotNone(bigger)
        self.assertGreater(bigger["n_val_benign"], row["n_val_benign"])
        self.assertEqual(bigger["val_fraction"], 0.5)
        with self.assertRaises(ValueError):
            _val_protocol(atk_train, ben_train, atk_test, ben_test,
                          X, rule_pred, y_test, val_fraction=1.5)
        sweep = row["sweep"]
        self.assertTrue(sweep)
        targets = [r["target_fpr"] for r in sweep]
        self.assertEqual(targets, sorted(targets))
        self.assertIn(0.01, targets)
        for r in sweep:
            self.assertIn("test_fpr", r)
            self.assertIn("union_recall", r)
            self.assertEqual(len(r["test_fpr_ci95"]), 2)


if __name__ == "__main__":
    unittest.main()
