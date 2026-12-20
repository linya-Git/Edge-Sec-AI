"""CSIC GBDT 跨切分稳健性的切分工具测试（纯函数，不读数据）。"""
import unittest
from types import SimpleNamespace

from bench.real.csic_gbdt_eval import (
    _bucket,
    _operating_points,
    _split_by_key,
    _union_at_budget,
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


if __name__ == "__main__":
    unittest.main()
