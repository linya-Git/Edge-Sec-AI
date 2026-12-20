"""CSIC GBDT 跨切分稳健性的切分工具测试（纯函数，不读数据）。"""
import unittest
from types import SimpleNamespace

from bench.real.csic_gbdt_eval import _bucket, _split_by_key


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


if __name__ == "__main__":
    unittest.main()
