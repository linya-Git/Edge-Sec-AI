"""Wilson 区间测试。"""
from __future__ import annotations

import unittest

from bench.stats import ci_bounds, rate_ci, wilson_interval


class WilsonTest(unittest.TestCase):
    def test_known_half_interval(self):
        low, high = wilson_interval(5, 10)
        self.assertAlmostEqual(low, 0.2366, places=3)
        self.assertAlmostEqual(high, 0.7634, places=3)

    def test_zero_successes_stays_in_bounds(self):
        low, high = wilson_interval(0, 100)
        self.assertEqual(low, 0.0)
        self.assertGreater(high, 0.0)
        self.assertLess(high, 0.05)

    def test_all_successes_stays_in_bounds(self):
        low, high = wilson_interval(100, 100)
        self.assertEqual(high, 1.0)
        self.assertLess(low, 1.0)
        self.assertGreater(low, 0.95)

    def test_low_fpr_interval_is_asymmetric(self):
        low, high = wilson_interval(3, 1000)
        self.assertLess(low, 0.003)
        self.assertGreater(high, 0.003)
        self.assertLess(high, 0.01)

    def test_more_samples_narrower(self):
        small = wilson_interval(50, 100)
        large = wilson_interval(500, 1000)
        self.assertLess(large[1] - large[0], small[1] - small[0])

    def test_invalid_arguments(self):
        with self.assertRaises(ValueError):
            wilson_interval(1, 0)
        with self.assertRaises(ValueError):
            wilson_interval(-1, 10)
        with self.assertRaises(ValueError):
            wilson_interval(11, 10)

    def test_rate_ci_and_bounds(self):
        data = rate_ci(30, 100)
        self.assertAlmostEqual(data["rate"], 0.3)
        self.assertEqual(data["successes"], 30)
        self.assertEqual(len(data["ci95"]), 2)
        self.assertEqual(ci_bounds(30, 100), data["ci95"])


if __name__ == "__main__":
    unittest.main()
