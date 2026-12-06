"""L3 校准度量的单元测试：ECE/Brier/reliability 的机制正确性。

注意：这里用**合成概率**验证度量公式本身；不代表任何真实模型的校准结论。
"""
from __future__ import annotations

import unittest

from bench.spike.gbdt.calibration import (
    brier_score,
    expected_calibration_error,
    reliability_bins,
    summarize,
)


class ReliabilityTest(unittest.TestCase):
    def test_bins_count_sums_to_n(self):
        probs = [0.05, 0.15, 0.5, 0.95, 0.99]
        labels = [0, 0, 1, 1, 1]
        bins = reliability_bins(probs, labels, n_bins=10)
        self.assertEqual(sum(b.count for b in bins), len(probs))

    def test_length_mismatch_raises(self):
        with self.assertRaises(ValueError):
            reliability_bins([0.1, 0.2], [1])

    def test_prob_out_of_range_raises(self):
        with self.assertRaises(ValueError):
            reliability_bins([1.2], [1])


class ECETest(unittest.TestCase):
    def test_perfect_confidence_correct_is_zero(self):
        self.assertEqual(expected_calibration_error([1.0] * 100, [1] * 100), 0.0)

    def test_perfect_confidence_wrong(self):
        # 全判 0.0 置信但全对为 1 的极端误校准
        self.assertAlmostEqual(expected_calibration_error([0.0] * 100, [1] * 100), 1.0, places=6)

    def test_known_miscalibration(self):
        # 全预测 0.2，实际全为正 → ECE = |0.2-1.0| = 0.8
        self.assertAlmostEqual(expected_calibration_error([0.2] * 50, [1] * 50), 0.8, places=6)

    def test_calibrated_sampling_small_ece(self):
        import numpy as np
        rng = np.random.default_rng(1234)
        n = 20000
        probs = rng.random(n)
        labels = (rng.random(n) < probs).astype(int).tolist()
        probs = probs.tolist()
        ece = expected_calibration_error(probs, labels, n_bins=10)
        self.assertLess(ece, 0.03, f"按概率真值采样应近似校准，ECE={ece}")


class BrierTest(unittest.TestCase):
    def test_known_brier(self):
        # (0.9-1)^2 + (0.1-0)^2 再 /2 = 0.01
        self.assertAlmostEqual(brier_score([0.9, 0.1], [1, 0]), 0.01, places=8)

    def test_summarize_shape(self):
        s = summarize([0.9, 0.1, 0.5], [1, 0, 1], n_bins=5)
        self.assertEqual(s["n"], 3)
        self.assertTrue(0.0 <= s["ece"] <= 1.0)
        self.assertEqual(len(s["bins"]), 5)


if __name__ == "__main__":
    unittest.main()
