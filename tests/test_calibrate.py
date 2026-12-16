"""概率校准单测：温度缩放与保序回归。

核心义务（与 AGENTS「证据优先」一致）：
1. 温度缩放不改变排序 —— 同一阈值下召回/FPR 与校准前一致；
2. 过度自信的分数校准后 ECE 明显下降，且 T>1；
3. 已校准的分数 T 接近 1；
4. 保序回归单调、端点夹紧；坏输入显式报错。
"""
from __future__ import annotations

import unittest

import numpy as np

from engine.adjudicate.calibrate import (
    apply_isotonic,
    apply_temperature,
    expected_calibration_error,
    fit_isotonic,
    fit_temperature,
)


class TemperatureScalingTest(unittest.TestCase):
    def test_recovers_true_temperature_and_reduces_ece(self):
        # 标准构造：真实概率 q 抽样，标签按 q 抽；模型把 logit 放大 1.5 倍（过度自信）。
        # 温度缩放的 ML 解应回到 T≈1.5，校准后 ECE 明显下降、排序不变。
        rng = np.random.default_rng(7)
        n = 20000
        q = 1.0 / (1.0 + np.exp(-rng.normal(0, 1.2, size=n)))
        y = (rng.uniform(size=n) < q).astype(float)
        p = 1.0 / (1.0 + np.exp(-1.5 * np.log(q / (1.0 - q))))  # 过度自信的模型概率
        p = np.clip(p, 1e-4, 1 - 1e-4)
        ece_before = expected_calibration_error(p, y)
        t = fit_temperature(p, y)
        p_cal = apply_temperature(p, t)
        ece_after = expected_calibration_error(p_cal, y)
        self.assertGreater(t, 1.0)
        self.assertAlmostEqual(t, 1.5, delta=0.25)
        self.assertLess(ece_after, ece_before)
        self.assertLess(ece_after, 0.03)
        # 排序不变：逐对比较符号一致
        self.assertTrue(np.array_equal(np.argsort(p), np.argsort(p_cal)))

    def test_well_calibrated_temperature_near_one(self):
        rng = np.random.default_rng(11)
        p = rng.uniform(0.05, 0.95, size=6000)
        y = (rng.uniform(size=p.size) < p).astype(float)
        self.assertAlmostEqual(fit_temperature(p, y), 1.0, delta=0.2)

    def test_bad_input_raises(self):
        with self.assertRaises(ValueError):
            fit_temperature([], [])
        with self.assertRaises(ValueError):
            fit_temperature([0.2, 0.4], [1])
        with self.assertRaises(ValueError):
            fit_temperature([0.0, 0.5], [1, 0])  # 0/1 不允许，先截断再拟合
        with self.assertRaises(ValueError):
            apply_temperature([0.3], 0)


class IsotonicTest(unittest.TestCase):
    def test_monotone_and_clamped(self):
        scores = np.array([0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8])
        labels = np.array([0, 0, 1, 0, 0, 1, 1, 1])
        pts = fit_isotonic(scores, labels)
        ys = [v for _, v in pts]
        self.assertEqual(ys, sorted(ys))  # 单调不减
        out = apply_isotonic(pts, [0.0, 0.1, 0.8, 1.0])
        self.assertLessEqual(out[0], out[1])
        self.assertGreaterEqual(out[-1], out[-2])
        self.assertGreaterEqual(float(out[0]), 0.0)
        self.assertLessEqual(float(out[-1]), 1.0)

    def test_same_score_maps_to_single_value(self):
        # 校准值是「分数」的函数：相同分数必须得到同一个校准概率，断点不得重复。
        scores = np.array([0.2, 0.2, 0.2, 0.8, 0.8])
        labels = np.array([0, 1, 0, 1, 1])
        pts = fit_isotonic(scores, labels)
        xs = [x for x, _ in pts]
        self.assertEqual(xs, sorted(set(xs)))  # 分数严格递增、无重复断点
        # 0.2 的三个样本总正率 1/3；0.8 的两个样本正率 1
        self.assertAlmostEqual(float(apply_isotonic(pts, [0.2])[0]), 1 / 3, places=6)
        self.assertAlmostEqual(float(apply_isotonic(pts, [0.8])[0]), 1.0, places=6)

        # 若同分数块与相邻块违序而被合并，也仍保持单调不减、单值。
        pts2 = fit_isotonic(np.array([0.5, 0.5, 0.6]), np.array([1, 0, 0]))
        ys2 = [v for _, v in pts2]
        self.assertEqual(ys2, sorted(ys2))
        self.assertEqual([x for x, _ in pts2], sorted(set(x for x, _ in pts2)))

    def test_isotonic_reduces_ece_on_step_curve(self):
        # 真实率在 0.5 处跳变；模型给的是线性概率 → ECE 大，保序应改善
        scores = np.linspace(0.01, 0.99, 200)
        labels = (scores > 0.5).astype(float)
        ece_before = expected_calibration_error(scores, labels)
        pts = fit_isotonic(scores, labels)
        cal = apply_isotonic(pts, scores)
        self.assertLess(expected_calibration_error(cal, labels), ece_before)


if __name__ == "__main__":
    unittest.main()