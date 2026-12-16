"""概率校准：把分类器的原始分数变成可拿来做门控的概率（纯 numpy）。

为什么需要：GBDT/分类模型输出的概率常过度自信（ECE 大），直接按 0.85 之类阈值门控
会把错误结论标成高置信。这里提供两种标定方式，并统一用 ECE（期望校准误差）度量：

- 温度缩放（Platt/temperature scaling）：p=σ(logit/T)，只拟合一个 T，单调、可逆，
  不改变排序，所以同一 FPR 下的召回不变；属性适合“先校准再门控”。
- 保序回归（isotonic）：分段单调映射，拟合能力更强，但小样本会过拟合，落盘前应留验证集。

用法（开发机，训练侧）：
    T = fit_temperature(scores, labels)
    p_cal = apply_temperature(scores, T)
    print(expected_calibration_error(p_cal, labels))

约束：本模块不引入 sklearn/scipy，只用 numpy，与边缘运行时一致；不参与检测。
"""
from __future__ import annotations

import math

import numpy as np

# 概率截断：避免 log(0)/log(1) 与 exp 溢出。1e-6 对应 logit ±13.8，足够覆盖模型输出。
_EPS = 1e-6
_LOGIT_CLIP = 30.0


def _logit(p: np.ndarray) -> np.ndarray:
    p = np.clip(np.asarray(p, dtype=float), _EPS, 1.0 - _EPS)
    return np.clip(np.log(p / (1.0 - p)), -_LOGIT_CLIP, _LOGIT_CLIP)


def _sigmoid(z: np.ndarray) -> np.ndarray:
    z = np.clip(np.asarray(z, dtype=float), -_LOGIT_CLIP, _LOGIT_CLIP)
    return 1.0 / (1.0 + np.exp(-z))


def _nll(logits: np.ndarray, labels: np.ndarray, temperature: float) -> float:
    p = _sigmoid(logits / max(temperature, _EPS))
    p = np.clip(p, _EPS, 1.0 - _EPS)
    return float(-np.mean(labels * np.log(p) + (1.0 - labels) * np.log(1.0 - p)))


def fit_temperature(scores, labels, *, lo: float = 0.05, hi: float = 20.0, iters: int = 60) -> float:
    """拟合温度 T>0，使校准后的负对数似然最小（一维凸搜索，黄金分割）。

    T=1 表示原始概率已合适；T>1 表示原始概率过度自信（收缩）；T<1 表示不足自信。
    """
    s = np.asarray(scores, dtype=float)
    y = np.asarray(labels, dtype=float)
    if s.shape != y.shape or s.size == 0:
        raise ValueError("scores 与 labels 必须等长且非空")
    if not np.all((s > 0) & (s < 1)):
        raise ValueError("scores 必须是 (0,1) 区间的概率")
    logits = _logit(s)
    # 黄金分割搜索：NLL 关于 T 在 (0,∞) 上先降后升。
    gr = (math.sqrt(5) - 1) / 2
    a, b = lo, hi
    c, d = b - gr * (b - a), a + gr * (b - a)
    fc, fd = _nll(logits, y, c), _nll(logits, y, d)
    for _ in range(iters):
        if fc < fd:
            b, d, fd = d, c, fc
            c = b - gr * (b - a)
            fc = _nll(logits, y, c)
        else:
            a, c, fc = c, d, fd
            d = a + gr * (b - a)
            fd = _nll(logits, y, d)
    return float((a + b) / 2)


def apply_temperature(scores, temperature: float) -> np.ndarray:
    """用温度 T 校准概率；T 必须为正。排序不变。"""
    if temperature <= 0:
        raise ValueError("temperature 必须为正")
    return _sigmoid(_logit(scores) / temperature)


def fit_isotonic(scores, labels) -> list[tuple[float, float]]:
    """保序回归（PAV）：返回单调不减的分段断点 [(score, calibrated), ...]。

    同一分数的样本必须先归并：校准值是「分数」的函数，相同分数只能对应同一个
    校准概率；否则会产出重复断点，np.interp 行为未定义。训练集很小时容易过拟合，
    对外发布前应在一份未参与拟合的数据上核对 ECE。
    """
    s = np.asarray(scores, dtype=float)
    y = np.asarray(labels, dtype=float)
    if s.shape != y.shape or s.size == 0:
        raise ValueError("scores 与 labels 必须等长且非空")
    order = np.argsort(s, kind="stable")
    xs, ys = s[order], y[order]
    # 先按相同分数归并成（分数、权重、标签和），保证同一分数只出现一次。
    uniq: list[float] = []
    weights: list[float] = []
    sums: list[float] = []
    for x, val in zip(xs, ys):
        if uniq and x == uniq[-1]:
            weights[-1] += 1.0
            sums[-1] += float(val)
        else:
            uniq.append(float(x))
            weights.append(1.0)
            sums.append(float(val))
    # PAV：对（权重、标签和）做保序回归，相邻违序块合并，记录块覆盖的唯一分数区间。
    blocks: list[list] = []  # [weight, sum, start_idx, end_idx]
    for i in range(len(uniq)):
        blocks.append([weights[i], sums[i], i, i])
        while len(blocks) > 1 and (blocks[-2][1] / blocks[-2][0]) > (blocks[-1][1] / blocks[-1][0]):
            w1, s1, start, _ = blocks[-2]
            w2, s2, _, end = blocks[-1]
            blocks[-2:] = [[w1 + w2, s1 + s2, start, end]]
    # 展开：每个唯一分数映射到其所在块的均值；分数严格递增、值单调不减。
    points: list[tuple[float, float]] = []
    for weight, total, start, end in blocks:
        mean = total / weight
        for i in range(int(start), int(end) + 1):
            points.append((uniq[i], mean))
    return points


def apply_isotonic(points: list[tuple[float, float]], scores) -> np.ndarray:
    """按分段断点做线性插值；超出范围夹到端点值。"""
    if not points:
        raise ValueError("points 为空，先调用 fit_isotonic")
    xs = np.array([p[0] for p in points], dtype=float)
    ys = np.array([p[1] for p in points], dtype=float)
    return np.interp(np.asarray(scores, dtype=float), xs, ys)


def expected_calibration_error(scores, labels, *, bins: int = 10) -> float:
    """ECE：按预测概率等宽分箱，取 |平均置信 - 实际正率| 的样本数加权平均。"""
    s = np.asarray(scores, dtype=float)
    y = np.asarray(labels, dtype=float)
    if s.shape != y.shape or s.size == 0:
        raise ValueError("scores 与 labels 必须等长且非空")
    edges = np.linspace(0.0, 1.0, bins + 1)
    idx = np.clip(np.digitize(s, edges[1:-1], right=True), 0, bins - 1)
    total = s.size
    ece = 0.0
    for b in range(bins):
        mask = idx == b
        n = int(mask.sum())
        if n == 0:
            continue
        gap = abs(float(s[mask].mean()) - float(y[mask].mean()))
        ece += gap * n / total
    return float(ece)


__all__ = [
    "apply_isotonic",
    "apply_temperature",
    "expected_calibration_error",
    "fit_isotonic",
    "fit_temperature",
]