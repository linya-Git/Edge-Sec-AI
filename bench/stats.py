"""评测比率的不确定性区间（Wilson score interval，纯标准库）。

小样本/低 FPR 场景下正态近似区间会越界或过窄，Wilson 区间在 p 接近 0/1
时仍然有定义且不越出 [0, 1]。只用于给比率加 95% 区间，不替代逐条原始分数。
"""
from __future__ import annotations

import math

Z_95 = 1.959963984540054


def wilson_interval(successes: int, total: int, z: float = Z_95) -> tuple[float, float]:
    """成功数 successes / 总数 total 的 Wilson 区间（默认 95%）。"""
    if total <= 0:
        raise ValueError("total 必须为正")
    if successes < 0 or successes > total:
        raise ValueError("successes 必须在 [0, total] 内")
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    half = z * math.sqrt(p * (1.0 - p) / total + z2 / (4.0 * total * total)) / denom
    low = 0.0 if successes == 0 else max(0.0, center - half)
    high = 1.0 if successes == total else min(1.0, center + half)
    return low, high


def rate_ci(successes: int, total: int) -> dict:
    """比率 + 95% Wilson 区间 + 原始计数。"""
    low, high = wilson_interval(successes, total)
    return {
        "rate": successes / total if total else 0.0,
        "ci95": [low, high],
        "successes": successes,
        "total": total,
    }


def ci_bounds(successes: int, total: int) -> list[float]:
    """只返回 [low, high]，便于直接挂到报告 JSON 字段。"""
    return list(wilson_interval(successes, total))


__all__ = ["Z_95", "ci_bounds", "rate_ci", "wilson_interval"]
