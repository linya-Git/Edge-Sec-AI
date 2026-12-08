"""L3：概率校准度量（reliability / ECE / Brier）。

为什么需要：A4 已说明 `predict_proba` 不能直接当"已校准置信度"。本模块提供
可复用的校准度量，等真实标注数据到位后直接套；现在先用合成概率验证机制正确。

只做度量，不做校准方法（Platt/Isotonic 等）——那是拿到真实数据后再决定的事。
"""
from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass
class Bin:
    lo: float
    hi: float
    count: int
    avg_confidence: float
    frac_positive: float


def reliability_bins(probs: list[float], labels: list[int], n_bins: int = 10) -> list[Bin]:
    """按预测概率分箱，返回每箱的计数、平均置信度、实际正例率。"""
    if len(probs) != len(labels):
        raise ValueError("probs 与 labels 长度不一致")
    if n_bins < 1:
        raise ValueError("n_bins 必须 >=1")
    buckets: list[list[tuple[float, int]]] = [[] for _ in range(n_bins)]
    for p, y in zip(probs, labels):
        if not (0.0 <= p <= 1.0):
            raise ValueError(f"概率越界：{p}")
        idx = min(int(p * n_bins), n_bins - 1)
        buckets[idx].append((p, int(y)))
    out: list[Bin] = []
    for i, rows in enumerate(buckets):
        lo, hi = i / n_bins, (i + 1) / n_bins
        if rows:
            avg_conf = sum(p for p, _ in rows) / len(rows)
            frac_pos = sum(y for _, y in rows) / len(rows)
        else:
            avg_conf = 0.0
            frac_pos = 0.0
        out.append(Bin(lo=lo, hi=hi, count=len(rows),
                       avg_confidence=avg_conf, frac_positive=frac_pos))
    return out


def expected_calibration_error(probs: list[float], labels: list[int], n_bins: int = 10) -> float:
    """ECE = Σ (n_bin/N) · |平均置信度 − 实际正例率|。"""
    n = len(probs)
    if n == 0:
        return 0.0
    ece = 0.0
    for b in reliability_bins(probs, labels, n_bins):
        if b.count:
            ece += (b.count / n) * abs(b.avg_confidence - b.frac_positive)
    return ece


def brier_score(probs: list[float], labels: list[int]) -> float:
    """Brier = 均方误差 Σ (p − y)² / N；越小越好。"""
    if not probs:
        return 0.0
    if len(probs) != len(labels):
        raise ValueError("probs 与 labels 长度不一致")
    return sum((p - y) ** 2 for p, y in zip(probs, labels)) / len(probs)


def summarize(probs: list[float], labels: list[int], n_bins: int = 10) -> dict:
    return {
        "n": len(probs),
        "ece": expected_calibration_error(probs, labels, n_bins),
        "brier": brier_score(probs, labels),
        "bins": [
            {"lo": b.lo, "hi": b.hi, "count": b.count,
             "avg_confidence": round(b.avg_confidence, 6),
             "frac_positive": round(b.frac_positive, 6)}
            for b in reliability_bins(probs, labels, n_bins)
        ],
    }
