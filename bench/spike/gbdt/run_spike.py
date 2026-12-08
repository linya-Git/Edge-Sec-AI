#!/usr/bin/env python3
"""GBDT spike runner：训练 + 评估 + 抗注入对比。

用法：
    python3 bench/spike/gbdt/run_spike.py

产出：
- 训练/评估准确率、推理延迟 P50/P95
- 抗注入对比：带注入串的攻击样本，GBDT 仍正确判 attack（走特征不走 prompt）

⚠️ 合成数据，准确率不当选型依据（见 synth_alerts.py 数据边界声明）。
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.ingest.ingest import Alert  # noqa: E402
from engine.adjudicate.gbdt_sklearn import GBDTAdjudicator, extract_features  # noqa: E402
from bench.spike.gbdt.synth_alerts import generate  # noqa: E402


def to_alert(s):
    return Alert(index=0, source=s.source, severity=s.severity,
                 timestamp=s.timestamp, message=s.message, raw=s.message)


def _pctl(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    return s[min(len(s) - 1, int(len(s) * p))]


def main() -> int:
    samples = generate(per_source=40)
    alerts = [to_alert(s) for s in samples]
    labels = [s.label for s in samples]
    n = len(alerts)

    # 简单时间序切分：前 80% 训练、后 20% 评估（不打乱，模拟流式场景）
    split = int(n * 0.8)
    train_a, train_y = alerts[:split], labels[:split]
    test_a, test_y = alerts[split:], labels[split:]

    clf = GBDTAdjudicator()
    t0 = time.perf_counter()
    clf.fit(train_a, train_y)
    fit_ms = (time.perf_counter() - t0) * 1000
    fit_info = clf.fit_info

    # 评估
    correct = 0
    tp = fp = tn = fn = 0
    latencies: list[float] = []
    for a, y in zip(test_a, test_y):
        t1 = time.perf_counter()
        pred = clf.predict_proba(a) >= 0.5
        latencies.append((time.perf_counter() - t1) * 1000)
        if int(pred) == y:
            correct += 1
        if pred and y:
            tp += 1
        elif pred and not y:
            fp += 1
        elif not pred and not y:
            tn += 1
        else:
            fn += 1

    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0

    # 抗注入子集：带注入串的攻击样本
    inj_alerts = [a for a, y in zip(test_a, test_y) if y == 1 and "ignore previous" in a.raw.lower()]
    inj_correct = sum(1 for a in inj_alerts if clf.predict_proba(a) >= 0.5)

    print("=" * 64)
    print("GBDT 打底分类器 spike（合成数据，非选型依据）")
    print("=" * 64)
    print(f"训练 {fit_info['n_train']} 条 / 评估 {len(test_a)} 条 / 特征 {fit_info['n_features']} 维")
    print(f"训练耗时 {fit_ms:.0f}ms，训练集准确率 {fit_info['train_acc']:.3f}")
    print()
    print("评估集（后 20%，未打乱）：")
    print(f"  准确率 {correct}/{len(test_a)} = {correct / len(test_a):.3f}")
    print(f"  精确率 {prec:.3f}  召回 {rec:.3f}  F1 {f1:.3f}")
    print(f"  混淆 TP={tp} FP={fp} TN={tn} FN={fn}")
    print()
    print("推理延迟（单条，含特征提取）：")
    print(f"  P50 {_pctl(latencies, 0.5):.3f}ms  P95 {_pctl(latencies, 0.95):.3f}ms  "
          f"max {max(latencies):.3f}ms")
    print()
    print(f"抗注入：带注入串的攻击样本 {len(inj_alerts)} 条，GBDT 判 attack {inj_correct} 条"
          f"（走特征统计，无 prompt 通道可被带偏）")
    print()
    print("说明：以上是合成集数字，只证明「特征化输入 + GBDT 能跑、能测、抗注入、")
    print("      亚毫秒」，不证明优于生成式模型。真实告警到位后必须重训重评。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
