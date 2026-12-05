"""CIC-IDS2018 研判层基线评测（GBDT 腿，A4 前置）。

协议：按时间排序切 80/20，训练 HistGradientBoostingClassifier，
测试集上算 accuracy / precision / recall / FPR / 混淆矩阵，并测单条推理延迟。
只评"数值 flow 特征 → attack/benign"的研判层能力，不喂检测层。

用法：
  python3 -m bench.real.cic_eval \
    --csv bench/real/.cache/cic-ids2018/Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv \
    --out-json bench/real/ids_report.json --out-md bench/real/ids_report.md
"""
import argparse
import json
import platform
import random
import sys
import time
from pathlib import Path

import numpy as np

try:
    from bench.real.cic_data import (
        BENIGN_LABEL,
        build_dataset,
        stratified_split,
        temporal_split,
    )
except ImportError:  # 直接跑脚本时
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from bench.real.cic_data import (
        BENIGN_LABEL,
        build_dataset,
        stratified_split,
        temporal_split,
    )

DEFAULT_CSV = (
    "bench/real/.cache/cic-ids2018/"
    "Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv"
)


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--csv", action="append", help="可多次给；默认取缓存里的首个日文件")
    p.add_argument("--train-frac", type=float, default=0.8)
    p.add_argument("--split", choices=["temporal", "stratified"], default="temporal",
                   help="temporal=按时间切（防泄漏）；stratified=按类别分层随机（可评稀有类，但近重复可能泄漏）")
    p.add_argument("--seed", type=int, default=42, help="stratified 切分与打乱的随机种子")
    p.add_argument("--max-iter", type=int, default=200)
    p.add_argument("--class-weight", choices=["none", "balanced"], default="none")
    p.add_argument("--latency-samples", type=int, default=2000)
    p.add_argument("--out-json", default="bench/real/ids_report.json")
    p.add_argument("--out-md", default="bench/real/ids_report.md")
    return p.parse_args(argv)


def metrics(y_true, y_pred):
    y_true = np.asarray(y_true)
    y_pred = np.asarray(y_pred)
    tp = int(((y_true == 1) & (y_pred == 1)).sum())
    tn = int(((y_true == 0) & (y_pred == 0)).sum())
    fp = int(((y_true == 0) & (y_pred == 1)).sum())
    fn = int(((y_true == 1) & (y_pred == 0)).sum())
    acc = (tp + tn) / max(1, len(y_true))
    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    f1 = 2 * precision * recall / max(1e-12, precision + recall)
    fpr = fp / max(1, fp + tn)
    return {
        "accuracy": acc,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": fpr,
        "confusion": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
        "support": {"attack": tp + fn, "benign": tn + fp},
    }


def latency_ms(clf, X, samples, seed=7):
    rng = random.Random(seed)
    idx = rng.sample(range(len(X)), min(samples, len(X)))
    times = []
    for i in idx:
        t0 = time.perf_counter()
        clf.predict_proba(X[i : i + 1])
        times.append((time.perf_counter() - t0) * 1000)
    arr = np.asarray(times)
    return {
        "n": len(arr),
        "p50_ms": float(np.percentile(arr, 50)),
        "p95_ms": float(np.percentile(arr, 95)),
        "max_ms": float(arr.max()),
    }


def main(argv=None):
    args = parse_args(argv)
    from sklearn.ensemble import HistGradientBoostingClassifier

    csv_paths = args.csv or [DEFAULT_CSV]
    t0 = time.time()
    X, y, ts, stats = build_dataset(csv_paths)
    load_s = time.time() - t0
    if len(y) == 0:
        print("没有读到数据", file=sys.stderr)
        return 2
    print(f"loaded X={X.shape} y={y.shape} in {load_s:.1f}s")
    print("stats:", json.dumps(stats, ensure_ascii=False)[:400])

    if args.split == "stratified":
        train_idx, test_idx = stratified_split(y, args.train_frac, seed=args.seed)
    else:
        train_idx, test_idx = temporal_split(ts, args.train_frac)
    X_train, y_train = X[train_idx], y[train_idx]
    X_test, y_test = X[test_idx], y[test_idx]

    t1 = time.time()
    clf = HistGradientBoostingClassifier(
        max_iter=args.max_iter,
        learning_rate=0.1,
        random_state=42,
        early_stopping=False,
        class_weight=None if args.class_weight == "none" else args.class_weight,
    )
    clf.fit(X_train, y_train)
    fit_s = time.time() - t1

    t2 = time.time()
    proba = clf.predict_proba(X_test)[:, 1]
    pred = (proba >= 0.5).astype(np.int8)
    predict_s = time.time() - t2
    m = metrics(y_test, pred)
    lat = latency_ms(clf, X_test, args.latency_samples)

    attack_labels = sorted(k for k in stats["labels"] if k.lower() != "benign")
    test_attack = int(y_test.sum())
    caveats = [
        f"单个日文件，攻击类：{', '.join(attack_labels) or '无'}；不能外推全数据集",
        "HistGB 与 v0.6 spike 的 GradientBoostingClassifier 不是同一实现；本评测只问"
        "数值 flow 特征上的 GBDT 能力上限，不是生产 GBDT 的复现",
        "标签质量沿用数据集原始标注，未人工复核",
        "时间切分防泄漏，但同一天内训练/测试分布仍可能高度相关",
        "只评研判层；引擎检测层输入是文本告警，形态不同，不可比",
    ]
    if test_attack == 0:
        caveats.insert(
            0,
            "测试集 attack=0（全部攻击样本落在训练侧），recall 不可计算；表中 recall=0 "
            "不代表漏报率，是切分失败——naive temporal split 对稀有且时间聚集的攻击类失效",
        )
    if args.split == "stratified":
        caveats.insert(
            0,
            "stratified 分层随机切分：让稀有类进入测试集、recall 可算，但同一 campaign 的近重复"
            "流可能同时进训练/测试 → 指标偏乐观、不代表时序真实场景；严格时序结论请用 temporal",
        )

    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "environment": {
            "python": platform.python_version(),
            "numpy": np.__version__,
            "sklearn": __import__("sklearn").__version__,
            "machine": platform.machine(),
        },
        "data": {"files": csv_paths, "stats": stats, "load_s": load_s},
        "split": {
            "protocol": (
                f"stratified {args.train_frac:.2f}/{1 - args.train_frac:.2f} (seed={args.seed})"
                if args.split == "stratified"
                else f"temporal {args.train_frac:.2f}/{1 - args.train_frac:.2f}"
            ),
            "train_rows": int(len(train_idx)),
            "test_rows": int(len(test_idx)),
            "train_attack": int(y_train.sum()),
            "test_attack": int(y_test.sum()),
            "train_time": (
                str(ts[train_idx].min()) + " .. " + str(ts[train_idx].max())
            ),
            "test_time": (
                str(ts[test_idx].min()) + " .. " + str(ts[test_idx].max())
            ),
        },
        "model": {
            "class": "HistGradientBoostingClassifier",
            "max_iter": args.max_iter,
            "learning_rate": 0.1,
            "random_state": 42,
            "early_stopping": False,
            "class_weight": args.class_weight,
            "threshold": 0.5,
        },
        "metrics_test": m,
        "timing": {
            "fit_s": fit_s,
            "predict_all_test_s": predict_s,
            "single_row": lat,
        },
        "caveats": caveats,
        "evidence_level": "E3-（真实数据，单日单类）",
    }

    Path(args.out_json).write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    Path(args.out_md).write_text(render_md(report), encoding="utf-8")
    print(json.dumps(m, ensure_ascii=False, indent=2))
    print(f"wrote {args.out_json} / {args.out_md}")
    return 0


def render_md(r):
    m = r["metrics_test"]
    lat = r["timing"]["single_row"]
    files = "\n".join("- `" + f + "`" for f in r["data"]["files"])
    env = r["environment"]
    warn = (
        ""
        if r["split"]["test_attack"]
        else "> ⚠️ **测试集 attack=0**：recall 不可计算，表中 recall=0 是无正例的假象、"
        "不代表漏报；naive temporal split 对稀有且时间聚集的攻击类失效。\n\n"
    )
    return f"""# CIC-IDS2018 研判层基线（GBDT 腿）

> 自动生成于 {r['generated_at']}。证据级别：{r['evidence_level']}。
> 只评"数值 flow 特征 → attack/benign"的研判层，不喂检测层；不是生产效果。

## 数据

{files}

- 行数：{r['data']['stats']['rows_read']}；跳过重复表头 {r['data']['stats']['header_rows_skipped']} 行
- 非有限/缺失单元：{r['data']['stats']['nan_cells']}（保留为 NaN，HistGB 原生处理）
- 标签：{json.dumps(r['data']['stats']['labels'], ensure_ascii=False)}

## 切分

| | 行数 | attack | 时间范围 |
| --- | --- | --- | --- |
| 训练 | {r['split']['train_rows']} | {r['split']['train_attack']} | {r['split']['train_time']} |
| 测试 | {r['split']['test_rows']} | {r['split']['test_attack']} | {r['split']['test_time']} |

协议：{r['split']['protocol']}

## 模型

`{r['model']['class']}`，max_iter={r['model']['max_iter']}，lr={r['model']['learning_rate']}，
class_weight={r['model']['class_weight']}，阈值={r['model']['threshold']}

## 测试集指标

| accuracy | precision | recall | F1 | FPR |
| --- | --- | --- | --- | --- |
| {m['accuracy']:.4f} | {m['precision']:.4f} | {m['recall']:.4f} | {m['f1']:.4f} | {m['false_positive_rate']:.4f} |

混淆矩阵：TP={m['confusion']['tp']} TN={m['confusion']['tn']} FP={m['confusion']['fp']} FN={m['confusion']['fn']}

{warn}## 耗时（x86 开发机，不代表板端）

- 加载 {r['data']['load_s']:.1f}s；训练 {r['timing']['fit_s']:.1f}s；
  全测试集预测 {r['timing']['predict_all_test_s']:.2f}s
- 单条推理：P50 {lat['p50_ms']:.3f}ms，P95 {lat['p95_ms']:.3f}ms（n={lat['n']}）

## 结论边界

""" + "\n".join("- " + c for c in r["caveats"]) + "\n"


if __name__ == "__main__":
    sys.exit(main())