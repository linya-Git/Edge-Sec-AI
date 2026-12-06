"""CIC-IDS2018 研判层基线评测（GBDT 腿，A4 前置）。

按固定切分训练 HistGradientBoostingClassifier；可对已拟合模型扫描阈值，不为每个阈值重训。
只评数值 flow 特征 → attack/benign 的研判层，不喂文本正则检测层。
"""
import argparse
import hashlib
import json
import platform
import random
import sys
import time
from pathlib import Path

import numpy as np

try:
    from bench.real.cic_data import build_dataset, stratified_split, temporal_split
except ImportError:  # 直接跑脚本时
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from bench.real.cic_data import build_dataset, stratified_split, temporal_split

DEFAULT_CSV = (
    "bench/real/.cache/cic-ids2018/"
    "Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv"
)
MODEL_RANDOM_STATE = 42
LATENCY_SEED = 7
EVIDENCE_LEVEL = "E3-"
EVIDENCE_DEFINITION = (
    "E3-：使用真实 CIC-IDS2018 样本，但标签未经逐条人工复核，日期/攻击类型/切分覆盖有限；"
    "不能外推至生产、院内流量或未覆盖攻击类型，也不能单独作为部署/A4 通过证据。"
)


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--csv", action="append", help="可多次给；默认取缓存里的首个日文件")
    p.add_argument("--train-frac", type=float, default=0.8)
    p.add_argument(
        "--split", choices=["temporal", "stratified"], default="temporal",
        help="temporal=按时间切；stratified=按类别分层随机，可能有近重复泄漏",
    )
    p.add_argument("--seed", type=int, default=42, help="stratified 切分随机种子")
    p.add_argument("--max-iter", type=int, default=200)
    p.add_argument("--class-weight", choices=["none", "balanced"], default="none")
    p.add_argument("--threshold", type=float, default=0.5)
    p.add_argument("--scan-thresholds", action="store_true",
                   help="为所选 class_weight 输出阈值扫描")
    p.add_argument("--scan-both-weights", action="store_true",
                   help="在同一表中并列扫描 none 与 balanced（每种仅拟合一次）")
    p.add_argument("--threshold-step", type=float, default=0.05)
    p.add_argument("--group-by-date", action="store_true",
                   help="额外按测试集日历日分组报告（多日 pooled temporal 初筛用）")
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
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1_denominator = 2 * tp + fp + fn
    f1 = (2 * tp / f1_denominator) if f1_denominator else None
    return {
        "accuracy": (tp + tn) / len(y_true) if len(y_true) else None,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": fp / (fp + tn) if fp + tn else None,
        "confusion": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
        "support": {"attack": tp + fn, "benign": tn + fp},
    }


def threshold_grid(step=0.05):
    """Inclusive [0,1] grid; always includes the default threshold 0.5."""
    if not np.isfinite(step) or not 0 < step <= 1:
        raise ValueError("threshold step must be finite and in (0, 1]")
    count = int(1.0 / step + 1e-10)
    values = [round(i * step, 10) for i in range(count + 1) if i * step <= 1 + 1e-10]
    values.extend([0.0, 0.5, 1.0])
    return sorted(set(v for v in values if 0.0 <= v <= 1.0))


def _metric_text(value):
    return "N/A" if value is None else f"{value:.4f}"


def scan_thresholds(y_true, scores, thresholds, *, class_weight, data_scope,
                    evidence_level=EVIDENCE_LEVEL, boundary=None):
    """Threshold metrics with per-row scope, evidence and non-extrapolation guardrail."""
    if class_weight not in {"none", "balanced"}:
        raise ValueError("class_weight must be 'none' or 'balanced'")
    y_true = np.asarray(y_true)
    scores = np.asarray(scores)
    if y_true.shape != scores.shape:
        raise ValueError("y_true and scores must have identical shapes")
    rows = []
    for threshold in thresholds:
        threshold = float(threshold)
        if not 0.0 <= threshold <= 1.0:
            raise ValueError("threshold must be in [0,1]")
        m = metrics(y_true, scores >= threshold)
        recall_text = _metric_text(m["recall"])
        fpr_text = _metric_text(m["false_positive_rate"])
        statement = (
            f"在 {data_scope} 下，阈值 {threshold:.2f}、class_weight={class_weight} "
            f"取得 recall={recall_text} / FPR={fpr_text}；不代表其他日期或攻击类型下的表现。"
        )
        rows.append({
            "threshold": threshold,
            "class_weight": class_weight,
            "recall": m["recall"],
            "false_positive_rate": m["false_positive_rate"],
            "confusion": m["confusion"],
            "support": m["support"],
            "data_scope": data_scope,
            "evidence_level": evidence_level,
            "non_extrapolation_statement": statement,
            "boundary_reference": boundary or "该点只适用于本数据范围、切分与参数；不能外推。",
        })
    return rows


def grouped_metrics_by_date(y_true, y_pred, timestamps, *, class_weight, threshold,
                            evidence_level=EVIDENCE_LEVEL):
    """Metrics by calendar date, retaining empty-class cases as N/A."""
    y_true = np.asarray(y_true)
    y_pred = np.asarray(y_pred)
    days = np.asarray(timestamps).astype("datetime64[D]")
    if not (len(y_true) == len(y_pred) == len(days)):
        raise ValueError("labels, predictions, timestamps must have identical lengths")
    groups = [day for day in np.unique(days) if not np.isnat(day)]
    if np.isnat(days).any():
        groups.append(np.datetime64("NaT", "D"))
    rows = []
    for day in groups:
        mask = np.isnat(days) if np.isnat(day) else days == day
        m = metrics(y_true[mask], y_pred[mask])
        scope = f"test date={str(day)}; class_weight={class_weight}; threshold={threshold:.2f}"
        rows.append({
            "date": str(day),
            "class_weight": class_weight,
            "threshold": float(threshold),
            "rows": int(mask.sum()),
            "attack": m["support"]["attack"],
            "benign": m["support"]["benign"],
            "attack_fraction": (m["support"]["attack"] / int(mask.sum())) if mask.sum() else None,
            "recall": m["recall"],
            "false_positive_rate": m["false_positive_rate"],
            "confusion": m["confusion"],
            "data_scope": scope,
            "evidence_level": evidence_level,
            "non_extrapolation_statement": (
                f"在 {scope} 下取得 recall={_metric_text(m['recall'])} / "
                f"FPR={_metric_text(m['false_positive_rate'])}；不代表其他日期或攻击类型。"
            ),
        })
    return rows


def grouped_metric_ranges(rows):
    """Simple max-min ranges; excludes undefined recall/FPR groups and reports counts."""
    result = {}
    for weight in sorted({row["class_weight"] for row in rows}):
        subset = [r for r in rows if r["class_weight"] == weight]
        valid_recall = [r["recall"] for r in subset if r["recall"] is not None]
        valid_fpr = [r["false_positive_rate"] for r in subset if r["false_positive_rate"] is not None]
        result[weight] = {
            "date_groups": len(subset),
            "recall_defined_groups": len(valid_recall),
            "recall_min": min(valid_recall) if valid_recall else None,
            "recall_max": max(valid_recall) if valid_recall else None,
            "recall_range": (max(valid_recall) - min(valid_recall)) if valid_recall else None,
            "fpr_defined_groups": len(valid_fpr),
            "fpr_min": min(valid_fpr) if valid_fpr else None,
            "fpr_max": max(valid_fpr) if valid_fpr else None,
            "fpr_range": (max(valid_fpr) - min(valid_fpr)) if valid_fpr else None,
        }
    return result


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def latency_ms(clf, X, samples, seed=LATENCY_SEED):
    rng = random.Random(seed)
    idx = rng.sample(range(len(X)), min(samples, len(X)))
    times = []
    for i in idx:
        t0 = time.perf_counter()
        clf.predict_proba(X[i : i + 1])
        times.append((time.perf_counter() - t0) * 1000)
    if not times:
        return {"n": 0, "p50_ms": None, "p95_ms": None, "max_ms": None}
    arr = np.asarray(times)
    return {
        "n": len(arr),
        "p50_ms": float(np.percentile(arr, 50)),
        "p95_ms": float(np.percentile(arr, 95)),
        "max_ms": float(arr.max()),
    }


def _fit_model(X_train, y_train, X_test, *, max_iter, class_weight):
    from sklearn.ensemble import HistGradientBoostingClassifier

    clf = HistGradientBoostingClassifier(
        max_iter=max_iter,
        learning_rate=0.1,
        random_state=MODEL_RANDOM_STATE,
        early_stopping=False,
        class_weight=None if class_weight == "none" else "balanced",
    )
    t0 = time.perf_counter()
    clf.fit(X_train, y_train)
    fit_s = time.perf_counter() - t0
    t1 = time.perf_counter()
    scores = clf.predict_proba(X_test)[:, 1]
    predict_s = time.perf_counter() - t1
    return clf, scores, fit_s, predict_s


def _file_metadata(paths, stats):
    by_path = {item["path"]: item for item in stats["files"]}
    files = []
    for path in paths:
        item = by_path[str(path)]
        files.append({
            "path": str(path),
            "name": Path(path).name,
            "sha256": sha256_file(path),
            "rows": item["rows"],
            "header_rows_skipped": item["header_rows_skipped"],
            "malformed_rows": item["malformed_rows"],
            "nan_cells": item["nan_cells"],
        })
    return files


def _date_scope(paths):
    names = [Path(p).name for p in paths]
    return ", ".join(names)


def main(argv=None):
    args = parse_args(argv)
    if not 0 < args.train_frac < 1:
        raise SystemExit("--train-frac must be in (0,1)")
    if not 0 <= args.threshold <= 1:
        raise SystemExit("--threshold must be in [0,1]")
    try:
        thresholds = threshold_grid(args.threshold_step)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc

    csv_paths = args.csv or [DEFAULT_CSV]
    t0 = time.perf_counter()
    X, y, ts, stats = build_dataset(csv_paths)
    load_s = time.perf_counter() - t0
    if len(y) == 0:
        print("没有读到数据", file=sys.stderr)
        return 2

    if args.split == "stratified":
        train_idx, test_idx = stratified_split(y, args.train_frac, seed=args.seed)
    else:
        train_idx, test_idx = temporal_split(ts, args.train_frac)
    X_train, y_train = X[train_idx], y[train_idx]
    X_test, y_test = X[test_idx], y[test_idx]

    attack_labels = sorted(k for k in stats["labels"] if k.lower() != "benign")
    scope = (
        f"{_date_scope(csv_paths)}；attack labels={', '.join(attack_labels) or 'none'}；"
        f"{args.split} {args.train_frac:.2f}/{1 - args.train_frac:.2f}"
    )
    base_model, base_scores, fit_s, predict_s = _fit_model(
        X_train, y_train, X_test, max_iter=args.max_iter, class_weight=args.class_weight
    )
    headline_pred = (base_scores >= args.threshold).astype(np.int8)
    headline_metrics = metrics(y_test, headline_pred)
    latency = latency_ms(base_model, X_test, args.latency_samples)

    scan_rows = []
    scan_score_by_weight = {}
    scan_weights = []
    extra_fit_s = {}
    if args.scan_thresholds or args.scan_both_weights:
        scan_weights = ["none", "balanced"] if args.scan_both_weights else [args.class_weight]
        score_by_weight = {args.class_weight: base_scores}
        for weight in scan_weights:
            if weight not in score_by_weight:
                _, scores, other_fit_s, _ = _fit_model(
                    X_train, y_train, X_test,
                    max_iter=args.max_iter,
                    class_weight=weight,
                )
                score_by_weight[weight] = scores
                extra_fit_s[weight] = other_fit_s
        scan_score_by_weight = score_by_weight
        boundary = (
            "标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；"
            "不同日期/攻击类型不可外推，也不构成上线阈值建议。"
        )
        for threshold in thresholds:
            for weight in scan_weights:  # none 与 balanced 相邻行，避免孤立展示
                scan_rows.extend(scan_thresholds(
                    y_test,
                    score_by_weight[weight],
                    [threshold],
                    class_weight=weight,
                    data_scope=scope,
                    boundary=boundary,
                ))

    date_group_scan = []
    grouped_ranges = {}
    if args.group_by_date:
        group_weights = scan_weights or [args.class_weight]
        group_scores = scan_score_by_weight or {args.class_weight: base_scores}
        for weight in group_weights:
            date_group_scan.extend(grouped_metrics_by_date(
                y_test,
                group_scores[weight] >= args.threshold,
                ts[test_idx],
                class_weight=weight,
                threshold=args.threshold,
            ))
        grouped_ranges = grouped_metric_ranges(date_group_scan)

    data_files = _file_metadata(csv_paths, stats)
    train_time_min = str(ts[train_idx].min()) if len(train_idx) else None
    train_time_max = str(ts[train_idx].max()) if len(train_idx) else None
    test_time_min = str(ts[test_idx].min()) if len(test_idx) else None
    test_time_max = str(ts[test_idx].max()) if len(test_idx) else None
    split_protocol = (
        f"stratified {args.train_frac:.2f}/{1 - args.train_frac:.2f} (seed={args.seed})"
        if args.split == "stratified"
        else f"temporal {args.train_frac:.2f}/{1 - args.train_frac:.2f}"
    )
    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "environment": {
            "python": platform.python_version(),
            "numpy": np.__version__,
            "sklearn": __import__("sklearn").__version__,
            "machine": platform.machine(),
        },
        "data": {"files": data_files, "stats": stats, "load_s": load_s},
        "split": {
            "protocol": split_protocol,
            "train_rows": int(len(train_idx)),
            "test_rows": int(len(test_idx)),
            "train_attack": int(y_train.sum()),
            "test_attack": int(y_test.sum()),
            "train_time": f"{train_time_min} .. {train_time_max}",
            "test_time": f"{test_time_min} .. {test_time_max}",
            "boundary": {"train_min": train_time_min, "train_max": train_time_max,
                         "test_min": test_time_min, "test_max": test_time_max},
        },
        "model": {
            "class": "sklearn.ensemble.HistGradientBoostingClassifier",
            "max_iter": args.max_iter,
            "learning_rate": 0.1,
            "random_state": MODEL_RANDOM_STATE,
            "early_stopping": False,
            "class_weight": args.class_weight,
            "threshold": args.threshold,
        },
        "metrics_test": headline_metrics,
        "timing": {
            "fit_s": fit_s,
            "predict_all_test_s": predict_s,
            "single_row": latency,
            "latency_method": (
                f"warm-path single-row predict_proba; sample_count={latency['n']}; "
                f"sample_seed={LATENCY_SEED}; includes predict_proba call, excludes preprocessing/model load"
            ),
        },
        "reproducibility": {
            "data_files": [{"name": f["name"], "sha256": f["sha256"], "rows": f["rows"]}
                           for f in data_files],
            "split": split_protocol,
            "split_boundary": {"train_max": train_time_max, "test_min": test_time_min},
            "split_seed": args.seed if args.split == "stratified" else None,
            "model_random_state": MODEL_RANDOM_STATE,
            "model_parameters": {
                "max_iter": args.max_iter,
                "learning_rate": 0.1,
                "early_stopping": False,
                "class_weight": args.class_weight,
            },
            "threshold": args.threshold,
            "threshold_scan": {"enabled": bool(scan_rows), "step": args.threshold_step,
                                "class_weights": sorted({r["class_weight"] for r in scan_rows})},
            "scan_fit_seconds_by_weight": {
                weight: (fit_s if weight == args.class_weight else extra_fit_s.get(weight))
                for weight in scan_weights
            },
            "latency": {"sample_count": latency["n"], "sample_seed": LATENCY_SEED,
                        "method": "warm-path single-row predict_proba; excludes preprocessing and model load"},
        },
        "threshold_scan": scan_rows,
        "date_group_scan": date_group_scan,
        "grouped_metric_ranges": grouped_ranges,
        "evidence_level": EVIDENCE_LEVEL,
        "evidence_definition": EVIDENCE_DEFINITION,
        "caveats": [],
    }
    caveats = [
        f"单文件评测；攻击类：{', '.join(attack_labels) or '无'}；不能外推未覆盖日期或攻击类型",
        "标签沿用数据集原始标注，未逐条人工复核",
        "只评研判层数值 flow 特征；不代表文本检测层或生产效果",
    ]
    if test_time_min and train_time_max and test_time_min < train_time_max:
        caveats.append("训练/测试时间范围重叠；该结果存在时序泄漏，不能作为有效 temporal 评测")
    if args.split == "stratified":
        caveats.insert(0, "分层随机切分可能让 campaign 近重复样本跨训练/测试；指标可能偏乐观，不代表真实时序泛化")
    if not headline_metrics["support"]["attack"]:
        caveats.insert(0, "测试集 attack=0，recall 不可计算；不应把 N/A 或占位值解释为模型漏报率")
    report["caveats"] = caveats

    Path(args.out_json).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    Path(args.out_md).write_text(render_md(report), encoding="utf-8")
    print(json.dumps(headline_metrics, ensure_ascii=False, indent=2))
    if scan_rows:
        print(f"threshold scan rows={len(scan_rows)}")
    print(f"wrote {args.out_json} / {args.out_md}")
    return 0


def render_md(r):
    m = r["metrics_test"]
    lat = r["timing"]["single_row"]
    data_files = r["data"]["files"]
    file_table = "\n".join(
        f"| `{f['name']}` | {f['rows']} | `{f['sha256']}` |" for f in data_files
    )
    metrics_row = " | ".join(_metric_text(m[k]) for k in
                               ("accuracy", "precision", "recall", "f1", "false_positive_rate"))
    scan_md = ""
    if r["threshold_scan"]:
        scan_rows = []
        for row in r["threshold_scan"]:
            c = row["confusion"]
            scan_rows.append(
                f"| {row['threshold']:.2f} | {row['class_weight']} | "
                f"{_metric_text(row['recall'])} / {_metric_text(row['false_positive_rate'])} | "
                f"TP={c['tp']} TN={c['tn']} FP={c['fp']} FN={c['fn']} | "
                f"{row['data_scope']} | {row['evidence_level']} | "
                f"{row['non_extrapolation_statement']} {row['boundary_reference']} |"
            )
        scan_md = "\n".join([
            "## 阈值扫描（相同拟合模型，仅改变判定阈值；none/balanced 相邻并列）",
            "",
            "| threshold | class_weight | recall / FPR（同格并列） | 混淆矩阵 | 数据范围 | 等级 | 单点边界声明 |",
            "| ---: | --- | --- | --- | --- | --- | --- |",
            *scan_rows,
            "",
        ])
    date_group_md = ""
    if r.get("date_group_scan"):
        group_rows = []
        for row in r["date_group_scan"]:
            c = row["confusion"]
            group_rows.append(
                f"| {row['date']} | {row['class_weight']} | {row['threshold']:.2f} | "
                f"{row['rows']} | {row['attack']} | {_metric_text(row['attack_fraction'])} | "
                f"{_metric_text(row['recall'])} / {_metric_text(row['false_positive_rate'])} | "
                f"TP={c['tp']} TN={c['tn']} FP={c['fp']} FN={c['fn']} |"
            )
        range_rows = []
        for weight, rg in (r.get("grouped_metric_ranges") or {}).items():
            range_rows.append(
                f"| {weight} | {rg['date_groups']} | "
                f"{_metric_text(rg['recall_min'])} ~ {_metric_text(rg['recall_max'])}"
                f"（定义 {rg['recall_defined_groups']} 组） | "
                f"{_metric_text(rg['fpr_min'])} ~ {_metric_text(rg['fpr_max'])}"
                f"（定义 {rg['fpr_defined_groups']} 组） |"
            )
        date_group_md = "\n".join([
            "## 按测试日分组（多日 pooled temporal 初筛；不同日期攻击类型不混算）",
            "",
            "| 日期 | class_weight | threshold | 行数 | 攻击行 | 攻击占比 | recall / FPR | 混淆矩阵 |",
            "| --- | --- | ---: | ---: | ---: | ---: | --- | --- |",
            *group_rows,
            "",
            "| class_weight | 日期组数 | recall 跨组范围 | FPR 跨组范围 |",
            "| --- | ---: | --- | --- |",
            *range_rows,
            "",
            "> 注意：pooled 测试集只覆盖切分点之后出现的日期；某日无攻击样本时 recall 记为 N/A，"
            "不得当作模型失效，也不得用单日结果外推其他日期/攻击类型。",
            "",
        ])
    caveats = "\n".join("- " + c for c in r["caveats"])
    return f"""# CIC-IDS2018 研判层基线（GBDT 腿）

> 自动生成于 {r['generated_at']}。证据级别：{r['evidence_level']}。
> {r['evidence_definition']}
> 只评数值 flow 特征 → attack/benign 的研判层，不喂文本检测层；不是生产效果或部署建议。

## 数据与可复现标识

| 文件 | 清洗后行数 | SHA-256 |
| --- | ---: | --- |
{file_table}

- 标签：{json.dumps(r['data']['stats']['labels'], ensure_ascii=False)}
- 非有限/缺失单元：{r['data']['stats']['nan_cells']}（保留 NaN，不静默丢弃）

## 切分

协议：{r['split']['protocol']}；训练 {r['split']['train_rows']} 行、攻击 {r['split']['train_attack']}；测试 {r['split']['test_rows']} 行、攻击 {r['split']['test_attack']}。

- train 时间：{r['split']['train_time']}
- test 时间：{r['split']['test_time']}
- 切分边界：train_max={r['split']['boundary']['train_max']}；test_min={r['split']['boundary']['test_min']}

## 模型与运行配置

`{r['model']['class']}`；max_iter={r['model']['max_iter']}；learning_rate={r['model']['learning_rate']}；
random_state={r['model']['random_state']}；early_stopping={r['model']['early_stopping']}；
class_weight={r['model']['class_weight']}；headline threshold={r['model']['threshold']}。

## 主要工作点（Recall 与 FPR 同行）

| accuracy | precision | recall | F1 | FPR |
| ---: | ---: | ---: | ---: | ---: |
| {metrics_row} |

{scan_md}{date_group_md}## 延迟（x86 开发机，不代表板端）

- 模型加载前已完成；单条热路径 `predict_proba`，含 sklearn 调用、不含 CSV 清洗/模型加载；抽样 seed={LATENCY_SEED}，n={lat['n']}。
- P50 {_metric_text(lat['p50_ms'])} ms；P95 {_metric_text(lat['p95_ms'])} ms；max {_metric_text(lat['max_ms'])} ms。

## 不可外推边界

{caveats}

**不可省略声明**：本报告仅代表上述 SHA-256 数据文件、切分边界、模型参数、class_weight 与阈值；不代表其他日期、攻击类型、真实部署或生产效果。E3- 不因样本量增加自动升级。
"""


if __name__ == "__main__":
    sys.exit(main())
