"""Security-Gym 真实数据评估：规则层 + GBDT（含概率校准），只读、可复跑。

完成 V1.1 缺的那组真实数字：
1. 规则层：在同一时间片上的召回（按来源）与误报率；
2. GBDT：text / eBPF 结构化 / hybrid 三种特征、留一小时交叉验证下的
   Recall/FPR；校准前/后 ECE 与 T；
3. 分数带：低段抑制、高段自动、中段升级的占比与高段精确率；
4. 特征抽取见 `bench/real/gym_features.py`（剥内嵌时间戳、不用 pid/小时）；
5. 窗口判定门槛（条数/占比）在验证折上选，测试折原样应用。

口径与免责：
- 数据为 Security-Gym v4 `exp_7d_brute_v4`（Apache-2.0），标签由编排器按
  时间窗 + 源 IP 匹配生成，**不是人工逐条复核**，因此结论按 E3- 表述。
- 攻击全部为 brute_force，主要落在 ebpf_file 事件上；规则层面向日志文本，
  对 eBPF 事件基本无效，这是设计边界不是缺陷，报告里分开列。
- 评估时把 severity 统一（恶意事件的 severity 由标注器赋值，直接使用会泄漏标签）。
- 只读数据库（mode=ro），不写回；切分按小时分组（留一小时交叉验证），
  id 顺序在拼接数据里不等于时间顺序，不用于切分。

用法：
    python3 -m bench.real.gym_eval bench/real/.cache/exp_7d_brute_v4.db \
        --out-md bench/real/security-gym-report.md \
        --out-json bench/real/security-gym-report.json
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import time
from pathlib import Path

from engine.ingest.ingest import Alert

SEVERITY_UNIFIED = "medium"  # 见模块说明：不用标注器给的 severity，防止标签泄漏


def attack_hours(db_path) -> list[str]:
    """取出含恶意事件的小时（ISO 前 13 字符），用于定义时间片。"""
    con = sqlite3.connect(f"file:{Path(db_path).resolve()}?mode=ro", uri=True)
    try:
        rows = con.execute(
            "SELECT DISTINCT substr(timestamp,1,13) FROM events"
            " WHERE is_malicious=1 ORDER BY 1"
        ).fetchall()
    finally:
        con.close()
    return [r[0] for r in rows]


def load_slice(db_path, hours: list[str]) -> list[dict]:
    """按小时取全部事件，保持 id 顺序（时间序）。"""
    if not hours:
        raise ValueError("hours 为空")
    con = sqlite3.connect(f"file:{Path(db_path).resolve()}?mode=ro", uri=True)
    try:
        marks = ",".join("?" for _ in hours)
        rows = con.execute(
            f"SELECT id, timestamp, source, raw_line, is_malicious, attack_type"
            f" FROM events WHERE substr(timestamp,1,13) IN ({marks}) ORDER BY id",
            hours,
        ).fetchall()
    finally:
        con.close()
    return [
        {
            "id": r[0], "timestamp": r[1], "source": r[2], "raw_line": r[3],
            "label": int(r[4] or 0), "attack_type": r[5],
        }
        for r in rows
    ]


def hour_folds(rows: list[dict]) -> list[dict]:
    """留一小时交叉验证：每折测试一个整小时，验证折用下一个小时，其余训练。

    为什么要按小时：Security-Gym 的事件由多个源拼接，id 顺序不等于时间顺序；
    按 id 切分会把同一小时的恶意集中到某一段（实测 51%/99%/98%）。
    为什么留一小时：各攻击小时是独立的 campaign 时段，留整小时能测跨 campaign
    泛化，也避免“挑哪个小时做测试”的人为选择；`2013-01-04T23` 只有 6178 条
    事件、恶意率 70%，作为一折会明显偏离，正好由折间波动暴露出来。
    """
    hours = sorted({r["timestamp"][:13] for r in rows})
    if len(hours) < 3:
        raise ValueError("至少需要 3 个不同小时才能做留一小时交叉验证")
    key = lambda r: r["timestamp"][:13]
    folds = []
    for i, test_h in enumerate(hours):
        val_h = hours[(i + 1) % len(hours)]
        test = [r for r in rows if key(r) == test_h]
        val = [r for r in rows if key(r) == val_h]
        train = [r for r in rows if key(r) not in (test_h, val_h)]
        if not train or not val or not test:
            raise ValueError(f"折 {test_h} 切分后存在空集合")
        folds.append({"test_hour": test_h, "val_hour": val_h,
                      "train": train, "val": val, "test": test})
    return folds


WINDOW_GRID = (
    (1, 0.00), (3, 0.00), (5, 0.00), (10, 0.00),
    (1, 0.02), (1, 0.05), (1, 0.10), (1, 0.20),
    (3, 0.02), (3, 0.05), (3, 0.10), (5, 0.05), (10, 0.05),
)


def _window_buckets(rows: list[dict], flags: list[bool], minutes: int) -> dict[str, dict]:
    from datetime import datetime

    buckets: dict[str, dict] = {}
    for row, hit in zip(rows, flags):
        # Python 3.10 的 fromisoformat 不认尾部 Z（3.11 才支持），先换成 +00:00
        ts = row["timestamp"]
        if ts.endswith("Z"):
            ts = ts[:-1] + "+00:00"
        epoch = int(datetime.fromisoformat(ts).timestamp())
        key = str(epoch - epoch % (minutes * 60))
        b = buckets.setdefault(key, {"malicious": False, "hits": 0, "n": 0})
        b["n"] += 1
        if row["label"]:
            b["malicious"] = True
        if hit:
            b["hits"] += 1
    return buckets


def window_metrics(rows: list[dict], flags: list[bool], *, minutes: int = 5,
                   min_hits: int = 1, min_share: float = 0.0) -> dict:
    """按时间窗口聚合评估：命中条数 ≥ min_hits 且占比 ≥ min_share 才算窗口告警。

    事件级标签由编排器的时间窗匹配生成，事件级“这一条是不是攻击”本身不可判定；
    对运维有意义的是“这 5 分钟要不要看”。单窗数千条事件时，“任一条命中”几乎
    必亮，所以同时给条数门槛与占比门槛（占比按窗口事件数归一，跨场景更稳）。
    """
    if len(rows) != len(flags):
        raise ValueError("rows 与 flags 必须等长")
    if minutes <= 0 or min_hits <= 0:
        raise ValueError("minutes 与 min_hits 必须为正")
    if not 0.0 <= min_share < 1.0:
        raise ValueError("min_share 必须在 [0,1)")

    buckets = _window_buckets(rows, flags, minutes)
    mal_windows = [b for b in buckets.values() if b["malicious"]]
    benign_windows = [b for b in buckets.values() if not b["malicious"]]

    def alerted(b: dict) -> bool:
        return b["hits"] >= min_hits and b["hits"] / b["n"] >= min_share

    hit_mal = sum(1 for b in mal_windows if alerted(b))
    hit_benign = sum(1 for b in benign_windows if alerted(b))
    return {
        "minutes": minutes,
        "min_hits": min_hits,
        "min_share": min_share,
        "windows": len(buckets),
        "malicious_windows": len(mal_windows),
        "benign_windows": len(benign_windows),
        "recall": hit_mal / len(mal_windows) if mal_windows else None,
        "false_positive_rate": hit_benign / len(benign_windows) if benign_windows else None,
        "alerted_benign_windows": hit_benign,
    }


def select_window_rule(rows: list[dict], flags: list[bool], *, minutes: int = 5,
                       target_fpr: float = 0.10,
                       grid: tuple[tuple[int, float], ...] = WINDOW_GRID) -> dict:
    """在验证折上挑窗口判定门槛：窗口误报 ≤ target_fpr 前提下取最高召回。

    只应在验证折上调用；选定后原样套到测试折。若整个网格都达不到误报目标，
    退化为“误报最低，其次召回最高”。
    """
    if not 0.0 <= target_fpr <= 1.0:
        raise ValueError("target_fpr 必须在 [0,1]")
    scored = []
    for min_hits, min_share in grid:
        m = window_metrics(rows, flags, minutes=minutes,
                           min_hits=min_hits, min_share=min_share)
        rec = m["recall"] or 0.0
        fpr = m["false_positive_rate"] or 0.0
        scored.append((rec, fpr, min_hits, min_share, m))
    feasible = [x for x in scored if x[1] <= target_fpr]
    if feasible:
        # 召回高优先，其次误报低，再次门槛保守（条数/占比更大）
        best = max(feasible, key=lambda x: (x[0], -x[1], x[2], x[3]))
    else:
        best = max(scored, key=lambda x: (-x[1], x[0], x[2], x[3]))
    rec, fpr, min_hits, min_share, m = best
    return {
        "min_hits": min_hits,
        "min_share": min_share,
        "target_fpr": target_fpr,
        "val_recall": m["recall"],
        "val_false_positive_rate": m["false_positive_rate"],
    }


def to_alert(row: dict, index: int) -> Alert:
    return Alert(
        index=index,
        source=_engine_source(row["source"]),
        severity=SEVERITY_UNIFIED,
        timestamp=row["timestamp"],
        message=row["raw_line"],
        raw=row["raw_line"],
    )


def _engine_source(source: str) -> str:
    # 与 bench/real/security_gym.SOURCE_MAP 一致；eBPF 归入其他（规则层无 eBPF 规则）
    return {
        "auth_log": "auth",
        "syslog": "syslog",
        "web_access": "web",
        "web_error": "web",
        "journal": "journal",
    }.get(source, "ebpf")


def rule_metrics(rows: list[dict]) -> dict:
    """确定性规则层：逐条记录命中，供来源统计与窗口聚合共用。"""
    from engine.detect.detector import Detector

    det = Detector()
    lat: list[float] = []
    hit_tp = hit_fp = 0
    hits: list[bool] = []
    by_source: dict[str, dict] = {}
    for i, row in enumerate(rows):
        alert = to_alert(row, i)
        t0 = time.perf_counter()
        detection = det.detect(alert)
        lat.append((time.perf_counter() - t0) * 1000.0)
        predicted = detection is not None
        hits.append(predicted)
        s = by_source.setdefault(row["source"], {"n": 0, "malicious": 0, "hit_tp": 0, "hit_fp": 0})
        s["n"] += 1
        if row["label"]:
            s["malicious"] += 1
            if predicted:
                s["hit_tp"] += 1; hit_tp += 1
        elif predicted:
            s["hit_fp"] += 1; hit_fp += 1
    n = len(rows)
    mal = sum(1 for r in rows if r["label"])
    benign = n - mal
    lat.sort()
    return {
        "n": n, "malicious": mal, "benign": benign,
        "recall": hit_tp / mal if mal else None,
        "false_positive_rate": hit_fp / benign if benign else None,
        "hit_tp": hit_tp, "hit_fp": hit_fp,
        "p50_ms": lat[len(lat) // 2] if lat else None,
        "p95_ms": lat[int(len(lat) * 0.95)] if lat else None,
        "by_source": {
            k: {
                **v,
                "recall": v["hit_tp"] / v["malicious"] if v["malicious"] else None,
                "fpr": v["hit_fp"] / (v["n"] - v["malicious"]) if v["n"] > v["malicious"] else None,
            }
            for k, v in sorted(by_source.items())
        },
        "hits": hits,
    }


def gbdt_metrics(train: list[dict], val: list[dict], test: list[dict], *,
                 threshold: float = 0.5, feature_mode: str = "hybrid") -> dict:
    """GBDT：留一小时交叉验证；温度在验证折上拟合，测试集只用来报告。

    特征由 `bench.real.gym_features` 生成（已剥内嵌时间戳、不用绝对 pid）。
    训练用 HistGradientBoosting（同参数、同数据可比），特征模式 text/ebpf/hybrid。
    """
    import numpy as np
    from sklearn.ensemble import HistGradientBoostingClassifier
    from engine.adjudicate.calibrate import (
        apply_temperature, expected_calibration_error, fit_temperature,
    )
    from bench.metrics import band_summary
    from bench.real.gym_features import feature_names, vector

    def X(rows):
        return np.array([vector(r, feature_mode) for r in rows], dtype=float)

    y_train = np.array([r["label"] for r in train], dtype=int)
    y_val = np.array([r["label"] for r in val], dtype=float)
    y_test = np.array([r["label"] for r in test], dtype=float)

    model = HistGradientBoostingClassifier(
        max_iter=200, max_leaf_nodes=31, learning_rate=0.1, random_state=42
    )
    t0 = time.perf_counter()
    model.fit(X(train), y_train)
    fit_s = time.perf_counter() - t0

    def score(rows):
        p = model.predict_proba(X(rows))[:, 1]
        return np.clip(np.array(p, dtype=float), 1e-6, 1 - 1e-6)

    val_scores, test_scores = score(val), score(test)
    temperature = fit_temperature(val_scores, y_val)              # 验证折拟合
    temperature_in_sample = fit_temperature(score(train), y_train)  # 仅对照

    predicted = test_scores >= threshold
    mal, ben = y_test == 1, y_test == 0
    cal = apply_temperature(test_scores, temperature)
    bands = band_summary(list(cal), list(y_test), low=0.35, high=0.85)

    return {
        "feature_mode": feature_mode,
        "n_features": len(feature_names(feature_mode)),
        "fit_s": fit_s,
        "threshold": threshold,
        "recall_at_threshold": float(predicted[mal].mean()) if mal.any() else None,
        "fpr_at_threshold": float(predicted[ben].mean()) if ben.any() else None,
        "ece_before": expected_calibration_error(test_scores, y_test),
        "temperature_val": temperature,
        "ece_after_val_t": expected_calibration_error(cal, y_test),
        "temperature_in_sample": temperature_in_sample,
        "ece_after_in_sample_t": expected_calibration_error(
            apply_temperature(test_scores, temperature_in_sample), y_test),
        "bands": bands,
        "malicious_in_low_band": int(((cal < 0.35) & mal).sum()),
        "test_hits": list(predicted),
        "test_scores": list(test_scores),
        "val_scores": list(val_scores),
    }


def _mode_summary(model_reports: list[dict], fold_reports: list[dict]) -> dict:
    n_test = sum(f["test_n"] for f in fold_reports)
    mal_test = sum(f["test_malicious"] for f in fold_reports)
    tp = sum(round(m["recall_at_threshold"] * f["test_malicious"])
             for m, f in zip(model_reports, fold_reports))
    fp = sum(round(m["fpr_at_threshold"] * (f["test_n"] - f["test_malicious"]))
             for m, f in zip(model_reports, fold_reports))
    return {
        "recall": tp / mal_test if mal_test else None,
        "fpr": fp / (n_test - mal_test) if n_test > mal_test else None,
        "recall_per_fold_min": min(m["recall_at_threshold"] for m in model_reports),
        "recall_per_fold_max": max(m["recall_at_threshold"] for m in model_reports),
        "fpr_per_fold_max": max(m["fpr_at_threshold"] for m in model_reports),
        "ece_before_mean": sum(m["ece_before"] for m in model_reports) / len(model_reports),
        "ece_after_val_t_mean": sum(m["ece_after_val_t"] for m in model_reports) / len(model_reports),
        "ece_in_sample_t_mean": sum(m["ece_after_in_sample_t"] for m in model_reports) / len(model_reports),
        "temperature_val_range": [min(m["temperature_val"] for m in model_reports),
                                  max(m["temperature_val"] for m in model_reports)],
        "n_features": model_reports[0]["n_features"],
        "fit_s_mean": sum(m["fit_s"] for m in model_reports) / len(model_reports),
    }


def _windows_summary(layer_reports: list[dict]) -> dict:
    out = {
        "windows": sum(w["windows"] for w in layer_reports),
        "malicious_windows": sum(w["malicious_windows"] for w in layer_reports),
        "benign_windows": sum(w["benign_windows"] for w in layer_reports),
        "hit_malicious_windows": sum(round((w["recall"] or 0.0) * w["malicious_windows"])
                                     for w in layer_reports),
        "alerted_benign_windows": sum(w["alerted_benign_windows"] for w in layer_reports),
    }
    out["recall"] = (out["hit_malicious_windows"] / out["malicious_windows"]
                     if out["malicious_windows"] else None)
    out["false_positive_rate"] = (out["alerted_benign_windows"] / out["benign_windows"]
                                  if out["benign_windows"] else None)
    return out


def render_markdown(report: dict) -> str:
    def pct(v):
        return "—" if v is None else f"{v * 100:.2f}%"

    r, s, modes = report["rule"], report["summary"], report["modes"]
    lines = [
        "# Security-Gym 7 天流：规则层与 GBDT 真实评估",
        "",
        f"> 数据：`{report['source']}`，Apache-2.0；标签由编排器按时间窗 + 源 IP 生成，",
        "> **非人工逐条复核**，结论按 E3- 表述，不外推到其他数据或生产环境。",
        "",
        f"- 时间片（含攻击的小时）：{', '.join(report['hours'])}",
        f"- 样本：{report['slice']['n']} 条，恶意 {report['slice']['malicious']}"
        f"（{pct(report['slice']['malicious_rate'])}）",
        f"- 切分：留一小时交叉验证 {s['folds']} 折；每折测试一个整小时，验证用下一个小时，其余训练",
        f"- 模型：HistGradientBoosting（max_iter 200、31 叶），特征模式 {', '.join(modes)}",
        "",
        "> 泄漏处理：`raw_line` 内嵌的时间戳（恶意集中 `2026-03-01T22:4x`、背景 `2026-03-21`）",
        "> 与事件时间标签无关，特征抽取先剥掉；不用内嵌时间、绝对 pid、绝对小时。",
        "",
        "## 规则层（确定性检测，全时间片）",
        "",
        f"- 召回：{pct(r['recall'])}；误报率：{pct(r['false_positive_rate'])}",
        f"- 延迟：P50 {r['p50_ms']:.3f} ms，P95 {r['p95_ms']:.3f} ms",
        "",
        "| 来源 | 样本 | 恶意 | 命中恶意 | 误报 | 召回 | FPR |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for src, ss in r["by_source"].items():
        lines.append(f"| {src} | {ss['n']} | {ss['malicious']} | {ss['hit_tp']} | {ss['hit_fp']} | "
                     f"{pct(ss['recall'])} | {pct(ss['fpr'])} |")
    lines += [
        "",
        "> 规则层面向日志文本；7 天流的恶意 92% 是 eBPF 文件事件，规则对它们天然无效。",
        "",
        "## 特征模式对比（汇总，测试折并集）",
        "",
        "| 模式 | 特征数 | Recall@0.5 | FPR@0.5 | 逐折 Recall 区间 | 逐折 FPR 最大 | ECE 前 | ECE（验证 T） | T 区间 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for mode in modes:
        m = s["modes"][mode]
        lines.append(
            f"| {mode} | {m['n_features']} | {pct(m['recall'])} | {pct(m['fpr'])} | "
            f"{pct(m['recall_per_fold_min'])}–{pct(m['recall_per_fold_max'])} | "
            f"{pct(m['fpr_per_fold_max'])} | {m['ece_before_mean']:.4f} | "
            f"{m['ece_after_val_t_mean']:.4f} | {m['temperature_val_range'][0]:.2f}–{m['temperature_val_range'][1]:.2f} |"
        )
    lines += [
        "",
        "> 跨小时温度校准不迁移；样本内 T 的 ECE 只作对照，不用于线上。",
        "",
        "## 逐折结果",
        "",
    ]
    for mode in modes:
        lines += [
            f"### {mode}",
            "",
            "| 测试小时 | 样本 | 恶意 | Recall@0.5 | FPR@0.5 | ECE 前 | T_val | ECE（验证 T） | ECE（样本内 T） |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for f in report["folds"]:
            g = f["models"][mode]["metrics"]
            lines.append(
                f"| {f['test_hour']} | {f['test_n']} | {f['test_malicious']} | "
                f"{pct(g['recall_at_threshold'])} | {pct(g['fpr_at_threshold'])} | "
                f"{g['ece_before']:.4f} | {g['temperature_val']:.3f} | {g['ece_after_val_t']:.4f} | "
                f"{g['ece_after_in_sample_t']:.4f} |"
            )
        lines.append("")
    lines += [
        "## 窗口级评估（各折测试小时汇总，5 分钟窗口）",
        "",
        "> 事件级标签由编排器的时间窗生成，“这一条是不是攻击”本身不可判定；",
        "> 对运维有意义的是“这 5 分钟要不要看”。因为单窗数千条事件，“任一条命中”几乎必亮，",
        "> 这里只给聚合门槛档与高置信段。",
        "",
        "| 判定 | 窗口 | 恶意窗口 | 命中 | 窗口召回 | 良性窗口 | 误报 | 窗口 FPR |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    win = s["windows"]
    for label, key in (("规则（≥1 条）", "rule1"), ("规则（≥3 条）", "rule3")):
        x = win[key]
        lines.append(f"| {label} | {x['windows']} | {x['malicious_windows']} | "
                     f"{x['hit_malicious_windows']} | {pct(x['recall'])} | {x['benign_windows']} | "
                     f"{x['alerted_benign_windows']} | {pct(x['false_positive_rate'])} |")
    for mode in modes:
        for label, key in ((f"{mode}@0.5（≥3 条）", "gbdt3"),
                           (f"{mode} 高段（校准后 ≥0.85）", "gbdt_high"),
                           (f"{mode} 高段 + 验证折选门槛", "gbdt_selected")):
            x = win[mode][key]
            lines.append(f"| {label} | {x['windows']} | {x['malicious_windows']} | "
                         f"{x['hit_malicious_windows']} | {pct(x['recall'])} | {x['benign_windows']} | "
                         f"{x['alerted_benign_windows']} | {pct(x['false_positive_rate'])} |")
        picks = [f"{f['models'][mode]['window_rule']['min_hits']}条/"
                 f"{f['models'][mode]['window_rule']['min_share']:.0%}"
                 for f in report["folds"]]
        lines.append(f"| ↳ {mode} 各折选中门槛 | | | | | | | {' / '.join(picks)} |")
    lines += [
        "",
        "> 良性窗口只表示该 5 分钟没有事件被标注为恶意，仍紧邻 campaign，是弱负样本；",
        "> 要压到可用的窗口误报，需要窗口级特征（比例、去重、序列），本版未做。",
        "> severity 统一为 medium，避免标注器赋值的 severity 泄漏标签。",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bench.real.gym_eval", description="Security-Gym 真实评估（只读）")
    parser.add_argument("db", help="解压后的 Security-Gym .db 路径")
    parser.add_argument("--out-md", help="Markdown 报告输出")
    parser.add_argument("--out-json", help="JSON 报告输出")
    parser.add_argument("--hours", nargs="*", help="只跑指定小时（冒烟用），默认全部含攻击的小时")
    parser.add_argument("--modes", nargs="*", default=["text", "ebpf", "hybrid"],
                        help="特征模式（默认 text ebpf hybrid）")
    args = parser.parse_args(argv)

    modes = list(args.modes)
    hours = args.hours or attack_hours(args.db)
    rows = load_slice(args.db, hours)
    mal = sum(r["label"] for r in rows)
    rule = rule_metrics(rows)
    rule_hits = rule["hits"]

    from engine.adjudicate.calibrate import apply_temperature

    folds = hour_folds(rows)
    fold_reports = []
    for fold in folds:
        test_ids = {id(r) for r in fold["test"]}
        rule_test_hits = [h for r, h in zip(rows, rule_hits) if id(r) in test_ids]
        entry = {
            "test_hour": fold["test_hour"],
            "val_hour": fold["val_hour"],
            "test_n": len(fold["test"]),
            "test_malicious": sum(r["label"] for r in fold["test"]),
            "windows": {
                "rule1": window_metrics(fold["test"], rule_test_hits),
                "rule3": window_metrics(fold["test"], rule_test_hits, min_hits=3),
            },
            "models": {},
        }
        for mode in modes:
            gm = gbdt_metrics(fold["train"], fold["val"], fold["test"], feature_mode=mode)
            cal = apply_temperature(gm["test_scores"], gm["temperature_val"])
            high = [c >= 0.85 for c in cal]
            # 窗口门槛只在验证折上选，测试折原样应用
            val_high = [c >= 0.85 for c in apply_temperature(
                gm["val_scores"], gm["temperature_val"])]
            window_rule = select_window_rule(fold["val"], val_high)
            entry["models"][mode] = {
                "metrics": {k: v for k, v in gm.items()
                            if k not in ("test_hits", "test_scores", "val_scores")},
                "window_rule": window_rule,
                "windows": {
                    "gbdt3": window_metrics(fold["test"], gm["test_hits"], min_hits=3),
                    "gbdt_high": window_metrics(fold["test"], high),
                    "gbdt_selected": window_metrics(
                        fold["test"], high,
                        min_hits=window_rule["min_hits"],
                        min_share=window_rule["min_share"]),
                },
            }
        fold_reports.append(entry)

    summary = {
        "folds": len(fold_reports),
        "modes": {
            mode: _mode_summary([f["models"][mode]["metrics"] for f in fold_reports], fold_reports)
            for mode in modes
        },
        "windows": {
            **{k: _windows_summary([f["windows"][k] for f in fold_reports])
               for k in ("rule1", "rule3")},
            **{
                f"{mode}_{k}": _windows_summary([f["models"][mode]["windows"][k] for f in fold_reports])
                for mode in modes for k in ("gbdt3", "gbdt_high", "gbdt_selected")
            },
        },
    }
    # 窗口键名重排为 render 期待的形状：{rule1, rule3, mode: {gbdt3, gbdt_high}}
    flat = summary["windows"]
    summary["windows"] = {"rule1": flat["rule1"], "rule3": flat["rule3"]}
    for mode in modes:
        summary["windows"][mode] = {
            "gbdt3": flat[f"{mode}_gbdt3"],
            "gbdt_high": flat[f"{mode}_gbdt_high"],
            "gbdt_selected": flat[f"{mode}_gbdt_selected"],
        }

    report = {
        "source": str(args.db),
        "hours": hours,
        "slice": {"n": len(rows), "malicious": mal,
                  "malicious_rate": mal / len(rows) if rows else 0.0},
        "split": {"order": "leave-one-hour-out (grouped)", "folds": len(fold_reports)},
        "modes": modes,
        "rule": {k: v for k, v in rule.items() if k != "hits"},
        "summary": summary,
        "folds": fold_reports,
    }
    if args.out_json:
        Path(args.out_json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out_json).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if args.out_md:
        Path(args.out_md).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out_md).write_text(render_markdown(report), encoding="utf-8")

    def pct(v):
        return "—" if v is None else f"{v * 100:.2f}%"

    print(f"留一小时交叉验证 {len(fold_reports)} 折；规则召回 {pct(rule['recall'])}")
    for mode in modes:
        m = summary["modes"][mode]
        print(f"{mode:6s} Recall {pct(m['recall'])} / FPR {pct(m['fpr'])}"
              f"（折间 {pct(m['recall_per_fold_min'])}–{pct(m['recall_per_fold_max'])}；"
              f"FPR 最大 {pct(m['fpr_per_fold_max'])}；ECE {m['ece_before_mean']:.4f}->{m['ece_after_val_t_mean']:.4f}）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
