"""Security-Gym 真实数据评估：规则层 + GBDT（含概率校准），只读、可复跑。

完成 V1.1 缺的那组真实数字：
1. 规则层：在同一时间片上的召回（按来源）与误报率；
2. GBDT：文本特征、留一小时交叉验证下的 Recall/FPR；校准前/后 ECE 与 T；
3. 分数带：低段抑制、高段自动、中段升级的占比与高段精确率。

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


def window_metrics(rows: list[dict], flags: list[bool], *, minutes: int = 5,
                   min_hits: int = 1) -> dict:
    """按时间窗口聚合评估：窗口内命中条数达到 `min_hits` 才算窗口告警。

    事件级标签由编排器的时间窗匹配生成，事件级“这一条是不是攻击”本身不可判定；
    对运维有意义的是“这 5 分钟要不要看”，因此这里按窗口给召回与误报。
    `min_hits` 是聚合门槛：默认 1 等于“任一条命中就告警”，在单窗数千条事件时
    会把良性窗口几乎全点亮（实测窗口误报 92%），运维要的是 ≥N 条或高置信段。
    """
    if len(rows) != len(flags):
        raise ValueError("rows 与 flags 必须等长")
    if minutes <= 0 or min_hits <= 0:
        raise ValueError("minutes 与 min_hits 必须为正")
    from datetime import datetime, timedelta

    buckets: dict[str, dict] = {}
    for row, hit in zip(rows, flags):
        ts = datetime.fromisoformat(row["timestamp"])
        epoch = int(ts.timestamp())
        key = str(epoch - epoch % (minutes * 60))
        b = buckets.setdefault(key, {"malicious": False, "hits": 0, "n": 0})
        b["n"] += 1
        if row["label"]:
            b["malicious"] = True
        if hit:
            b["hits"] += 1
    total = len(buckets)
    mal_windows = [b for b in buckets.values() if b["malicious"]]
    benign_windows = [b for b in buckets.values() if not b["malicious"]]
    hit_mal = sum(1 for b in mal_windows if b["hits"] >= min_hits)
    hit_benign = sum(1 for b in benign_windows if b["hits"] >= min_hits)
    return {
        "minutes": minutes,
        "min_hits": min_hits,
        "windows": total,
        "malicious_windows": len(mal_windows),
        "benign_windows": len(benign_windows),
        "recall": hit_mal / len(mal_windows) if mal_windows else None,
        "false_positive_rate": hit_benign / len(benign_windows) if benign_windows else None,
        "alerted_benign_windows": hit_benign,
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


def gbdt_metrics(train: list[dict], val: list[dict], test: list[dict], *, threshold: float = 0.5) -> dict:
    """文本特征 GBDT：三段切分；温度在验证集上拟合，测试集只用来报告。"""
    import numpy as np
    from engine.adjudicate.calibrate import (
        apply_temperature, expected_calibration_error, fit_temperature,
    )
    from engine.adjudicate.gbdt_sklearn import GBDTAdjudicator
    from bench.metrics import band_summary

    def alerts(rows):
        return [to_alert(r, i) for i, r in enumerate(rows)]

    train_alerts, val_alerts, test_alerts = alerts(train), alerts(val), alerts(test)
    train_labels = np.array([r["label"] for r in train], dtype=float)
    val_labels = np.array([r["label"] for r in val], dtype=float)
    test_labels = np.array([r["label"] for r in test], dtype=float)

    model = GBDTAdjudicator(threshold=threshold)
    t0 = time.perf_counter()
    model.fit(train_alerts, train_labels.tolist())
    fit_s = time.perf_counter() - t0

    def score(rows_alerts):
        return np.clip(np.array([model.predict_proba(a) for a in rows_alerts], dtype=float), 1e-6, 1 - 1e-6)

    val_scores, test_scores = score(val_alerts), score(test_alerts)
    temperature = fit_temperature(val_scores, val_labels)  # 验证集拟合，避免样本内
    temperature_in_sample = fit_temperature(score(train_alerts), train_labels)

    predicted = test_scores >= threshold
    mal, benign = test_labels == 1, test_labels == 0
    cal_val_t = apply_temperature(test_scores, temperature)
    bands = band_summary(list(cal_val_t), list(test_labels), low=0.35, high=0.85)
    low = bands["bands"]["low"]

    return {
        "fit_s": fit_s,
        "threshold": threshold,
        "recall_at_threshold": float(predicted[mal].mean()) if mal.any() else None,
        "fpr_at_threshold": float(predicted[benign].mean()) if benign.any() else None,
        "ece_before": expected_calibration_error(test_scores, test_labels),
        "temperature_val": temperature,
        "ece_after_val_t": expected_calibration_error(cal_val_t, test_labels),
        "temperature_in_sample": temperature_in_sample,
        "ece_after_in_sample_t": expected_calibration_error(
            apply_temperature(test_scores, temperature_in_sample), test_labels
        ),
        "bands": bands,
        "malicious_in_low_band": int(((cal_val_t < low) & mal).sum()),
        "test_hits": list(predicted),
        "test_scores": list(test_scores),
    }


def render_markdown(report: dict) -> str:
    def pct(v):
        return "—" if v is None else f"{v * 100:.2f}%"

    r, s = report["rule"], report["summary"]
    w = s["windows"]
    lines = [
        "# Security-Gym 7 天流：规则层与 GBDT 真实评估",
        "",
        f"> 数据：`{report['source']}`，Apache-2.0；标签由编排器按时间窗 + 源 IP 生成，",
        "> **非人工逐条复核**，结论按 E3- 表述，不外推到其他数据或生产环境。",
        "",
        f"- 时间片（含攻击的小时）：{', '.join(report['hours'])}",
        f"- 样本：{report['slice']['n']} 条，恶意 {report['slice']['malicious']}（{pct(report['slice']['malicious_rate'])}）",
        f"- 切分：留一小时交叉验证 {s['folds']} 折；每折测试一个整小时，验证用下一个小时，其余训练",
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
        lines.append(f"| {src} | {ss['n']} | {ss['malicious']} | {ss['hit_tp']} | {ss['hit_fp']} | {pct(ss['recall'])} | {pct(ss['fpr'])} |")
    lines += [
        "",
        "> 规则层面向日志文本；7 天流的恶意 92% 是 eBPF 文件事件，规则对它们天然无效。",
        "",
        "## GBDT 逐折结果（留一小时交叉验证，温度在验证折上拟合）",
        "",
        "| 测试小时 | 样本 | 恶意 | Recall@0.5 | FPR@0.5 | ECE 前 | T_val | ECE（验证 T） | ECE（样本内 T） |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for f in report["folds"]:
        g = f["gbdt"]
        lines.append(
            f"| {f['test_hour']} | {f['test_n']} | {f['test_malicious']} | "
            f"{pct(g['recall_at_threshold'])} | {pct(g['fpr_at_threshold'])} | "
            f"{g['ece_before']:.4f} | {g['temperature_val']:.3f} | {g['ece_after_val_t']:.4f} | "
            f"{g['ece_after_in_sample_t']:.4f} |"
        )
    lines += [
        "",
        f"- 汇总 Recall {pct(s['recall'])} / FPR {pct(s['fpr'])}"
        f"（逐折 Recall 区间 {pct(s['recall_per_fold_min'])}–{pct(s['recall_per_fold_max'])}，"
        f"FPR 最大 {pct(s['fpr_per_fold_max'])}）",
        f"- ECE 均值 {s['ece_before_mean']:.4f} → {s['ece_after_val_t_mean']:.4f}"
        f"（T_val 区间 {s['temperature_val_range'][0]:.2f}–{s['temperature_val_range'][1]:.2f}）",
        f"- 对照：样本内温度校准的 ECE 均值 {sum(f['gbdt']['ece_after_in_sample_t'] for f in report['folds']) / len(report['folds']):.4f}"
        "（V1.1 口径，只作对比，不可用于线上）",
        "",
        "> 结论：同一批数据上样本内温度缩放能降 ECE，但跨小时留出后不降反升；",
        "> 各攻击小时是独立 campaign，分布漂移使单一温度不迁移。可行方向（未验证）：",
        "> 用最近一个已标注时段拟合温度，或按来源分桶校准；不要用样本内 T 上线。",
        "",
        "## 窗口级评估（各折测试小时汇总，5 分钟窗口）",
        "",
        "> 事件级标签由编排器的时间窗生成，“这一条是不是攻击”本身不可判定；",
        "> 对运维有意义的是“这 5 分钟要不要看”，因此再给窗口级召回与误报。",
        "",
        "| 层（窗口判定） | 窗口 | 恶意窗口 | 命中 | 窗口召回 | 良性窗口 | 误报 | 窗口 FPR |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    rows = [
        ("rule1", "规则（≥1 条）"),
        ("rule3", "规则（≥3 条）"),
        ("gbdt3", "GBDT@0.5（≥3 条）"),
        ("gbdt_high", "GBDT 高段（校准后 ≥0.85）"),
    ]
    for k, label in rows:
        x = w[k]
        lines.append(
            f"| {label} | {x['windows']} | {x['malicious_windows']} | {x['hit_malicious_windows']} | "
            f"{pct(x['recall'])} | {x['benign_windows']} | {x['alerted_benign_windows']} | {pct(x['false_positive_rate'])} |"
        )
    lines += [
        "",
        "> 单窗约数千条事件，“任一条命中”几乎必亮（窗口误报 91.7%），因此给聚合门槛；",
        "> GBDT 高段用验证折温度校准后的概率与自动段阈值 0.85。",
        "> 注意：这里的良性窗口只表示该 5 分钟没有事件被标注为恶意，仍紧邻 campaign，",
        "> 是弱负样本；要压到可用的窗口误报，需要窗口级特征（比例、去重、序列），本版未做。",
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
    args = parser.parse_args(argv)

    hours = args.hours or attack_hours(args.db)
    rows = load_slice(args.db, hours)
    mal = sum(r["label"] for r in rows)
    rule = rule_metrics(rows)          # 全量，供来源表
    rule_hits = rule["hits"]

    folds = hour_folds(rows)
    from engine.adjudicate.calibrate import apply_temperature

    def calibrated_high(gm):
        cal = apply_temperature(gm["test_scores"], gm["temperature_val"])
        return [c >= 0.85 for c in cal]

    fold_reports = []
    for fold in folds:
        test_ids = {id(r) for r in fold["test"]}
        rule_test_hits = [h for r, h in zip(rows, rule_hits) if id(r) in test_ids]
        gm = gbdt_metrics(fold["train"], fold["val"], fold["test"])
        fold_reports.append({
            "test_hour": fold["test_hour"],
            "val_hour": fold["val_hour"],
            "test_n": len(fold["test"]),
            "test_malicious": sum(r["label"] for r in fold["test"]),
            "windows": {
                "rule1": window_metrics(fold["test"], rule_test_hits),
                "rule3": window_metrics(fold["test"], rule_test_hits, min_hits=3),
                "gbdt3": window_metrics(fold["test"], gm["test_hits"], min_hits=3),
                "gbdt_high": window_metrics(fold["test"], calibrated_high(gm)),
            },
            "gbdt": {k: v for k, v in gm.items() if k not in ("test_hits", "test_scores")},
        })

    gb = [f["gbdt"] for f in fold_reports]
    n_test = sum(f["test_n"] for f in fold_reports)
    mal_test = sum(f["test_malicious"] for f in fold_reports)
    # 每折训练即测试一次自身小时，汇总即全量样本的回召/FPR（按样本加权）
    tp = sum(round(g["recall_at_threshold"] * f["test_malicious"]) for g, f in zip(gb, fold_reports))
    fp = sum(round(g["fpr_at_threshold"] * (f["test_n"] - f["test_malicious"])) for g, f in zip(gb, fold_reports))
    summary = {
        "folds": len(fold_reports),
        "test_n": n_test,
        "test_malicious": mal_test,
        "recall": tp / mal_test if mal_test else None,
        "fpr": fp / (n_test - mal_test) if n_test > mal_test else None,
        "recall_per_fold_min": min(g["recall_at_threshold"] for g in gb),
        "recall_per_fold_max": max(g["recall_at_threshold"] for g in gb),
        "fpr_per_fold_max": max(g["fpr_at_threshold"] for g in gb),
        "ece_before_mean": sum(g["ece_before"] for g in gb) / len(gb),
        "ece_after_val_t_mean": sum(g["ece_after_val_t"] for g in gb) / len(gb),
        "temperature_val_range": [min(g["temperature_val"] for g in gb),
                                  max(g["temperature_val"] for g in gb)],
        "windows": {
            layer: {
                "windows": sum(f["windows"][layer]["windows"] for f in fold_reports),
                "malicious_windows": sum(f["windows"][layer]["malicious_windows"] for f in fold_reports),
                "benign_windows": sum(f["windows"][layer]["benign_windows"] for f in fold_reports),
                "hit_malicious_windows": sum(
                    round((f["windows"][layer]["recall"] or 0.0) * f["windows"][layer]["malicious_windows"])
                    for f in fold_reports),
                "alerted_benign_windows": sum(f["windows"][layer]["alerted_benign_windows"] for f in fold_reports),
            }
            for layer in ("rule1", "rule3", "gbdt3", "gbdt_high")
        },
    }
    for layer, w in summary["windows"].items():
        w["recall"] = w["hit_malicious_windows"] / w["malicious_windows"] if w["malicious_windows"] else None
        w["false_positive_rate"] = (w["alerted_benign_windows"] / w["benign_windows"]
                                    if w["benign_windows"] else None)

    report = {
        "source": str(args.db),
        "hours": hours,
        "slice": {"n": len(rows), "malicious": mal,
                  "malicious_rate": mal / len(rows) if rows else 0.0},
        "split": {"order": "leave-one-hour-out (grouped)", "folds": len(fold_reports)},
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

    s = summary
    print(json.dumps({"hours": hours, "slice": report["slice"],
                      "summary": {k: v for k, v in s.items() if k != "windows"}},
                     ensure_ascii=False, indent=2))
    print(
        f"留一小时交叉验证 {s['folds']} 折：规则召回 {pct(rule['recall'])}；"
        f"GBDT Recall {pct(s['recall'])} / FPR {pct(s['fpr'])}"
        f"（折间 Recall {pct(s['recall_per_fold_min'])}–{pct(s['recall_per_fold_max'])}）；"
        f"ECE {s['ece_before_mean']:.4f} -> {s['ece_after_val_t_mean']:.4f}"
        f"（T {s['temperature_val_range'][0]:.2f}–{s['temperature_val_range'][1]:.2f}）"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
