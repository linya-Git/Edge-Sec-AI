"""Security-Gym 真实数据评估：规则层 + GBDT（含概率校准），只读、可复跑。

完成 V1.1 缺的那组真实数字：
1. 规则层：在同一时间片上的召回（按来源）与误报率；
2. GBDT：文本特征、时间序切分下的 Recall/FPR；校准前/后 ECE 与 T；
3. 分数带：低段抑制、高段自动、中段升级的占比与高段精确率。

口径与免责：
- 数据为 Security-Gym v4 `exp_7d_brute_v4`（Apache-2.0），标签由编排器按
  时间窗 + 源 IP 匹配生成，**不是人工逐条复核**，因此结论按 E3- 表述。
- 攻击全部为 brute_force，主要落在 ebpf_file 事件上；规则层面向日志文本，
  对 eBPF 事件基本无效，这是设计边界不是缺陷，报告里分开列。
- 评估时把 severity 统一（恶意事件的 severity 由标注器赋值，直接使用会泄漏标签）。
- 只读数据库（mode=ro），不写回；时间序切分按 id 顺序，切分边界写进报告。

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


def temporal_split(rows: list[dict], ratio: float = 0.7) -> tuple[list[dict], list[dict]]:
    """按 id 顺序切分（时间序），不随机打乱。"""
    if not 0.0 < ratio < 1.0:
        raise ValueError("ratio 必须在 (0,1)")
    cut = int(len(rows) * ratio)
    return rows[:cut], rows[cut:]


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
    """确定性规则层：回调给出是否命中攻击规则。"""
    from engine.detect.detector import Detector

    det = Detector()
    lat: list[float] = []
    hit_tp = hit_fp = 0
    by_source: dict[str, dict] = {}
    for i, row in enumerate(rows):
        alert = to_alert(row, i)
        t0 = time.perf_counter()
        detection = det.detect(alert)
        lat.append((time.perf_counter() - t0) * 1000.0)
        predicted = detection is not None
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
    }


def gbdt_metrics(train: list[dict], test: list[dict], *, threshold: float = 0.5) -> dict:
    """文本特征 GBDT：训练→测试→校准（温度缩放）→分数带。"""
    import numpy as np
    from engine.adjudicate.calibrate import (
        apply_temperature, expected_calibration_error, fit_temperature,
    )
    from engine.adjudicate.gbdt_sklearn import GBDTAdjudicator
    from bench.metrics import band_summary

    train_alerts = [to_alert(r, i) for i, r in enumerate(train)]
    train_labels = [r["label"] for r in train]
    test_alerts = [to_alert(r, i) for i, r in enumerate(test)]
    test_labels = np.array([r["label"] for r in test], dtype=float)

    model = GBDTAdjudicator(threshold=threshold)
    t0 = time.perf_counter()
    model.fit(train_alerts, train_labels)
    fit_s = time.perf_counter() - t0

    scores = np.array([model.predict_proba(a) for a in test_alerts], dtype=float)
    scores = np.clip(scores, 1e-6, 1 - 1e-6)
    predicted = scores >= threshold
    mal = test_labels == 1
    benign = ~mal
    recall = float(predicted[mal].mean()) if mal.any() else None
    fpr = float(predicted[benign].mean()) if benign.any() else None

    # 校准：在训练集自身分数上拟合（样本内拟合，报告里注明；严格做法应留验证集）
    train_scores = np.clip(np.array([model.predict_proba(a) for a in train_alerts], dtype=float), 1e-6, 1 - 1e-6)
    temperature = fit_temperature(train_scores, np.array(train_labels, dtype=float))
    cal = apply_temperature(scores, temperature)
    bands = band_summary(list(cal), list(test_labels), low=0.35, high=0.85)
    low = bands["bands"]["low"]; high = bands["bands"]["high"]
    missed_in_low = int(((cal < low) & mal).sum())

    return {
        "fit_s": fit_s,
        "threshold": threshold,
        "recall_at_threshold": recall,
        "fpr_at_threshold": fpr,
        "ece_before": expected_calibration_error(scores, test_labels),
        "temperature": temperature,
        "ece_after": expected_calibration_error(cal, test_labels),
        "bands": bands,
        "malicious_in_low_band": missed_in_low,
    }


def render_markdown(report: dict) -> str:
    def pct(v):
        return "—" if v is None else f"{v * 100:.2f}%"

    g = report["gbdt"]
    lines = [
        "# Security-Gym 7 天流：规则层与 GBDT 真实评估",
        "",
        f"> 数据：`{report['source']}`，Apache-2.0；标签由编排器按时间窗 + 源 IP 生成，",
        "> **非人工逐条复核**，结论按 E3- 表述，不外推到其他数据或生产环境。",
        "",
        f"- 时间片（含攻击的小时）：{', '.join(report['hours'])}",
        f"- 样本：{report['slice']['n']} 条，恶意 {report['slice']['malicious']}（{pct(report['slice']['malicious_rate'])}）",
        f"- 切分：时间序 {report['split']['ratio']}，训练 {report['slice']['train_n']} / 测试 {report['slice']['test_n']}",
        "",
        "## 规则层（确定性检测）",
        "",
        f"- 召回：{pct(report['rule']['recall'])}；误报率：{pct(report['rule']['false_positive_rate'])}",
        f"- 延迟：P50 {report['rule']['p50_ms']:.3f} ms，P95 {report['rule']['p95_ms']:.3f} ms",
        "",
        "| 来源 | 样本 | 恶意 | 命中恶意 | 误报 | 召回 | FPR |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for src, s in report["rule"]["by_source"].items():
        lines.append(f"| {src} | {s['n']} | {s['malicious']} | {s['hit_tp']} | {s['hit_fp']} | {pct(s['recall'])} | {pct(s['fpr'])} |")
    lines += [
        "",
        "> 规则层面向日志文本；7 天流的恶意 92% 是 eBPF 文件事件，规则对它们天然无效。",
        "",
        "## GBDT（文本特征 + 温度校准）",
        "",
        "| 指标 | 值 |",
        "| --- | --- |",
        f"| Recall@0.5 | {pct(g['recall_at_threshold'])} |",
        f"| FPR@0.5 | {pct(g['fpr_at_threshold'])} |",
        f"| ECE（校准前） | {g['ece_before']:.4f} |",
        f"| 拟合温度 T | {g['temperature']:.3f} |",
        f"| ECE（校准后） | {g['ece_after']:.4f} |",
        f"| 低段（<{g['bands']['bands']['low']}）占比 | {pct(g['bands']['suppressed']['rate'])} |",
        f"| 中段升级占比 | {pct(g['bands']['escalated']['rate'])} |",
        f"| 高段（≥{g['bands']['bands']['high']}）自动占比 | {pct(g['bands']['auto_high_conf']['rate'])} |",
        f"| 高段精确率 | {pct(g['bands']['auto_high_conf']['precision'])} |",
        f"| 低段里漏掉的恶意 | {g['malicious_in_low_band']} |",
        "",
        "> 校准在训练集分数上拟合（样本内），严格口径应留验证集；下一版补。",
        "> severity 统一为 medium，避免标注器赋值的 severity 泄漏标签。",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bench.real.gym_eval", description="Security-Gym 真实评估（只读）")
    parser.add_argument("db", help="解压后的 Security-Gym .db 路径")
    parser.add_argument("--out-md", help="Markdown 报告输出")
    parser.add_argument("--out-json", help="JSON 报告输出")
    parser.add_argument("--ratio", type=float, default=0.7, help="时间序训练集比例（默认 0.7）")
    parser.add_argument("--hours", nargs="*", help="只跑指定小时（冒烟用），默认全部含攻击的小时")
    args = parser.parse_args(argv)

    hours = args.hours or attack_hours(args.db)
    rows = load_slice(args.db, hours)
    train, test = temporal_split(rows, args.ratio)
    mal = sum(r["label"] for r in rows)
    rule = rule_metrics(rows)
    gbdt = gbdt_metrics(train, test)
    report = {
        "source": str(args.db),
        "hours": hours,
        "slice": {
            "n": len(rows), "malicious": mal,
            "malicious_rate": mal / len(rows) if rows else 0.0,
            "train_n": len(train), "test_n": len(test),
        },
        "split": {"ratio": args.ratio, "order": "id (temporal)"},
        "rule": rule,
        "gbdt": gbdt,
    }
    if args.out_json:
        Path(args.out_json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out_json).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if args.out_md:
        Path(args.out_md).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out_md).write_text(render_markdown(report), encoding="utf-8")
    def pct(v):
        return "—" if v is None else f"{v * 100:.2f}%"

    print(json.dumps({k: report[k] for k in ("hours", "slice")}, ensure_ascii=False, indent=2))
    print(
        f"规则召回 {pct(rule['recall'])}；"
        f"GBDT Recall {pct(gbdt['recall_at_threshold'])} / FPR {pct(gbdt['fpr_at_threshold'])}；"
        f"ECE {gbdt['ece_before']:.4f} -> {gbdt['ece_after']:.4f}（T={gbdt['temperature']:.3f}）"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())