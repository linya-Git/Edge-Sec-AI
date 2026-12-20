"""CSIC 2010 研判层逐桶复核：GBDT 补回的是哪些失败模式桶。

背景：csic_miss_analysis.md 把规则未命中攻击分成 14 个互斥桶（逐层剥离）；
csic_gbdt_report.md 给出 GBDT 整体补回率。本脚本把两件事接起来：
在去重 + 去生成器指纹口径（场景 C）的测试切分上，按同一套 14 桶归类每条
测试请求，分别统计每个桶的攻击数、规则命中、GBDT 命中（0.5 阈值与
FPR≤1% 工作点）以及正常侧同桶的 GBDT 误报，回答：
- 规则漏检的哪类形态 GBDT 能补、哪类补不回；
- GBDT 的误报集中在哪些形态桶。

口径与免责：
- 与 csic_gbdt_eval.py 场景 C 完全相同的切分、特征（26 维，去 A 后缀指纹）、
  模型参数（HistGBDT max_iter=200/max_leaf_nodes=31/lr=0.1/random_state=42）；
- 桶正则来自 csic_miss_analysis.md 表格，按表中顺序逐层剥离；
- 证据级别 E3-（单应用单年代），不外推。

用法：
    python3 -m bench.real.csic_bucket_eval
"""
from __future__ import annotations

import argparse
import json
import re
import time
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from bench.real.csic_eval import parse_requests
from bench.real.csic_features import feature_names, feature_vector
from bench.real.csic_gbdt_eval import (
    CACHE,
    NOISE_RULE,
    _dedup,
    _operating_points,
    _rule_hit,
)
from engine.detect.detector import Detector

DROP_FEATURES = ("param_name_A_suffix",)

_BUCKETS = [
    ("1_waitfor", re.compile(r"waitfor\s+delay", re.I)),
    ("2_injected_param", re.compile(r"INJECTED_PARAM")),
    ("3_set_cookie_crlf", re.compile(r"set[-\s]?cookie", re.I)),
    ("4_ssi", re.compile(r"<!--\s*#\s*(?:include|exec)", re.I)),
    ("5_tautology", re.compile(r"'\s*(?:or|and)\s*'?\w+'?\s*=", re.I)),
    ("6_embedded_tautology", re.compile(
        r"\d\s*(?:AND|OR)\s*[\"']?\d[\"']?\s*=\s*[\"']?\d", re.I)),
    ("7_admin_path", re.compile(
        r"(?:iisadmpwd|/iisadmin|IISSamples|_vti_(?:bin|adm|cnf|pvt)|_cti_pvt|/msadc"
        r"|\.(?:cnf|htr|nsf)(?:$|[?\s])|showcode\.asp|statmail|WebSphereSamples|SmarTicketApp"
        r"|/webapp/|register\.do|postinfo\.html|iisdocs|/[^/?\s]*admin[^/?\s]*/)",
        re.I)),
    ("8_long_digits", re.compile(r"/\d{12,}\.", re.I)),
    ("9_path_concat", re.compile(
        r"\.(?:jsp|gif|jpg)(?:/~|/\S*)|/~(?:\?|$|\s)", re.I)),
    ("10_noise_chars", re.compile(r"['\"*%+\[\]{}\\]")),
]
_WEIRD_TAIL = re.compile(r"[%/+'@-](?:$|[0-9]{2,}$)")
_BACKUP_EXT = re.compile(r"\.(?:bak|old|inc|gif)(?:/|$|\?)", re.I)
BUCKET_NAMES = [name for name, _ in _BUCKETS] + [
    "11_param_A_suffix", "12_weird_tail", "13_backup_ext", "14_residual",
]


def _param_names(req) -> list[str]:
    q = parse_qsl(urlsplit(req.url).query, keep_blank_values=True)
    b = parse_qsl(req.body, keep_blank_values=True) if req.body else []
    return [k for k, _ in q + b]


def classify_bucket(req) -> str:
    """按 csic_miss_analysis.md 的 14 桶顺序逐层剥离，返回桶名。"""
    text = req.decoded_text
    for name, pattern in _BUCKETS:
        if pattern.search(text):
            return name
    if any(name.endswith("A") for name in _param_names(req)):
        return "11_param_A_suffix"
    if _WEIRD_TAIL.search(text):
        return "12_weird_tail"
    if _BACKUP_EXT.search(text):
        return "13_backup_ext"
    return "14_residual"


def evaluate() -> dict:
    import numpy as np
    from sklearn.ensemble import HistGradientBoostingClassifier

    anom, _ = parse_requests(CACHE / "anomalousTrafficTest.txt")
    norm_train, _ = parse_requests(CACHE / "normalTrafficTraining.txt")
    norm_test, _ = parse_requests(CACHE / "normalTrafficTest.txt")

    anom_d = _dedup(anom)
    norm_train_d, norm_test_d = _dedup(norm_train), _dedup(norm_test)
    atk_train = [r for i, r in enumerate(anom_d) if i % 2 == 0]
    atk_test = [r for i, r in enumerate(anom_d) if i % 2 == 1]

    names_all = list(feature_names())
    keep = [i for i, n in enumerate(names_all) if n not in DROP_FEATURES]

    def X(rows):
        a = np.array([feature_vector(r) for r in rows], dtype=float)
        return a[:, keep]

    train = atk_train + norm_train_d
    y_train = np.array([1] * len(atk_train) + [0] * len(norm_train_d), dtype=int)
    model = HistGradientBoostingClassifier(
        max_iter=200, max_leaf_nodes=31, learning_rate=0.1, random_state=42
    )
    model.fit(X(train), y_train)

    test = atk_test + norm_test_d
    y_test = np.array([1] * len(atk_test) + [0] * len(norm_test_d), dtype=int)
    scores = model.predict_proba(X(test))[:, 1]
    ops = _operating_points(y_test, scores)
    threshold_01 = ops["0.01"]["threshold"]
    pred_05 = scores >= 0.5
    pred_01 = scores >= threshold_01

    det = Detector()
    rule_hit = np.array([
        _rule_hit(det, r) not in (None, NOISE_RULE) for r in test
    ])
    buckets = [classify_bucket(r) for r in test]

    rows = []
    for name in BUCKET_NAMES:
        idx = [i for i, b in enumerate(buckets) if b == name]
        atk = [i for i in idx if y_test[i] == 1]
        ben = [i for i in idx if y_test[i] == 0]
        missed = [i for i in atk if not rule_hit[i]]
        rows.append({
            "bucket": name,
            "attack_n": len(atk),
            "attack_share": len(atk) / len(atk_test) if atk_test else 0.0,
            "rule_recall": (
                sum(bool(rule_hit[i]) for i in atk) / len(atk) if atk else None
            ),
            "gbdt_recall_05": (
                sum(bool(pred_05[i]) for i in atk) / len(atk) if atk else None
            ),
            "gbdt_recall_fpr1": (
                sum(bool(pred_01[i]) for i in atk) / len(atk) if atk else None
            ),
            "rule_missed_n": len(missed),
            "gbdt_caught_on_missed_05": sum(bool(pred_05[i]) for i in missed),
            "gbdt_caught_on_missed_fpr1": sum(bool(pred_01[i]) for i in missed),
            "benign_n": len(ben),
            "gbdt_fpr_05": (
                sum(bool(pred_05[i]) for i in ben) / len(ben) if ben else None
            ),
            "gbdt_fpr_fpr1": (
                sum(bool(pred_01[i]) for i in ben) / len(ben) if ben else None
            ),
        })

    return {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "evidence_level": "E3-（真实数据，单应用单年代，文件级标签）",
        "rule_count": det.count,
        "rules_fingerprint": det.fingerprint,
        "n_features_used": len(keep),
        "threshold_01": threshold_01,
        "n_test_attack": len(atk_test),
        "n_test_benign": len(norm_test_d),
        "buckets": rows,
        "caveats": [
            "桶正则来自 csic_miss_analysis.md（16 条规则基线的失败模式分桶），按顺序互斥剥离；"
            "当前规则已补上桶 1–9 的多数，规则漏检集中在桶 10–14",
            "与 csic_gbdt_eval 场景 C 同一切分、特征与模型参数；GBDT 为去指纹消融口径",
            "单应用单年代靶机流量，桶占比与补回率不可外推到其他数据集",
        ],
    }


def _pct(value) -> str:
    if value is None:
        return "—"
    return f"{value * 100:.1f}%"


def render_md(r: dict) -> str:
    lines = [
        "# CSIC 2010 × 研判层逐桶复核（GBDT 补回哪些失败模式）",
        "",
        f"> 自动生成于 {r['generated_at']}。证据级别：{r['evidence_level']}。",
        f"> 规则批次：默认 {r['rule_count']} 条 · 指纹 `{r['rules_fingerprint']}`；"
        f"GBDT 特征 {r['n_features_used']} 维（去指纹），FPR≤1% 阈值 {r['threshold_01']:.3f}。",
        "",
        f"测试集：攻击 {r['n_test_attack']}、正常 {r['n_test_benign']}。",
        "",
        "| 桶 | 攻击数 | 占比 | 规则召回 | GBDT 召回@0.5 | GBDT 召回@FPR≤1% | 规则漏检 | 漏检补回@0.5 | 漏检补回@1% | 正常同桶 | GBDT FPR@0.5 | GBDT FPR@1% |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in r["buckets"]:
        lines.append(
            f"| `{row['bucket']}` | {row['attack_n']} "
            f"| {_pct(row['attack_share'])} "
            f"| {_pct(row['rule_recall'])} "
            f"| {_pct(row['gbdt_recall_05'])} "
            f"| {_pct(row['gbdt_recall_fpr1'])} "
            f"| {row['rule_missed_n']} "
            f"| {row['gbdt_caught_on_missed_05']} "
            f"| {row['gbdt_caught_on_missed_fpr1']} "
            f"| {row['benign_n']} "
            f"| {_pct(row['gbdt_fpr_05'])} "
            f"| {_pct(row['gbdt_fpr_fpr1'])} |"
        )
    lines += ["", "## 读表提示", ""]
    lines += [
        "- 桶按 csic_miss_analysis.md 顺序互斥剥离；前 9 桶多为规则已覆盖的载荷变体，"
        "规则漏检集中在 10–14 桶（结构性形态）。",
        "- `漏检补回` 列是规则未命中攻击里被 GBDT 抓到的条数；占比看对应行的规则漏检数。",
        "- 正常同桶数大且 GBDT FPR 高的桶，是该模型误报的主要来源。",
        "",
        "## 结论边界",
        "",
    ]
    lines += ["- " + x for x in r["caveats"]]
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out-md", default="bench/real/csic_bucket_report.md")
    p.add_argument("--out-json", default="bench/real/csic_bucket_report.json")
    args = p.parse_args(argv)
    report = evaluate()
    Path(args.out_json).write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    Path(args.out_md).write_text(render_md(report), encoding="utf-8")
    for row in report["buckets"]:
        if row["attack_n"] or row["benign_n"]:
            print(row["bucket"], row["attack_n"], row["rule_missed_n"],
                  row["gbdt_caught_on_missed_05"], row["gbdt_caught_on_missed_fpr1"],
                  "benign", row["benign_n"])
    print(f"wrote {args.out_json} / {args.out_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
