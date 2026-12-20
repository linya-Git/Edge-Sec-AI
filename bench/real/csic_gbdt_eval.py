"""CSIC 2010 研判层 GBDT 评测：结构性特征能否补规则层的洞。

问题：csic_miss_analysis.md 发现，规则层修完可修载荷变体后（信号命中率 20.0%），
剩余漏检主要是形态异常（参数名变异/值尾杂字符/值域异常/备份扩展名探测）——
这些在正常流量里同样大量出现，正则写不出干净规则。本脚本检验：
**把这些形态做成结构化特征喂 HistGBDT，能补回多少规则漏检、误报代价多大。**

口径与免责：
- CSIC 2010 是 2010 年单应用（tienda1）靶机流量，标签为文件级；结论按 E3- 表述，
  不外推到其他数据或生产环境；
- 攻击只存在于 anomalousTrafficTest（25065 条），无官方训练攻击文件：
  按奇偶索引交替切分 train/test（确定性、不依赖随机种子）；
- 正常侧：normalTrafficTraining（36000）训练、normalTrafficTest（36000）测试；
- 泄漏探针：统计 train/test 间 decoded_text 逐字节重复的条数；
- 特征见 bench/real/csic_features.py（只含结构统计，不含字面词表）；
- 模型参数与 gym_eval 一致：HistGradientBoosting(max_iter=200, max_leaf_nodes=31,
  learning_rate=0.1, random_state=42)；
- 规则层对照在同一测试切分上重算（Detector 当前默认规则），不引用旧报告数字。

用法：
    python3 -m bench.real.csic_gbdt_eval \
        --out-md bench/real/csic_gbdt_report.md \
        --out-json bench/real/csic_gbdt_report.json
"""
from __future__ import annotations

import argparse
import json
import time
from collections import Counter
from pathlib import Path

from bench.real.csic_eval import parse_requests
from bench.real.csic_features import feature_names, feature_vector
from engine.detect.detector import Detector
from engine.ingest.ingest import Alert

CACHE = Path("bench/real/.cache/csic-2010")
NOISE_RULE = "credentials"  # 见 csic_rules_eval.py：Web 流量里的表单噪音规则


def _rule_hit(det, req) -> str | None:
    t = req.decoded_text
    res = det.detect(Alert(0, "web", "high", 0, t, t))
    if res is None:
        return None
    return res.rule


def _dup_probe(train_texts: list[str], test_texts: list[str]) -> dict:
    train_set = set(train_texts)
    dup = sum(1 for t in test_texts if t in train_set)
    return {
        "train_n": len(train_texts),
        "test_n": len(test_texts),
        "exact_dup_in_test": dup,
        "exact_dup_rate": dup / len(test_texts) if test_texts else 0.0,
    }


def _dedup(rows: list) -> list:
    """按 decoded_text 去重，保留首次出现。"""
    seen = set()
    out = []
    for r in rows:
        t = r.decoded_text
        if t not in seen:
            seen.add(t)
            out.append(r)
    return out


def _evaluate_scenario(atk_train, atk_test, norm_train, norm_test,
                       drop_features: tuple[str, ...] = ()) -> dict:
    """在给定切分上训练 HistGBDT、算 GBDT/规则/并集指标与互补性。

    drop_features：从特征向量中剔除的列（消融用，如生成器指纹特征）。
    """
    import numpy as np
    from sklearn.ensemble import HistGradientBoostingClassifier

    names_all = list(feature_names())
    keep = [i for i, n in enumerate(names_all) if n not in drop_features]

    def X(rows):
        a = np.array([feature_vector(r) for r in rows], dtype=float)
        return a[:, keep] if drop_features else a

    train = atk_train + norm_train
    y_train = np.array([1] * len(atk_train) + [0] * len(norm_train), dtype=int)
    test = atk_test + norm_test
    y_test = np.array([1] * len(atk_test) + [0] * len(norm_test), dtype=int)

    model = HistGradientBoostingClassifier(
        max_iter=200, max_leaf_nodes=31, learning_rate=0.1, random_state=42
    )
    t0 = time.perf_counter()
    model.fit(X(train), y_train)
    fit_s = time.perf_counter() - t0

    t0 = time.perf_counter()
    scores = model.predict_proba(X(test))[:, 1]
    predict_s = time.perf_counter() - t0
    pred = scores >= 0.5

    mal, ben = y_test == 1, y_test == 0
    gbdt = {
        "n_test": int(len(y_test)),
        "n_test_attack": int(mal.sum()),
        "n_test_benign": int(ben.sum()),
        "recall": float(pred[mal].mean()),
        "fpr": float(pred[ben].mean()),
        "fit_s": fit_s,
        "predict_ms_per_row": predict_s / len(test) * 1000.0,
    }

    det = Detector()
    rule_pred = np.array([
        (h is not None and h != NOISE_RULE) for h in (_rule_hit(det, r) for r in test)
    ])
    rule_only = {
        "recall": float(rule_pred[mal].mean()),
        "fpr": float(rule_pred[ben].mean()),
    }

    missed_by_rule = mal & ~rule_pred
    n_missed = int(missed_by_rule.sum())
    caught_on_missed = int(pred[missed_by_rule].sum())
    complement = {
        "attacks_missed_by_rule": n_missed,
        "gbdt_caught_on_missed": caught_on_missed,
        "gbdt_recall_on_rule_missed": caught_on_missed / n_missed if n_missed else None,
    }

    union_pred = rule_pred | pred
    union = {
        "recall": float(union_pred[mal].mean()),
        "fpr": float(union_pred[ben].mean()),
    }

    rule_hit_mal = mal & rule_pred
    gbdt_miss_on_rule_hit = int((rule_hit_mal & ~pred).sum())

    rng = np.random.default_rng(42)
    base = gbdt["recall"]
    Xt = X(test)
    used_names = [names_all[i] for i in keep]
    importance = {}
    for j, name in enumerate(used_names):
        Xp = Xt.copy()
        rng.shuffle(Xp[:, j])
        s = model.predict_proba(Xp)[:, 1]
        importance[name] = float(base - (s >= 0.5)[mal].mean())

    return {
        "gbdt": gbdt,
        "rule_only": rule_only,
        "complement": complement,
        "union": union,
        "gbdt_miss_on_rule_hit": gbdt_miss_on_rule_hit,
        "permutation_importance": dict(
            sorted(importance.items(), key=lambda kv: -kv[1])[:10]
        ),
    }


def evaluate() -> dict:
    anom, _ = parse_requests(CACHE / "anomalousTrafficTest.txt")
    norm_train, _ = parse_requests(CACHE / "normalTrafficTraining.txt")
    norm_test, _ = parse_requests(CACHE / "normalTrafficTest.txt")

    # 场景 A：原始数据，攻击按奇偶索引交替切分
    atk_train = [r for i, r in enumerate(anom) if i % 2 == 0]
    atk_test = [r for i, r in enumerate(anom) if i % 2 == 1]
    raw = _evaluate_scenario(atk_train, atk_test, norm_train, norm_test)
    raw["leakage_probe"] = {
        "attack_split": _dup_probe([r.decoded_text for r in atk_train],
                                   [r.decoded_text for r in atk_test]),
        "benign_split": _dup_probe([r.decoded_text for r in norm_train],
                                   [r.decoded_text for r in norm_test]),
    }

    # 场景 B：先按 decoded_text 去重，再奇偶切分攻击
    anom_d = _dedup(anom)
    norm_train_d, norm_test_d = _dedup(norm_train), _dedup(norm_test)
    atk_train_d = [r for i, r in enumerate(anom_d) if i % 2 == 0]
    atk_test_d = [r for i, r in enumerate(anom_d) if i % 2 == 1]
    dedup = _evaluate_scenario(atk_train_d, atk_test_d, norm_train_d, norm_test_d)
    dedup["leakage_probe"] = {
        "attack_split": _dup_probe([r.decoded_text for r in atk_train_d],
                                   [r.decoded_text for r in atk_test_d]),
        "benign_split": _dup_probe([r.decoded_text for r in norm_train_d],
                                   [r.decoded_text for r in norm_test_d]),
    }
    dedup["n_after_dedup"] = {
        "attack": len(anom_d), "attack_before": len(anom),
        "benign_train": len(norm_train_d), "benign_train_before": len(norm_train),
        "benign_test": len(norm_test_d), "benign_test_before": len(norm_test),
    }

    # 消融：去掉生成器指纹特征 param_name_A_suffix
    # （CSIC 攻击生成器给参数名加 A 后缀：攻击 7130 条、正常 0 条，属于数据集
    #  生成痕迹而非可泛化攻击形态；2026-12-20 复核发现）
    dedup_no_fp = _evaluate_scenario(
        atk_train_d, atk_test_d, norm_train_d, norm_test_d,
        drop_features=("param_name_A_suffix",),
    )
    dedup_no_fp["dropped_features"] = ["param_name_A_suffix"]
    dedup_no_fp["n_features_used"] = len(feature_names()) - 1
    dedup_no_fp["leakage_probe"] = dedup["leakage_probe"]

    return {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "evidence_level": "E3-（真实数据，单应用单年代，文件级标签）",
        "n_features": len(feature_names()),
        "raw": raw,
        "dedup": dedup,
        "dedup_no_generator_fingerprint": dedup_no_fp,
        "caveats": [
            "CSIC 2010 单应用单年代靶机流量，正常侧非真实分布；本结果只回答该集上的互补性",
            "攻击文件无官方训练划分，按奇偶索引交替切分；原始口径有 39% 逐字节重复泄漏，"
            "以去重口径为主要结论",
            "param_name_A_suffix 是 CSIC 攻击生成器指纹（攻击侧 7130、正常侧 0），"
            "含它的 88% 召回不代表可泛化能力；去指纹消融口径才是形态特征的真实水平",
            "特征仅含请求结构统计，不含字面词表；但单应用数据集上的结构分布不可外推",
            "模型在正常侧仅用 normalTrafficTraining 训练，未使用正常测试集",
        ],
    }


def _scenario_md(sc: dict, n_features: int) -> str:
    g, ro, c, u = sc["gbdt"], sc["rule_only"], sc["complement"], sc["union"]
    imp_rows = "\n".join(
        f"| `{k}` | {v:+.3f} |" for k, v in sc["permutation_importance"].items()
    )
    lp = sc["leakage_probe"]
    return f"""| 方案 | 召回（攻击） | 误报率（正常） |
| --- | --- | --- |
| 规则层（默认 18 条，排除凭证暴露噪音） | {ro['recall']*100:.1f}% | {ro['fpr']*100:.2f}% |
| GBDT（{n_features} 维结构特征） | {g['recall']*100:.1f}% | {g['fpr']*100:.2f}% |
| 规则 ∪ GBDT | {u['recall']*100:.1f}% | {u['fpr']*100:.2f}% |

- 测试集：攻击 {g['n_test_attack']}、正常 {g['n_test_benign']}
- 互补性：规则未命中（且非噪音规则）的攻击 {c['attacks_missed_by_rule']} 条里，
  GBDT 补回 **{c['gbdt_caught_on_missed']}** 条（{c['gbdt_recall_on_rule_missed']*100:.1f}%）
- 规则已命中的攻击里 GBDT 还漏 {sc['gbdt_miss_on_rule_hit']} 条
- 耗时：训练 {g['fit_s']:.1f}s，推理 {g['predict_ms_per_row']:.2f} ms/条
- 泄漏探针：攻击 test 与 train 逐字节重复 {lp['attack_split']['exact_dup_in_test']} 条
  （{lp['attack_split']['exact_dup_rate']*100:.1f}%）；正常 test 与 train 重复
  {lp['benign_split']['exact_dup_in_test']} 条（{lp['benign_split']['exact_dup_rate']*100:.1f}%）

置换重要性 top10（按测试集召回下降）：

| 特征 | 召回下降 |
| --- | --- |
{imp_rows}"""


def render_md(r: dict) -> str:
    d = r["dedup"]
    nd = d["n_after_dedup"]
    ab = r["dedup_no_generator_fingerprint"]
    return f"""# CSIC 2010 × 研判层 GBDT 结构性特征评测

> 自动生成于 {r['generated_at']}。证据级别：{r['evidence_level']}。
> 检验：把失败模式分析里的结构性桶做成结构化特征喂 HistGBDT，能补多少规则漏检。

## 场景 C：去重 + 去生成器指纹消融（真实形态特征水平，主要结论）

在场景 B 基础上剔除 `param_name_A_suffix`（CSIC 攻击生成器给参数名加 A 后缀：
攻击 7130 条、正常 0 条，是数据集生成痕迹而非可泛化攻击形态）：

{_scenario_md(ab, ab['n_features_used'])}

## 场景 B：去重口径（含生成器指纹）

先按 decoded_text 去重（攻击 {nd['attack_before']}→{nd['attack']}、正常训练
{nd['benign_train_before']}→{nd['benign_train']}、正常测试
{nd['benign_test_before']}→{nd['benign_test']}），再奇偶切分攻击：

{_scenario_md(d, r['n_features'])}

## 场景 A：原始口径（对照，有重复泄漏）

{_scenario_md(r['raw'], r['n_features'])}

## 结论边界

""" + "\n".join("- " + x for x in r["caveats"]) + "\n"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out-md", default="bench/real/csic_gbdt_report.md")
    p.add_argument("--out-json", default="bench/real/csic_gbdt_report.json")
    args = p.parse_args(argv)
    report = evaluate()
    Path(args.out_json).write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    Path(args.out_md).write_text(render_md(report), encoding="utf-8")
    for key in ("raw", "dedup", "dedup_no_generator_fingerprint"):
        sc = report[key]
        print(key, json.dumps({k: sc[k] for k in
                               ("gbdt", "rule_only", "complement", "union")},
                              ensure_ascii=False))
    print(f"wrote {args.out_json} / {args.out_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
