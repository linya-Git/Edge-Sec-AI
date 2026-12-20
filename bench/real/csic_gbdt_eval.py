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
import hashlib
import json
import time
from collections import Counter
from pathlib import Path

from bench.real.csic_eval import parse_requests
from bench.real.csic_features import feature_names, feature_vector
from bench.stats import ci_bounds, wilson_interval
from engine.detect.detector import Detector
from engine.ingest.ingest import Alert

CACHE = Path("bench/real/.cache/csic-2010")
PREVALENCE_ASSUMPTIONS = (0.001, 0.005, 0.01, 0.02, 0.05)
PREVALENCE_BUDGETS = (0.005, 0.01)
TRUE_PREVALENCES = (0.001, 0.005, 0.01, 0.02, 0.05)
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


def _operating_points(y_true, scores, targets=(0.0, 0.01, 0.02, 0.05, 0.10)) -> dict:
    """给定 FPR 上限，取满足上限的最高阈值，返回实际 recall/fpr/阈值。

    阈值由正常侧分数降序排列确定：允许 k=floor(target*n_benign) 个正常误报时，
    阈值取第 k+1 个最高正常分数（k=0 时取最高正常分数之上）。存在并列分数时
    实际 FPR 可能略高于目标，返回的是实际值。
    """
    y = list(y_true)
    s = list(scores)
    ben = sorted((sc for sc, label in zip(s, y) if label == 0), reverse=True)
    mal = [sc for sc, label in zip(s, y) if label == 1]
    if not ben or not mal:
        return {}
    out = {}
    for t in targets:
        k = int(t * len(ben))
        if k >= len(ben):
            threshold = min(s)
        else:
            threshold = ben[k] + 1e-12
        tp = sum(1 for sc in mal if sc >= threshold)
        fp = sum(1 for sc in ben if sc >= threshold)
        out[f"{t:.2f}"] = {
            "threshold": round(threshold, 6),
            "recall": tp / len(mal),
            "fpr": fp / len(ben),
        }
    return out


def _select_threshold(y_true, scores, target: float = 0.01) -> float | None:
    """在验证集上按 FPR 上限选阈值（不含测试集标签）；无两类样本时返回 None。

    返回未舍入阈值（最高允许误报数之外的最小正常分 + 1e-12），避免舍入后
    阈值落到正常分之下、用 `>=` 判定时多算误报。
    """
    y = list(y_true)
    s = list(scores)
    ben = sorted((sc for sc, label in zip(s, y) if label == 0), reverse=True)
    mal = [sc for sc, label in zip(s, y) if label == 1]
    if not ben or not mal:
        return None
    k = int(target * len(ben))
    if k >= len(ben):
        return min(s)
    return ben[k] + 1e-12


def _select_threshold_conservative(y_true, scores, target: float = 0.01) -> float | None:
    """保守阈值：验证折正常误报数的 Wilson 95% 上界不超过目标 FPR。

    普通 _select_threshold 只看验证折点估计（允许 k=floor(target*n) 个误报），
    验证集偏小或分布漂移时测试 FPR 容易越过目标。这里要求验证折误报数的
    区间上界也 ≤ 目标，等价于少放行误报；target<=0 时退化为零误报。
    """
    y = list(y_true)
    s = list(scores)
    ben = sorted((sc for sc, label in zip(s, y) if label == 0), reverse=True)
    mal = [sc for sc, label in zip(s, y) if label == 1]
    if not ben or not mal:
        return None
    if target <= 0:
        k = 0
    else:
        if wilson_interval(0, len(ben))[1] > target:
            return None
        k = 0
        while k + 1 < len(ben) and wilson_interval(k + 1, len(ben))[1] <= target:
            k += 1
    if k >= len(ben):
        return min(s)
    return ben[k] + 1e-12


def _select_threshold_benign(ben_scores, target: float = 0.01,
                             conservative: bool = False) -> float | None:
    """只用目标域正常流量分数选阈值（不需要攻击标签）。

    普通模式允许 k=floor(target*n) 个误报；conservative=True 时要求
    k 的 Wilson 95% 上界不超过 target。无正常样本或目标不可达时返回 None。
    """
    ben = sorted((float(sc) for sc in ben_scores), reverse=True)
    if not ben:
        return None
    if conservative:
        if target <= 0:
            k = 0
        else:
            if wilson_interval(0, len(ben))[1] > target:
                return None
            k = 0
            while k + 1 < len(ben) and wilson_interval(k + 1, len(ben))[1] <= target:
                k += 1
    else:
        k = int(target * len(ben))
    if k >= len(ben):
        return ben[-1]
    return ben[k] + 1e-12


def _select_threshold_quantile(scores, fraction: float) -> float | None:
    """无监督阈值：把未标注流量分数最高的 fraction 比例标为告警。"""
    if not (0.0 < fraction <= 1.0):
        raise ValueError("fraction 必须在 (0, 1] 内")
    ordered = sorted((float(sc) for sc in scores), reverse=True)
    if not ordered:
        return None
    k = max(1, int(round(fraction * len(ordered))))
    return ordered[min(k, len(ordered)) - 1]


def _select_threshold_mixture(scores, labels, attack_share: float,
                              budget: float) -> float | None:
    """按假设流行率 attack_share 加权后的混合分布取分位阈值。

    部署流中攻击占比 π 远低于评测集；把校准样本按类别重加权成 π 的混合流，
    取使“告警占总流量比例”≈ budget 的分数阈值。仅用于模拟低流行率下的
    无监督分位预算；真实部署可直接对未标注流取分位（不需标签）。
    """
    if not (0.0 < attack_share < 1.0):
        raise ValueError("attack_share 必须在 (0, 1) 内")
    if not (0.0 < budget <= 1.0):
        raise ValueError("budget 必须在 (0, 1] 内")
    n_att = sum(1 for y in labels if y == 1)
    n_ben = len(labels) - n_att
    if not n_att or not n_ben:
        return None
    w_att = attack_share / n_att
    w_ben = (1.0 - attack_share) / n_ben
    items = sorted(zip(scores, labels), key=lambda pair: float(pair[0]), reverse=True)
    cum = 0.0
    for score, label in items:
        cum += w_att if label == 1 else w_ben
        if cum >= budget - 1e-12:
            return float(score)
    return float(items[-1][0])


def _precision_at_prevalence(recall: float, fpr: float,
                             prevalence: float) -> float | None:
    """按给定真实流行率 π 计算精确率：πR / (πR + (1-π)FPR)。"""
    if not (0.0 < prevalence < 1.0):
        raise ValueError("prevalence 必须在 (0, 1) 内")
    if not (0.0 <= recall <= 1.0) or not (0.0 <= fpr <= 1.0):
        raise ValueError("recall/fpr 必须在 [0, 1] 内")
    denom = prevalence * recall + (1.0 - prevalence) * fpr
    return prevalence * recall / denom if denom > 0 else None


def _val_protocol(atk_train, norm_train, atk_test, norm_test, X, rule_pred,
                  y_test, target: float = 0.01, salt: str = "val",
                  val_fraction: float | None = None) -> dict | None:
    """验证折选定阈值协议：训练集再切 20% 作验证，选阈值后只在测试集评估。

    现有 operating_points 用测试集标签选阈值（oracle，乐观上界）；这里给出
    真实部署可复现的无泄漏阈值协议，并同时报告同模型在测试集 oracle 阈值下
    的表现，用来分离阈值选择乐观偏差与训练数据减少的影响。
    """
    import numpy as np
    from sklearn.ensemble import HistGradientBoostingClassifier

    if val_fraction is None:
        atk_fit, atk_val = _split_by_key(
            atk_train, lambda r: r.decoded_text, salt=salt)
        ben_fit, ben_val = _split_by_key(
            norm_train, lambda r: r.decoded_text, salt=salt)
    else:
        atk_fit, atk_val = _split_by_fraction(
            atk_train, lambda r: r.decoded_text, val_fraction, salt)
        ben_fit, ben_val = _split_by_fraction(
            norm_train, lambda r: r.decoded_text, val_fraction, salt)
    if not atk_val or not ben_val:
        return None

    train_fit = atk_fit + ben_fit
    y_fit = np.array([1] * len(atk_fit) + [0] * len(ben_fit), dtype=int)
    model = HistGradientBoostingClassifier(
        max_iter=200, max_leaf_nodes=31, learning_rate=0.1, random_state=42
    )
    model.fit(X(train_fit), y_fit)

    val = atk_val + ben_val
    y_val = np.array([1] * len(atk_val) + [0] * len(ben_val), dtype=int)
    val_scores = model.predict_proba(X(val))[:, 1]
    threshold = _select_threshold(y_val, val_scores, target)
    if threshold is None:
        return None

    test_scores = model.predict_proba(X(atk_test + norm_test))[:, 1]
    mal, ben = y_test == 1, y_test == 0

    def at(thr: float, scores=None, rule=None, y=None) -> dict:
        scores = test_scores if scores is None else scores
        rule = rule_pred if rule is None else rule
        y = y_test if y is None else y
        pred = scores >= thr
        union = _union_at_budget(rule, scores, thr, y)
        m, b = y == 1, y == 0
        tp, fp = int(pred[m].sum()), int(pred[b].sum())
        return {
            "recall": float(pred[m].mean()),
            "fpr": float(pred[b].mean()),
            "recall_ci95": ci_bounds(tp, int(m.sum())),
            "fpr_ci95": ci_bounds(fp, int(b.sum())),
            "union_recall": union["recall"],
            "union_fpr": union["fpr"],
            "union_recall_ci95": ci_bounds(union["tp"], union["n_attack"]),
            "union_fpr_ci95": ci_bounds(union["fp"], union["n_benign"]),
            "union_recall_on_rule_missed": union["recall_on_rule_missed"],
        }

    val_pred = val_scores >= threshold
    selected = at(threshold)
    oracle_thr = _select_threshold(y_test, test_scores, target)
    oracle = at(oracle_thr) if oracle_thr is not None else None

    conservative = None
    cons_thr = _select_threshold_conservative(y_val, val_scores, target)
    if cons_thr is not None:
        vp = val_scores >= cons_thr
        conservative = {
            "target_fpr": target,
            "threshold": round(cons_thr, 6),
            "val_recall": float(vp[y_val == 1].mean()),
            "val_fpr": float(vp[y_val == 0].mean()),
            "val_fpr_ci95": ci_bounds(int(vp[y_val == 0].sum()),
                                      int((y_val == 0).sum())),
            "test": at(cons_thr),
        }

    sweep = []
    for t in (0.0, 0.005, 0.01, 0.02, 0.05):
        thr = _select_threshold(y_val, val_scores, t)
        if thr is None:
            continue
        vp = val_scores >= thr
        row = at(thr)
        sweep.append({
            "target_fpr": t,
            "threshold": round(thr, 6),
            "val_recall": float(vp[y_val == 1].mean()),
            "val_fpr": float(vp[y_val == 0].mean()),
            "test_recall": row["recall"],
            "test_fpr": row["fpr"],
            "test_recall_ci95": row["recall_ci95"],
            "test_fpr_ci95": row["fpr_ci95"],
            "union_recall": row["union_recall"],
            "union_fpr": row["union_fpr"],
        })

    target_calibrated = None
    if len(norm_test) >= 100 and len(atk_test) > 0:
        calib_mask = np.array([
            _bucket(r.decoded_text, 100, "target-calib") < 20 for r in norm_test
        ])
        if calib_mask.any() and (~calib_mask).any():
            n_atk = len(atk_test)
            atk_scores = test_scores[:n_atk]
            ben_scores = test_scores[n_atk:]
            calib = ben_scores[calib_mask]
            eval_ben = ben_scores[~calib_mask]
            ev_scores = np.concatenate([atk_scores, eval_ben])
            ev_rule = np.concatenate([
                rule_pred[:n_atk], rule_pred[n_atk:][~calib_mask],
            ])
            ev_y = np.concatenate([
                np.ones(n_atk, dtype=int), np.zeros(len(eval_ben), dtype=int),
            ])
            thr_t = _select_threshold_benign(calib, target)
            if thr_t is not None:
                row = at(thr_t, ev_scores, ev_rule, ev_y)
                thr_c = _select_threshold_benign(calib, target, conservative=True)
                cons_block = None
                if thr_c is not None:
                    c_row = at(thr_c, ev_scores, ev_rule, ev_y)
                    cons_block = {
                        "threshold": round(thr_c, 6),
                        "calib_fpr": float((calib >= thr_c).mean()),
                        "test": c_row,
                    }
                target_calibrated = {
                    "target_fpr": target,
                    "n_calib_benign": int(calib_mask.sum()),
                    "n_eval_benign": int((~calib_mask).sum()),
                    "threshold": round(thr_t, 6),
                    "calib_fpr": float((calib >= thr_t).mean()),
                    "test": row,
                    "conservative": cons_block,
                }

    unsupervised = None
    rows_test = list(atk_test) + list(norm_test)
    if len(rows_test) >= 100:
        calib_mask = np.array([
            _bucket(r.decoded_text, 100, "unsup-calib") < 20 for r in rows_test
        ])
        if calib_mask.any() and (~calib_mask).any():
            calib_scores = test_scores[calib_mask]
            ev_scores = test_scores[~calib_mask]
            ev_rule = rule_pred[~calib_mask]
            ev_y = y_test[~calib_mask]
            budgets = []
            for q in (0.005, 0.01):
                thr = _select_threshold_quantile(calib_scores, q)
                if thr is None:
                    continue
                row = at(thr, ev_scores, ev_rule, ev_y)
                pred = ev_scores >= thr
                tp = int(pred[ev_y == 1].sum())
                fp = int(pred[ev_y == 0].sum())
                budgets.append({
                    "budget_fraction": q,
                    "threshold": round(thr, 6),
                    "flagged_share": float(pred.mean()),
                    "recall": row["recall"],
                    "fpr": row["fpr"],
                    "recall_ci95": row["recall_ci95"],
                    "fpr_ci95": row["fpr_ci95"],
                    "precision": tp / (tp + fp) if (tp + fp) else None,
                    "union_recall": row["union_recall"],
                    "union_fpr": row["union_fpr"],
                })
            calib_y = y_test[calib_mask]
            prevalence_sweep = []
            for pi in PREVALENCE_ASSUMPTIONS:
                for q in PREVALENCE_BUDGETS:
                    thr = _select_threshold_mixture(
                        calib_scores, calib_y, pi, q)
                    if thr is None:
                        continue
                    row = at(thr, ev_scores, ev_rule, ev_y)
                    rec, fpr_v = row["recall"], row["fpr"]
                    prevalence_sweep.append({
                        "prevalence": pi,
                        "budget_fraction": q,
                        "threshold": round(thr, 6),
                        "recall": rec,
                        "fpr": fpr_v,
                        "recall_ci95": row["recall_ci95"],
                        "fpr_ci95": row["fpr_ci95"],
                        "precision_at_prevalence": _precision_at_prevalence(
                            rec, fpr_v, pi),
                        "precision_by_true_prevalence": {
                            f"{pt:.3f}": _precision_at_prevalence(rec, fpr_v, pt)
                            for pt in TRUE_PREVALENCES
                        },
                        "union_recall": row["union_recall"],
                        "union_fpr": row["union_fpr"],
                    })
            low_prevalence = [
                r for r in prevalence_sweep if r["prevalence"] == 0.01
            ]
            if budgets:
                n_eval = len(rows_test) - int(calib_mask.sum())
                n_eval_attack = int((ev_y == 1).sum())
                unsupervised = {
                    "n_calib": int(calib_mask.sum()),
                    "n_eval": n_eval,
                    "attack_share_eval": n_eval_attack / n_eval if n_eval else None,
                    "budgets": budgets,
                    "low_prevalence": low_prevalence,
                    "prevalence_sweep": prevalence_sweep,
                }

    return {
        "salt": salt,
        "val_fraction": val_fraction,
        "target_fpr": target,
        "n_train_attack": len(atk_fit),
        "n_train_benign": len(ben_fit),
        "n_val_attack": len(atk_val),
        "n_val_benign": len(ben_val),
        "threshold": round(threshold, 6),
        "val_recall": float(val_pred[y_val == 1].mean()),
        "val_fpr": float(val_pred[y_val == 0].mean()),
        "test": selected,
        "oracle_on_same_model": (
            {"threshold": round(oracle_thr, 6), **oracle} if oracle else None
        ),
        "conservative": conservative,
        "target_calibrated": target_calibrated,
        "unsupervised": unsupervised,
        "sweep": sweep,
    }


def _union_at_budget(rule_pred, scores, threshold, y_true) -> dict:
    """规则 ∪ (GBDT 分数 ≥ threshold) 在给定阈值下的召回/FPR/补回率。"""
    y = list(y_true)
    union_pred = [
        bool(r) or (float(s) >= float(threshold))
        for r, s in zip(rule_pred, scores)
    ]
    mal = [i for i, label in enumerate(y) if label == 1]
    ben = [i for i, label in enumerate(y) if label == 0]
    missed = [i for i in mal if not rule_pred[i]]
    tp = sum(union_pred[i] for i in mal)
    fp = sum(union_pred[i] for i in ben)
    return {
        "recall": tp / len(mal) if mal else 0.0,
        "fpr": fp / len(ben) if ben else 0.0,
        "tp": tp,
        "fp": fp,
        "n_attack": len(mal),
        "n_benign": len(ben),
        "recall_on_rule_missed": (
            sum(union_pred[i] for i in missed) / len(missed) if missed else None
        ),
    }


def _bucket(key: str, mod: int = 5, salt: str = "") -> int:
    """确定性分桶：sha1(salt + key) mod mod；与文件顺序无关。"""
    digest = hashlib.sha1((salt + "\x00" + key).encode("utf-8")).hexdigest()
    return int(digest, 16) % mod


def _split_by_key(rows: list, key_fn, mod: int = 5, test_bucket: int = 0,
                  salt: str = "") -> tuple[list, list]:
    """按 key 的哈希分桶切分，返回 (train, test)；同一 key 只会落在一侧。"""
    train, test = [], []
    for r in rows:
        if _bucket(key_fn(r), mod, salt) == test_bucket:
            test.append(r)
        else:
            train.append(r)
    return train, test


def _split_by_fraction(rows: list, key_fn, fraction: float, salt: str) -> tuple[list, list]:
    """按 key 哈希把 fraction 比例划为验证折，返回 (fit, val)。"""
    if not (0.0 < fraction < 1.0):
        raise ValueError("fraction 必须在 (0, 1) 内")
    cut = int(round(fraction * 100))
    fit, val = [], []
    for r in rows:
        if _bucket(key_fn(r), 100, salt) < cut:
            val.append(r)
        else:
            fit.append(r)
    return fit, val


def _evaluate_scenario(atk_train, atk_test, norm_train, norm_test,
                       drop_features: tuple[str, ...] = (),
                       with_importance: bool = True,
                       val_study: tuple[tuple[str, float | None], ...] = ()) -> dict:
    """在给定切分上训练 HistGBDT、算 GBDT/规则/并集指标与互补性。

    drop_features：从特征向量中剔除的列（消融用，如生成器指纹特征）。
    """
    import numpy as np
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.metrics import roc_auc_score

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
    n_mal, n_ben = int(mal.sum()), int(ben.sum())
    gbdt_tp, gbdt_fp = int(pred[mal].sum()), int(pred[ben].sum())
    gbdt = {
        "n_test": int(len(y_test)),
        "n_test_attack": n_mal,
        "n_test_benign": n_ben,
        "recall": float(pred[mal].mean()),
        "fpr": float(pred[ben].mean()),
        "recall_ci95": ci_bounds(gbdt_tp, n_mal),
        "fpr_ci95": ci_bounds(gbdt_fp, n_ben),
        "auc": float(roc_auc_score(y_test, scores)),
        "operating_points": _operating_points(y_test, scores),
        "fit_s": fit_s,
        "predict_ms_per_row": predict_s / len(test) * 1000.0,
    }

    det = Detector()
    rule_pred = np.array([
        (h is not None and h != NOISE_RULE) for h in (_rule_hit(det, r) for r in test)
    ])
    rule_tp, rule_fp = int(rule_pred[mal].sum()), int(rule_pred[ben].sum())
    rule_only = {
        "recall": float(rule_pred[mal].mean()),
        "fpr": float(rule_pred[ben].mean()),
        "recall_ci95": ci_bounds(rule_tp, n_mal),
        "fpr_ci95": ci_bounds(rule_fp, n_ben),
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
        "recall_ci95": ci_bounds(int(union_pred[mal].sum()), n_mal),
        "fpr_ci95": ci_bounds(int(union_pred[ben].sum()), n_ben),
    }
    threshold_01 = gbdt["operating_points"]["0.01"]["threshold"]
    union_01 = _union_at_budget(rule_pred, scores, threshold_01, y_test)
    union_01["threshold"] = threshold_01
    union_01["gbdt_recall"] = gbdt["operating_points"]["0.01"]["recall"]
    union_01["gbdt_fpr"] = gbdt["operating_points"]["0.01"]["fpr"]

    rule_hit_mal = mal & rule_pred
    gbdt_miss_on_rule_hit = int((rule_hit_mal & ~pred).sum())

    val_selected = _val_protocol(
        atk_train, norm_train, atk_test, norm_test, X, rule_pred, y_test,
    )

    val_stability: list[dict] = []
    if val_study:
        def _stab_row(salt: str, fraction: float | None, row: dict) -> dict:
            cons = row.get("conservative") or {}
            ct = cons.get("test") or {}
            return {
                "salt": salt,
                "val_fraction": 0.2 if fraction is None else fraction,
                "threshold": row["threshold"],
                "val_fpr": row["val_fpr"],
                "test_recall": row["test"]["recall"],
                "test_fpr": row["test"]["fpr"],
                "test_recall_ci95": row["test"]["recall_ci95"],
                "test_fpr_ci95": row["test"]["fpr_ci95"],
                "conservative_threshold": cons.get("threshold"),
                "conservative_val_fpr": cons.get("val_fpr"),
                "conservative_test_recall": ct.get("recall"),
                "conservative_test_fpr": ct.get("fpr"),
            }

        if val_selected:
            val_stability.append(_stab_row("val", None, val_selected))
        for salt, fraction in val_study:
            row = _val_protocol(
                atk_train, norm_train, atk_test, norm_test, X, rule_pred,
                y_test, salt=salt, val_fraction=fraction,
            )
            if row is not None:
                val_stability.append(_stab_row(salt, fraction, row))

    rng = np.random.default_rng(42)
    base = gbdt["recall"]
    Xt = X(test)
    used_names = [names_all[i] for i in keep]
    importance = {}
    if with_importance:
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
        "union_at_fpr_1pct": union_01,
        "val_selected": val_selected,
        "val_stability": val_stability,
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
        val_study=(
            ("val-2", None), ("val-3", None), ("val-4", None),
            ("val", 0.4), ("val-2", 0.4), ("val-3", 0.4),
            ("val", 0.6), ("val-2", 0.6),
        ),
    )
    dedup_no_fp["dropped_features"] = ["param_name_A_suffix"]
    dedup_no_fp["n_features_used"] = len(feature_names()) - 1
    dedup_no_fp["leakage_probe"] = dedup["leakage_probe"]

    # 跨切分稳健性：去指纹口径下换三种确定性切分，看 73.7%/4.5% 是否只是切分巧合
    norm_all_d = _dedup(norm_train + norm_test)
    robustness = []

    def _compact(name: str, desc: str, atk_tr, atk_te, ben_tr, ben_te):
        sc = _evaluate_scenario(
            atk_tr, atk_te, ben_tr, ben_te,
            drop_features=("param_name_A_suffix",), with_importance=False,
        )
        robustness.append({
            "name": name,
            "description": desc,
            "n_train_attack": len(atk_tr),
            "n_test_attack": len(atk_te),
            "n_train_benign": len(ben_tr),
            "n_test_benign": len(ben_te),
            "gbdt": {
                "recall": sc["gbdt"]["recall"],
                "fpr": sc["gbdt"]["fpr"],
                "auc": sc["gbdt"]["auc"],
                "operating_points": sc["gbdt"]["operating_points"],
            },
            "rule_only": sc["rule_only"],
            "complement": sc["complement"],
            "union": sc["union"],
            "union_at_fpr_1pct": sc["union_at_fpr_1pct"],
            "val_selected": sc.get("val_selected"),
        })

    _compact(
        "parity_swapped",
        "攻击奇偶切分对调（train 奇数 / test 偶数），正常仍为 Training/Test",
        atk_test_d, atk_train_d, norm_train_d, norm_test_d,
    )
    atk_tr_h, atk_te_h = _split_by_key(
        anom_d, lambda r: r.decoded_text, salt="attack")
    ben_tr_h, ben_te_h = _split_by_key(
        norm_all_d, lambda r: r.decoded_text, salt="benign")
    _compact(
        "hash_80_20",
        "按 decoded_text 哈希分桶 80/20（与文件顺序无关），正常侧合并后同法切分",
        atk_tr_h, atk_te_h, ben_tr_h, ben_te_h,
    )
    atk_tr_p, atk_te_p = _split_by_key(
        anom_d, lambda r: r.path, salt="attack-path")
    ben_tr_p, ben_te_p = _split_by_key(
        norm_all_d, lambda r: r.path, salt="benign-path")
    _compact(
        "path_grouped",
        "按 URL 路径哈希分桶 80/20（同一路径不跨 train/test）；"
        "本集正常流量集中在少数端点，test 退化成一个未见端点"
        "（registro.jsp，约 13 个参数 vs 训练端点约 6.6 个），只说明端点外推失效",
        atk_tr_p, atk_te_p, ben_tr_p, ben_te_p,
    )

    return {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "evidence_level": "E3-（真实数据，单应用单年代，文件级标签）",
        "n_features": len(feature_names()),
        "rule_count": Detector().count,
        "rules_fingerprint": Detector().fingerprint,
        "raw": raw,
        "dedup": dedup,
        "dedup_no_generator_fingerprint": dedup_no_fp,
        "robustness": robustness,
        "caveats": [
            "CSIC 2010 单应用单年代靶机流量，正常侧非真实分布；本结果只回答该集上的互补性",
            "攻击文件无官方训练划分，按奇偶索引交替切分；原始口径有 39% 逐字节重复泄漏，"
            "以去重口径为主要结论",
            "param_name_A_suffix 是 CSIC 攻击生成器指纹（攻击侧 7130、正常侧 0），"
            "含它的 88% 召回不代表可泛化能力；去指纹消融口径才是形态特征的真实水平",
            "特征仅含请求结构统计，不含字面词表；但单应用数据集上的结构分布不可外推",
            "跨切分稳健性：奇偶对调与 hash 80/20 与主结论接近，说明不依赖奇偶切分；"
            "path_grouped 退化成未见端点外推（正常流量集中少数端点，test 只有一个未见端点），"
            "指标塌掉，说明结构特征学到的含端点表单形态，不能外推到新端点",
            "模型在正常侧仅用 normalTrafficTraining 训练，未使用正常测试集",
            "固定 FPR 上限工作点的阈值按测试集标签选定，属于乐观上界；"
            "val_selected 为训练集内再切 20% 验证折选阈值、只在测试集评估的无泄漏协议",
            "表内方括号为 95% Wilson 区间，只反映测试集抽样波动，不含数据集选择与切分不确定性；"
            "验证目标 1% 时测试 FPR 区间 [1.31–1.80] 整体高于 1%，目标 0% 时 [0.21–0.43] "
            "也整体高于 0%；保守阈值（要求验证折误报数 Wilson 95% 上界 ≤ 目标）在场景 C 把测试 "
            "FPR 从 1.54% 降到 1.21%（召回 69.0%→67.3%），区间 [1.01–1.44] 仍整体高于 1%，"
            "说明单次验证折选阈值不能保证测试 FPR 落进目标，需要更大验证集或按域重新校准；"
            "换 4 个验证折划分重选阈值（场景 C）：普通阈值测试 FPR 1.24–1.94% 全部超 1%，"
            "保守阈值 0.76–1.21%（2/4 ≤1%，召回 63.9–67.3%）；把验证比例加到 40%/60% 后普通阈值测试 "
            "FPR 仍 1.10–1.51% 全部超 1%、保守阈值 0.83–1.20%，说明漂移主要来自训练/验证正常流量"
            "与测试正常流量的分布差，而不是验证折样本量不足；目标域校准（用目标正常流量 20% 选阈值）"
            "在场景 C 给测试召回 66.3%/FPR 1.02%（95% CI 0.82–1.27，含目标 1%），保守校准 63.2%/0.38%，"
            "说明漂移可由目标域正常基线校准消除，但需要目标域正常样本且召回低于偏乐观的验证阈值；"
            "无监督分位预算（未标注流量 Top 0.5%/1%）在场景 C 召回仅 1.4%/2.3%、FPR 0、精确率 100%，"
            "受测试集攻击占比 45% 的召回上限 q/π 限制；按假设流行率 π=1% 重加权校准流后，Top 1% 分位"
            "预算给场景 C 召回 63.8%/FPR 0.57%（Top 0.5% 36.4%/0.14%），接近目标域校准，但前提是"
            "流行率上界可知，否则 FPR 无保证；假设流行率敏感性（场景 C，Top 1%）：假设 π=0.1% 时"
            "测试 FPR 1.18%/召回 67.3%（真实 π=1% 下估计精确率 36.5%），假设 π=2% 时 FPR 0.14%/召回 "
            "44.8%（真实 π=1% 下精确率 76.0%），假设 π=5% 时阈值饱和到 1.000、召回 20.5%/FPR 0.01%；"
            "低估流行率换召回但 FPR 超预算，高估流行率压 FPR 但召回塌，需要流行率上界而非点估计",
        ],
    }


def _pct_ci(rate: float, ci: list[float], digits: int = 1) -> str:
    return f"{rate*100:.{digits}f}% [{ci[0]*100:.{digits}f}–{ci[1]*100:.{digits}f}]"


def _scenario_md(sc: dict, n_features: int, rule_count: int,
                 show_sweep: bool = False) -> str:
    g, ro, c, u = sc["gbdt"], sc["rule_only"], sc["complement"], sc["union"]
    imp_rows = "\n".join(
        f"| `{k}` | {v:+.3f} |" for k, v in sc["permutation_importance"].items()
    )
    lp = sc["leakage_probe"]
    vs = sc.get("val_selected")
    if vs and vs.get("test"):
        t = vs["test"]
        o = vs.get("oracle_on_same_model")
        oracle_s = (
            f"同模型测试集 oracle 阈值 {o['threshold']:.3f} → "
            f"{o['recall']*100:.1f}% / FPR {o['fpr']*100:.2f}%"
            if o else "同模型 oracle 不可用"
        )
        val_line = (
            f"- 验证折选定阈值（无泄漏）：训练内切 20% 验证（攻击 {vs['n_val_attack']}、"
            f"正常 {vs['n_val_benign']}），验证 FPR {vs['val_fpr']*100:.2f}% 处阈值 "
            f"{vs['threshold']:.3f} → 测试召回 {_pct_ci(t['recall'], t['recall_ci95'])} / "
            f"FPR {_pct_ci(t['fpr'], t['fpr_ci95'], 2)}（{oracle_s}）\n"
            f"- 并集@验证阈值：召回 {_pct_ci(t['union_recall'], t['union_recall_ci95'])} / "
            f"FPR {_pct_ci(t['union_fpr'], t['union_fpr_ci95'], 2)}；补回规则漏检 "
            f"{t['union_recall_on_rule_missed']*100:.1f}%"
        )
    else:
        val_line = "- 验证折选定阈值：验证折缺一类样本，未计算"
    if vs and vs.get("conservative"):
        cons = vs["conservative"]
        ct = cons["test"]
        val_line += (
            f"\n- 验证折保守阈值（验证 FPR Wilson 95% 上界 ≤ 目标 {cons['target_fpr']*100:.1f}%）："
            f"阈值 {cons['threshold']:.3f}，验证召回 {cons['val_recall']*100:.1f}% / "
            f"FPR {cons['val_fpr']*100:.2f}%（上界 {cons['val_fpr_ci95'][1]*100:.2f}%）→ "
            f"测试召回 {_pct_ci(ct['recall'], ct['recall_ci95'])} / "
            f"FPR {_pct_ci(ct['fpr'], ct['fpr_ci95'], 2)}，并集 "
            f"{_pct_ci(ct['union_recall'], ct['union_recall_ci95'])} / "
            f"FPR {_pct_ci(ct['union_fpr'], ct['union_fpr_ci95'], 2)}"
        )
    if vs and vs.get("target_calibrated"):
        tc = vs["target_calibrated"]
        tt = tc["test"]
        val_line += (
            f"\n- 目标域校准（用测试正常流量内 20% 校准阈值，其余正常 + 全部攻击评估；"
            f"校准正常 {tc['n_calib_benign']}、评估正常 {tc['n_eval_benign']}）："
            f"阈值 {tc['threshold']:.3f}（校准 FPR {tc['calib_fpr']*100:.2f}%）→ "
            f"测试召回 {_pct_ci(tt['recall'], tt['recall_ci95'])} / "
            f"FPR {_pct_ci(tt['fpr'], tt['fpr_ci95'], 2)}，并集 "
            f"{_pct_ci(tt['union_recall'], tt['union_recall_ci95'])} / "
            f"FPR {_pct_ci(tt['union_fpr'], tt['union_fpr_ci95'], 2)}"
        )
        if tc.get("conservative"):
            cc = tc["conservative"]
            ct = cc["test"]
            val_line += (
                f"；保守阈值 {cc['threshold']:.3f} → 召回 "
                f"{_pct_ci(ct['recall'], ct['recall_ci95'])} / "
                f"FPR {_pct_ci(ct['fpr'], ct['fpr_ci95'], 2)}"
            )
    if vs and vs.get("unsupervised"):
        un = vs["unsupervised"]
        parts = []
        for b in un["budgets"]:
            prec = b["precision"]
            prec_s = f"{prec*100:.1f}%" if prec is not None else "—"
            parts.append(
                f"Top {b['budget_fraction']*100:.1f}% → 召回 "
                f"{_pct_ci(b['recall'], b['recall_ci95'])} / "
                f"FPR {_pct_ci(b['fpr'], b['fpr_ci95'], 2)} / 精确率 {prec_s}"
            )
        val_line += (
            f"\n- 无监督告警预算（未标注流量内 20% 校准分位阈值、80% 评估；"
            f"评估攻击占比 {un['attack_share_eval']*100:.1f}%）：" + "；".join(parts)
        )
        lowp = un.get("low_prevalence") or []
        if lowp:
            lp_parts = []
            for b in lowp:
                prec = b.get("precision_at_prevalence")
                prec_s = f"{prec*100:.1f}%" if prec is not None else "—"
                lp_parts.append(
                    f"π={b['prevalence']*100:.0f}% / Top {b['budget_fraction']*100:.1f}% "
                    f"→ 召回 {_pct_ci(b['recall'], b['recall_ci95'])} / "
                    f"FPR {_pct_ci(b['fpr'], b['fpr_ci95'], 2)} / 估计精确率 {prec_s}"
                )
            val_line += (
                "\n- 低流行率模拟（按假设流行率重加权校准流分位阈值，同一评估集）："
                + "；".join(lp_parts)
            )
    prevalence_md = ""
    if vs and vs.get("unsupervised"):
        ps = vs["unsupervised"].get("prevalence_sweep") or []
        if ps:
            cols = TRUE_PREVALENCES
            header = " | ".join(
                f"精确率@真实π={p*100:g}%" for p in cols)
            sep = " | ".join("---" for _ in cols)
            prows = []
            for row in ps:
                precs = row.get("precision_by_true_prevalence") or {}
                cells = []
                for p in cols:
                    v = precs.get(f"{p:.3f}")
                    cells.append(f"{v*100:.1f}%" if v is not None else "—")
                prows.append(
                    f"| {row['prevalence']*100:g}% "
                    f"| Top {row['budget_fraction']*100:.1f}% "
                    f"| {row['threshold']:.3f} "
                    f"| {_pct_ci(row['recall'], row['recall_ci95'])} "
                    f"| {_pct_ci(row['fpr'], row['fpr_ci95'], 2)} "
                    "| " + " | ".join(cells) + " |"
                )
            prevalence_md = (
                "\n\n低流行率假设敏感性（阈值按假设 π 在 20% 校准流选，"
                "召回/FPR 在同一 80% 评估集；精确率按不同真实 π 换算）：\n\n"
                f"| 假设 π | Top 预算 | 阈值 | 召回 | FPR | {header} |\n"
                f"| --- | --- | --- | --- | --- | {sep} |\n"
                + "\n".join(prows)
            )
    sweep_md = ""
    if show_sweep and vs and vs.get("sweep"):
        rows = "\n".join(
            f"| {row['target_fpr']*100:.1f}% | {row['threshold']:.3f} "
            f"| {row['val_recall']*100:.1f}% / {row['val_fpr']*100:.2f}% "
            f"| {_pct_ci(row['test_recall'], row['test_recall_ci95'])} / "
            f"{_pct_ci(row['test_fpr'], row['test_fpr_ci95'], 2)} "
            f"| {row['union_recall']*100:.1f}% / {row['union_fpr']*100:.2f}% |"
            for row in vs["sweep"]
        )
        sweep_md = (
            "\n\n验证折阈值目标扫描（阈值只在验证折选，测试集只看结果）：\n\n"
            "| 验证目标 FPR | 阈值 | 验证召回/FPR | 测试召回/FPR | 测试并集召回/FPR |\n"
            "| --- | --- | --- | --- | --- |\n" + rows
        )
    stability_md = ""
    if sc.get("val_stability"):
        srows = "\n".join(
            f"| `{row['salt']}` | {row['val_fraction']*100:.0f}% "
            f"| {row['threshold']:.3f} | {row['val_fpr']*100:.2f}% "
            f"| {_pct_ci(row['test_recall'], row['test_recall_ci95'])} / "
            f"{_pct_ci(row['test_fpr'], row['test_fpr_ci95'], 2)} "
            + (
                f"| {row['conservative_threshold']:.3f} | "
                f"{row['conservative_test_recall']*100:.1f}% / "
                f"{row['conservative_test_fpr']*100:.2f}% |"
                if row.get("conservative_threshold") is not None else "| — | — |"
            )
            for row in sc["val_stability"]
        )
        stability_md = (
            "\n\n验证折稳定性（换验证折划分与比例重选阈值，同一模型切分与同一测试集）：\n\n"
            "| 验证折 | 验证比例 | 普通阈值 | 验证 FPR | 测试召回/FPR（95% CI） "
            "| 保守阈值 | 保守测试召回/FPR |\n"
            "| --- | --- | --- | --- | --- | --- | --- |\n" + srows
        )
    return f"""| 方案 | 召回（攻击） | 误报率（正常） |
| --- | --- | --- |
| 规则层（默认 {rule_count} 条，排除凭证暴露噪音） | {_pct_ci(ro['recall'], ro['recall_ci95'])} | {_pct_ci(ro['fpr'], ro['fpr_ci95'], 2)} |
| GBDT（{n_features} 维结构特征） | {_pct_ci(g['recall'], g['recall_ci95'])} | {_pct_ci(g['fpr'], g['fpr_ci95'], 2)} |
| 规则 ∪ GBDT | {_pct_ci(u['recall'], u['recall_ci95'])} | {_pct_ci(u['fpr'], u['fpr_ci95'], 2)} |

- 测试集：攻击 {g['n_test_attack']}、正常 {g['n_test_benign']}；括号内为 95% Wilson 区间
- AUC：{g['auc']:.3f}；固定 FPR 上限工作点（GBDT 阈值）：
  FPR=0 → 召回 {g['operating_points']['0.00']['recall']*100:.1f}%；
  FPR≤1% → {g['operating_points']['0.01']['recall']*100:.1f}%（阈值 {g['operating_points']['0.01']['threshold']:.3f}）；
  FPR≤5% → {g['operating_points']['0.05']['recall']*100:.1f}%（阈值 {g['operating_points']['0.05']['threshold']:.3f}）
- 并集（规则 ∪ GBDT@FPR≤1%）：召回 {sc['union_at_fpr_1pct']['recall']*100:.1f}% /
  FPR {sc['union_at_fpr_1pct']['fpr']*100:.2f}%；规则漏检攻击补回
  {sc['union_at_fpr_1pct']['recall_on_rule_missed']*100:.1f}%
{val_line}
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
{imp_rows}{sweep_md}{stability_md}{prevalence_md}"""


def _robustness_md(rows: list[dict]) -> str:
    if not rows:
        return "（未跑跨切分稳健性）"
    lines = [
        "| 切分 | GBDT 召回 | GBDT FPR | AUC | FPR≤1% 召回（oracle） | 验证阈值召回 | 验证阈值并集 | 规则召回 | 并集召回@FPR≤1% | 补回率（规则漏检） | 攻击 test | 正常 test |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in rows:
        comp = row["complement"]["gbdt_recall_on_rule_missed"]
        comp_s = f"{comp*100:.1f}%" if comp is not None else "—"
        op = row["gbdt"].get("operating_points", {}).get("0.01")
        op_s = f"{op['recall']*100:.1f}%" if op else "—"
        u01 = row.get("union_at_fpr_1pct")
        u01_s = f"{u01['recall']*100:.1f}%" if u01 else "—"
        vs = (row.get("val_selected") or {}).get("test")
        vs_recall = f"{vs['recall']*100:.1f}%" if vs else "—"
        vs_union = f"{vs['union_recall']*100:.1f}%" if vs else "—"
        lines.append(
            f"| `{row['name']}` | {row['gbdt']['recall']*100:.1f}% "
            f"| {row['gbdt']['fpr']*100:.2f}% "
            f"| {row['gbdt'].get('auc', 0):.3f} "
            f"| {op_s} "
            f"| {vs_recall} "
            f"| {vs_union} "
            f"| {row['rule_only']['recall']*100:.1f}% "
            f"| {u01_s} "
            f"| {comp_s} "
            f"| {row['n_test_attack']} | {row['n_test_benign']} |"
        )
    lines.append("")
    for row in rows:
        lines.append(f"- `{row['name']}`：{row['description']}")
    return "\n".join(lines)


def render_md(r: dict) -> str:
    d = r["dedup"]
    nd = d["n_after_dedup"]
    ab = r["dedup_no_generator_fingerprint"]
    rc = r["rule_count"]
    return f"""# CSIC 2010 × 研判层 GBDT 结构性特征评测

> 自动生成于 {r['generated_at']}。证据级别：{r['evidence_level']}。
> 规则批次：默认 {rc} 条 · 指纹 `{r.get('rules_fingerprint', '—')}`。
> 检验：把失败模式分析里的结构性桶做成结构化特征喂 HistGBDT，能补多少规则漏检。

## 场景 C：去重 + 去生成器指纹消融（真实形态特征水平，主要结论）

在场景 B 基础上剔除 `param_name_A_suffix`（CSIC 攻击生成器给参数名加 A 后缀：
攻击 7130 条、正常 0 条，是数据集生成痕迹而非可泛化攻击形态）：

{_scenario_md(ab, ab['n_features_used'], rc, show_sweep=True)}

## 跨切分稳健性（去指纹口径）

换三种确定性切分复跑，检验 73.7%/4.5% 是否依赖奇偶切分：

{_robustness_md(r.get('robustness', []))}

## 场景 B：去重口径（含生成器指纹）

先按 decoded_text 去重（攻击 {nd['attack_before']}→{nd['attack']}、正常训练
{nd['benign_train_before']}→{nd['benign_train']}、正常测试
{nd['benign_test_before']}→{nd['benign_test']}），再奇偶切分攻击：

{_scenario_md(d, r['n_features'], rc)}

## 场景 A：原始口径（对照，有重复泄漏）

{_scenario_md(r['raw'], r['n_features'], rc)}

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
                               ("gbdt", "rule_only", "complement", "union",
                                "union_at_fpr_1pct")},
                              ensure_ascii=False))
    for row in report.get("robustness", []):
        print("robustness", row["name"], json.dumps(
            {k: row[k] for k in ("gbdt", "rule_only", "complement", "union",
                                 "union_at_fpr_1pct")},
            ensure_ascii=False))
    print(f"wrote {args.out_json} / {args.out_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
