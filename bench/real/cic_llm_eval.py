"""CIC-IDS2018 研判层基线评测（LLM 腿，A4 对照）。

问题（蓝图 A4）：同一真实数据集，「GBDT 监督」与「LLM 零样本」两条路线各跑一遍，
若 GBDT 召回 ≥ LLM，则模型底座线微调工作量可省。

协议：
- 复用 cic_data.build_dataset / temporal_split，得到与 GBDT 腿**完全相同**的
  时间 80/20 切分（同一 test_idx），保证同集同口径。
- 从测试集按类别各抽若干条（攻击/正常分别抽，召回/FPR 是类条件率，抽样比例不影响
  其期望，只影响方差），把 78 维 flow 特征序列化成文本，喂 Qwen2.5-Coder-0.5B-Instruct。
- 用**约束式打分**而非自由生成：单次前向，取「 ATTACK」与「 NORMAL」两个单 token
  的下一 token logits 做二分类 softmax，阈值 0.5。一次前向/样本，可复现、可比延迟。
- LLM 默认**零样本、未微调**；给 `--adapter` 时合并 LoRA 权重（训练侧见 adapter 的
  train_meta.json）。零样本腿与 GBDT 是不同训练投入的对照，方法口径与证据等级必须写明
  （`method_label()` / `evidence_level()`）；本评测回答「现成 LLM 值不值得押」，
  微调腿回答「有限算力微调后的样子」。

用法：
  .venv-rkllm/bin/python -m bench.real.cic_llm_eval \
    --csv bench/real/.cache/cic-ids2018/Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv \
    --attack-samples 300 --benign-samples 300 \
    --out-json bench/real/ids_llm_report.json --out-md bench/real/ids_llm_report.md
"""
import argparse
import csv
import json
import math
import platform
import random
import sys
import time
from pathlib import Path

import numpy as np

try:
    from bench.real.cic_data import build_dataset, temporal_split
    from bench.real.cic_eval import metrics
except ImportError:  # 直接跑脚本时
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from bench.real.cic_data import build_dataset, temporal_split
    from bench.real.cic_eval import metrics

DEFAULT_CSV = (
    "bench/real/.cache/cic-ids2018/"
    "Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv"
)


def method_label(tuned: bool) -> str:
    """方法口径：零样本与 LoRA 微调不能共用一句，否则证据等级与报告抬头会写错。"""
    return "LLM LoRA 微调" if tuned else "LLM 零样本"


def evidence_level(tuned: bool) -> str:
    return f"E3-（真实数据，单日单类，测试集抽样，{method_label(tuned)}）"


DEFAULT_MODEL = (
    "/home/linya/.cache/huggingface/hub/"
    "models--Qwen--Qwen2.5-Coder-0.5B-Instruct/snapshots/"
    "ea3f2471cf1b1f0db85067f1ef93848e38e88c25"
)
ATTACK_LABEL = " ATTACK"  # 单个 token
BENIGN_LABEL = " NORMAL"  # 单个 token（Benign 同义，避免 " BENIGN" 被切成两 token）
SYSTEM_PROMPT = (
    "You are a network intrusion detection classifier. "
    "You classify one network flow as either ATTACK or NORMAL."
)


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--csv", action="append", help="可多次给；默认取缓存里的首个日文件")
    p.add_argument("--train-frac", type=float, default=0.8)
    p.add_argument("--attack-samples", type=int, default=300, help="测试集中抽多少条攻击样本")
    p.add_argument("--benign-samples", type=int, default=300, help="测试集中抽多少条正常样本")
    p.add_argument("--model", default=DEFAULT_MODEL)
    p.add_argument("--adapter", default=None, help="LoRA adapter 目录；给了就合并后评测")
    p.add_argument(
        "--short-names",
        action="store_true",
        help="特征名用 f1..fN（数值不变，token 约减半；微调腿与零样本腿须同格式）",
    )
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--threshold", type=float, default=0.5)
    p.add_argument("--out-json", default="bench/real/ids_llm_report.json")
    p.add_argument("--out-md", default="bench/real/ids_llm_report.md")
    return p.parse_args(argv)


def read_feature_names(csv_path):
    """取特征列名，顺序与 cic_data.read_layout 的 feat_idx 一致（表头顺序去掉时间戳/标签）。"""
    with open(csv_path, newline="", encoding="utf-8", errors="replace") as f:
        header = next(csv.reader(f))
    drop = {"Timestamp", "Label"}
    return [name for name in header if name not in drop]


def short_feature_names(names):
    """f1..fN：只换展示名，不改顺序与数值，便于 CPU 微调把 token 压到一半。"""
    return [f"f{i + 1}" for i in range(len(names))]


def _fmt(value):
    if value is None or (isinstance(value, float) and math.isnan(value)):
        return "nan"
    return f"{value:.4g}"


def _pct(value):
    return "—" if value is None else f"{value:.4f}"


def serialize_row(row, names):
    return "; ".join(f"{name}={_fmt(v)}" for name, v in zip(names, row))


def build_prompt(tokenizer, names, row):
    features = serialize_row(row, names)
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": (
                "Classify this network flow. Features are numeric flow statistics.\n"
                f"{features}\n"
                "Answer with exactly one word: ATTACK or NORMAL."
            ),
        },
    ]
    return tokenizer.apply_chat_template(
        messages, tokenize=False, add_generation_prompt=True
    )


def label_token_ids(tokenizer):
    attack = tokenizer.encode(ATTACK_LABEL, add_special_tokens=False)
    benign = tokenizer.encode(BENIGN_LABEL, add_special_tokens=False)
    if len(attack) != 1 or len(benign) != 1:
        raise SystemExit(
            f"标签必须是单 token：{ATTACK_LABEL!r}->{attack} {BENIGN_LABEL!r}->{benign}"
        )
    return attack[0], benign[0]


def score_batch(model, tokenizer, prompts, attack_id, benign_id):
    """对一个 prompt 做单次前向，返回 P(attack) 与 prompt token 数。"""
    import torch

    enc = tokenizer(prompts, return_tensors="pt")
    with torch.inference_mode():
        logits = model(**enc).logits[:, -1, :]
        pair = torch.stack([logits[0, attack_id], logits[0, benign_id]])
        probs = torch.softmax(pair.float(), dim=0)
    return float(probs[0]), int(enc["input_ids"].shape[1])


def sample_indices(test_idx, y, n_attack, n_benign, rng):
    test_idx = np.asarray(test_idx)
    attack_pool = test_idx[y[test_idx] == 1]
    benign_pool = test_idx[y[test_idx] == 0]
    take_a = min(n_attack, len(attack_pool))
    take_b = min(n_benign, len(benign_pool))
    picks = list(rng.sample(list(attack_pool), take_a)) + list(
        rng.sample(list(benign_pool), take_b)
    )
    rng.shuffle(picks)
    return picks, len(attack_pool), len(benign_pool)


def _auc(y_true, scores):
    """Mann-Whitney U 形式的 ROC AUC（逐对比较，样本量小，O(n^2) 可接受）。"""
    y = np.asarray(y_true)
    s = np.asarray(scores)
    pos = s[y == 1]
    neg = s[y == 0]
    if len(pos) == 0 or len(neg) == 0:
        return None
    wins = 0.0
    for p in pos:
        wins += float((p > neg).sum()) + 0.5 * float((p == neg).sum())
    return wins / (len(pos) * len(neg))


def recall_at_fpr(y_true, scores, target_fpr):
    """在给定 FPR 上限内能达到的最大 recall（阈值扫描）。无满足点返回 None。"""
    y = np.asarray(y_true)
    s = np.asarray(scores)
    n_pos = int((y == 1).sum())
    n_neg = int((y == 0).sum())
    if n_pos == 0 or n_neg == 0:
        return None
    best = None
    for thr in np.unique(s):
        pred = s >= thr
        fp = int((pred & (y == 0)).sum())
        tp = int((pred & (y == 1)).sum())
        if fp / n_neg <= target_fpr:
            rec = tp / n_pos
            if best is None or rec > best:
                best = rec
    return best


def discrimination_summary(y_true, scores, targets=(0.034, 0.05, 0.10, 0.20)):
    """AUC + 若干 FPR 上限下的最佳 recall，用于和 GBDT 工作点同口径对照。"""
    return {
        "auc": _auc(y_true, scores),
        "recall_at_fpr": {
            f"fpr<={t:.3f}": recall_at_fpr(y_true, scores, t) for t in targets
        },
    }


def main(argv=None):
    args = parse_args(argv)
    from transformers import AutoModelForCausalLM, AutoTokenizer
    import torch

    torch.set_num_threads(max(1, min(8, torch.get_num_threads())))

    csv_paths = args.csv or [DEFAULT_CSV]
    t0 = time.time()
    X, y, ts, stats = build_dataset(csv_paths)
    load_s = time.time() - t0
    if len(y) == 0:
        print("没有读到数据", file=sys.stderr)
        return 2
    names = read_feature_names(csv_paths[0])
    if args.short_names:
        names = short_feature_names(names)
    if len(names) != X.shape[1]:
        raise SystemExit(f"特征名 {len(names)} 与数据维度 {X.shape[1]} 不一致")

    train_idx, test_idx = temporal_split(ts, args.train_frac)
    rng = random.Random(args.seed)
    picks, n_attack_pool, n_benign_pool = sample_indices(
        test_idx, y, args.attack_samples, args.benign_samples, rng
    )

    print(f"loading model: {args.model}", file=sys.stderr)
    t1 = time.time()
    tokenizer = AutoTokenizer.from_pretrained(args.model)
    model = AutoModelForCausalLM.from_pretrained(args.model, dtype=torch.float32)
    if args.adapter:
        from peft import PeftModel

        model = PeftModel.from_pretrained(model, args.adapter)
        model = model.merge_and_unload()
    model.eval()
    model_load_s = time.time() - t1
    attack_id, benign_id = label_token_ids(tokenizer)

    y_true, y_pred, p_attack, latencies, ptoks = [], [], [], [], []
    t2 = time.time()
    for i, idx in enumerate(picks):
        prompt = build_prompt(tokenizer, names, X[idx])
        ft0 = time.perf_counter()
        p, ntok = score_batch(model, tokenizer, prompt, attack_id, benign_id)
        latencies.append((time.perf_counter() - ft0) * 1000)
        ptoks.append(ntok)
        y_true.append(int(y[idx]))
        p_attack.append(p)
        y_pred.append(1 if p >= args.threshold else 0)
        if (i + 1) % 50 == 0:
            print(f"  scored {i + 1}/{len(picks)}", file=sys.stderr)
    infer_s = time.time() - t2

    m = metrics(y_true, y_pred)
    lat_arr = np.asarray(latencies)
    tok_arr = np.asarray(ptoks)
    pa = np.asarray(p_attack)
    ya = np.asarray(y_true)

    def _dist(values):
        return {
            "n": int(len(values)),
            "min": float(values.min()) if len(values) else None,
            "p25": float(np.percentile(values, 25)) if len(values) else None,
            "p50": float(np.percentile(values, 50)) if len(values) else None,
            "p75": float(np.percentile(values, 75)) if len(values) else None,
            "max": float(values.max()) if len(values) else None,
            "mean": float(values.mean()) if len(values) else None,
        }

    score_distribution = {
        "p_attack_all": _dist(pa),
        "p_attack_attack": _dist(pa[ya == 1]),
        "p_attack_benign": _dist(pa[ya == 0]),
        "pred_positive_rate": float(np.mean(np.asarray(y_pred))) if len(y_pred) else None,
    }

    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "environment": {
            "python": platform.python_version(),
            "torch": torch.__version__,
            "transformers": __import__("transformers").__version__,
            "numpy": np.__version__,
            "machine": platform.machine(),
            "device": "cpu",
        },
        "model": {
            "path": args.model,
            "name": "Qwen2.5-Coder-0.5B-Instruct",
            "dtype": "float32",
            "method": "constrained binary scoring (single forward, ATTACK vs NORMAL token logits)",
            "attack_token": {"text": ATTACK_LABEL, "id": attack_id},
            "benign_token": {"text": BENIGN_LABEL, "id": benign_id},
            "threshold": args.threshold,
            "tuning": (
                "LoRA 微调（CIC-IDS2018 temporal 训练侧，见 adapter 的 train_meta.json）"
                if args.adapter
                else "zero-shot, 未微调"
            ),
            "adapter": args.adapter,
            "feature_names": "short (f1..fN)" if args.short_names else "full",
        },
        "data": {"files": csv_paths, "stats": stats, "load_s": load_s},
        "split": {
            "protocol": f"temporal {args.train_frac:.2f}/{1 - args.train_frac:.2f}（与 GBDT 腿同一 test_idx）",
            "test_rows": int(len(test_idx)),
            "test_attack": int(y[test_idx].sum()),
            "test_benign": int((y[test_idx] == 0).sum()),
        },
        "sampling": {
            "seed": args.seed,
            "requested": {"attack": args.attack_samples, "benign": args.benign_samples},
            "available": {"attack": int(n_attack_pool), "benign": int(n_benign_pool)},
            "scored": {"total": len(picks), "attack": int(sum(y_true)), "benign": int(len(y_true) - sum(y_true))},
            "note": "攻击/正常分类别抽样；recall 与 FPR 为类条件率，抽样比例不影响其期望，只影响方差",
        },
        "metrics_test_sample": m,
        "score_distribution": score_distribution,
        "discrimination": discrimination_summary(y_true, p_attack),
        "timing": {
            "model_load_s": model_load_s,
            "infer_all_s": infer_s,
            "per_sample_ms": {
                "n": int(len(lat_arr)),
                "p50": float(np.percentile(lat_arr, 50)),
                "p95": float(np.percentile(lat_arr, 95)),
                "max": float(lat_arr.max()),
                "mean": float(lat_arr.mean()),
            },
            "prompt_tokens": {
                "min": int(tok_arr.min()),
                "p50": float(np.percentile(tok_arr, 50)),
                "max": int(tok_arr.max()),
            },
        },
        "gbdt_reference": {
            "default": {"recall": 0.4781, "fpr": 0.0342, "source": "bench/real/ids_report.json"},
            "balanced": {"recall": 0.6449, "fpr": 0.2277, "source": "bench/real/ids_report_balanced.json"},
            "note": (
                "GBDT 监督训练于 train 划分，在完整测试集上评测；"
                f"LLM 为测试集抽样、{method_label(bool(args.adapter))}"
            ),
        },
        "caveats": [
            (
                "LLM 为 LoRA 微调，训练只用了 CIC temporal 训练侧的平衡抽样子集（规模见 adapter "
                "train_meta.json），不是全量训练；属有限算力微调，未验证更大预算"
                if args.adapter
                else "LLM 为零样本、未微调；GBDT 为监督训练。不是同等训练投入下的对照，"
                "只回答「现成 LLM 值不值得押」"
            ),
            (
                "特征名用 f1..fN，数值与顺序不变；零样本对照腿须用 --short-names 同格式重跑，"
                "否则两条 LLM 腿的 prompt 不同"
                if args.short_names
                else "特征名用完整列名，prompt 较长（约 700+ token）"
            ),
            "单个日文件、单一攻击类（Infilteration），不能外推全数据集",
            "测试集抽样评测，样本量有限，指标有抽样方差；recall/FPR 为类条件率",
            "LLM prompt 里数值特征未归一化、未做特征工程；0.5B 代码模型在此预算下的数值推理能力有限，属预期",
            "x86 CPU float32 前向，延迟不代表 RK3588 NPU；本评测不评板端性能",
            "只评研判层（数值 flow 特征 → attack/benign），不喂检测层",
        ],
        "comparison": f"{method_label(bool(args.adapter))} vs 监督 GBDT",
        "evidence_level": evidence_level(bool(args.adapter)),
    }

    Path(args.out_json).write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    Path(args.out_md).write_text(render_md(report), encoding="utf-8")
    print(json.dumps(m, ensure_ascii=False, indent=2))
    print(
        f"latency p50={report['timing']['per_sample_ms']['p50']:.1f}ms "
        f"p95={report['timing']['per_sample_ms']['p95']:.1f}ms; "
        f"wrote {args.out_json} / {args.out_md}"
    )
    return 0


def render_md(r):
    m = r["metrics_test_sample"]
    s = r["sampling"]
    t = r["timing"]
    files = "\n".join("- `" + f + "`" for f in r["data"]["files"])
    g = r["gbdt_reference"]
    disc = r["discrimination"]
    auc = disc["auc"] if disc["auc"] is not None else float("nan")
    raf = disc["recall_at_fpr"]
    return f"""# CIC-IDS2018 研判层基线（LLM 腿，A4 对照）

> 自动生成于 {r['generated_at']}。证据级别：{r['evidence_level']}。
> {r['comparison']}，同一时间切分的同一测试集（抽样）。不是生产效果。

## 数据

{files}

- 行数：{r['data']['stats']['rows_read']}；标签：{json.dumps(r['data']['stats']['labels'], ensure_ascii=False)}
- 测试集：{r['split']['test_rows']} 行（attack {r['split']['test_attack']} / benign {r['split']['test_benign']}）
- 抽样评测：攻击 {s['scored']['attack']} + 正常 {s['scored']['benign']} = {s['scored']['total']} 条（seed={s['seed']}）

## 模型

`{r['model']['name']}`，{r['model']['dtype']}，{r['model']['tuning']}。
方法：{r['model']['method']}；阈值 {r['model']['threshold']}。

## 测试集抽样指标

| recall | FPR | precision* | accuracy* |
| --- | --- | --- | --- |
| {m['recall']:.4f} | {m['false_positive_rate']:.4f} | {m['precision']:.4f} | {m['accuracy']:.4f} |

混淆矩阵（抽样集）：TP={m['confusion']['tp']} TN={m['confusion']['tn']} FP={m['confusion']['fp']} FN={m['confusion']['fn']}

注：precision/accuracy 依赖抽样时的类别比例，仅作参考；A4 决策看 **recall 与 FPR**（类条件率）。
预测为正类（ATTACK）比例：{r['score_distribution']['pred_positive_rate']:.4f}；P(attack) 中位（全抽样）{r['score_distribution']['p_attack_all']['p50']:.4f}。

## 与 GBDT 腿对照（同集同口径）

| 路线 | recall | FPR |
| --- | --- | --- |
| GBDT 默认工作点 | {g['default']['recall']:.4f} | {g['default']['fpr']:.4f} |
| GBDT balanced 工作点 | {g['balanced']['recall']:.4f} | {g['balanced']['fpr']:.4f} |
| **{r['model']['tuning']}（阈值 {r['model']['threshold']}）** | **{m['recall']:.4f}** | **{m['false_positive_rate']:.4f}** |

> 阈值 0.5 下的召回若伴随高 FPR，说明该工作点退化；A4 必须看**同 FPR 下**的
> recall（见下方的阈值扫描），不能拿单点 recall 直接比。

排序能力：LLM 的 P(attack) 对 attack/benign 的 ROC **AUC = {auc:.4f}**（0.5=无区分度）。
在给定 FPR 上限下的最佳 recall（阈值扫描，同口径对照 GBDT 工作点）：

| FPR 上限 | 0.034 | 0.05 | 0.10 | 0.20 |
| --- | --- | --- | --- | --- |
| LLM recall | {_pct(raf.get('fpr<=0.034'))} | {_pct(raf.get('fpr<=0.050'))} | {_pct(raf.get('fpr<=0.100'))} | {_pct(raf.get('fpr<=0.200'))} |

## 耗时（x86 CPU，不代表板端）

- 模型加载 {t['model_load_s']:.1f}s；{s['scored']['total']} 条推理 {t['infer_all_s']:.1f}s
- 单条前向：P50 {t['per_sample_ms']['p50']:.1f}ms，P95 {t['per_sample_ms']['p95']:.1f}ms
- prompt token：P50 {t['prompt_tokens']['p50']:.0f}，max {t['prompt_tokens']['max']}

## 结论边界

""" + "\n".join("- " + c for c in r["caveats"]) + "\n"


if __name__ == "__main__":
    sys.exit(main())
