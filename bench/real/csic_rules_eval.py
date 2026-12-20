"""CSIC 2010 → 引擎检测规则覆盖率对表。

目的：回答"检测层数据缺口能不能用 CSIC 填"——不是准确率评测，而是
引擎 16 类规则在这批 request-level Web 攻击上的命中分布：
- 攻击文件（25065 请求）：每类规则命中多少 → 覆盖率对表；
- 正常测试文件（36000 请求）：规则误报率 → 形态适配检查。

只读默认规则（DEFAULT_RULES），不热载、不改规则。逐请求构造最小 Alert
（source="web"，message=请求行+body 的 URL 解码文本），走 Detector.detect。
"""
import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from bench.real.csic_eval import parse_requests  # noqa: E402
from engine.detect.detector import DEFAULT_RULES, Detector  # noqa: E402
from engine.ingest.ingest import Alert  # noqa: E402

CACHE = Path("bench/real/.cache/csic-2010")


def request_text(r):
    """构造喂给规则引擎的文本：URL 解码后的 path?query，POST/PUT 再加 body。"""
    text = r.decoded_text
    return text


def classify_file(detector, path, expected_label):
    reqs, parse_stats = parse_requests(path)
    hits = Counter()
    matched_rules = Counter()
    hit_examples = {}
    n_hit = 0
    t0 = time.time()
    for r in reqs:
        alert = Alert(0, "web", "high", 0, request_text(r), request_text(r))
        result = detector.detect(alert)
        if result is None:
            continue
        n_hit += 1
        hits[result.category] += 1
        matched_rules[result.rule] += 1
        hit_examples.setdefault(result.category, request_text(r)[:160])
    elapsed = time.time() - t0
    n = len(reqs)
    return {
        "file": str(path),
        "expected_label": expected_label,
        "requests": n,
        "parse_stats": parse_stats,
        "hit_requests": n_hit,
        "hit_rate": n_hit / n if n else 0.0,
        "elapsed_s": elapsed,
        "per_request_ms": elapsed / n * 1000 if n else 0.0,
        "by_category": dict(hits),
        "by_rule": dict(matched_rules),
        "examples": hit_examples,
    }


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out-json", default="bench/real/csic_rules_report.json")
    p.add_argument("--out-md", default="bench/real/csic_rules_report.md")
    args = p.parse_args(argv)

    detector = Detector()  # 内置默认规则
    rule_categories = {}
    for rule in DEFAULT_RULES:
        rule_categories[rule.name] = rule.category

    files = [
        (CACHE / "anomalousTrafficTest.txt", "attack"),
        (CACHE / "normalTrafficTest.txt", "benign"),
        (CACHE / "normalTrafficTraining.txt", "benign"),
    ]
    results = [classify_file(detector, f, label) for f, label in files]

    attack = results[0]
    benign_n = sum(r["requests"] for r in results[1:])
    benign_hit = sum(r["hit_requests"] for r in results[1:])

    # “凭证暴露”规则是为日志场景设计的通用字段名正则（password/token/pwd=...），
    # 在 request-level Web 流量里对登录表单字段无差别命中（攻击/正常文件命中率均含它），
    # 不代表真实攻击特征命中——与“攻击命中率”分开统计，避免把表单噪音算作检出能力。
    NOISE_CATEGORIES = {"凭证暴露"}
    signal_by_category = {
        cat: n for cat, n in attack["by_category"].items() if cat not in NOISE_CATEGORIES
    }
    signal_hit = sum(signal_by_category.values())

    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "purpose": "CSIC 2010 与引擎 16 类规则的覆盖率对表（非准确率评测）",
        "rule_count": len(DEFAULT_RULES),
        "rules_fingerprint": Detector().fingerprint,
        "engine_categories": rule_categories,
        "files": results,
        "summary": {
            "attack_requests": attack["requests"],
            "attack_hit_rate": attack["hit_rate"],
            "attack_by_category": attack["by_category"],
            "noise_categories": sorted(NOISE_CATEGORIES),
            "attack_signal_hit_rate": signal_hit / attack["requests"] if attack["requests"] else 0,
            "attack_signal_by_category": signal_by_category,
            "benign_requests": benign_n,
            "benign_false_positive_rate": benign_hit / benign_n if benign_n else 0,
            "uncovered_engine_categories": sorted(
                set(rule_categories.values()) - set(attack["by_category"])
            ),
            "uncovered_attack_categories": sorted(
                set(attack["by_category"]) - set(rule_categories.values())
            ),
        },
        "caveats": [
            "CSIC 2010 是 2010 年的 Web 攻击样本（ tienda1 商店应用），攻击类型以 "
            "SQLi/XSS/path traversal/函数注入为主，不代表引擎 16 类的完整谱系",
            "本对表只回答'形态与类别覆盖'，不回答生产准确率——正常流量是同靶机生成，"
            "不是真实分布",
            "非官方镜像（msudol/Web-Application-Attack-Datasets；三文件与 wangf98 镜像字节数一致）；"
            "Cookie 占位符 {{SECRET_*}} 各镜像相同，上游是否匿名化未能核实",
            "匹配文本是 URL 解码后的 path?query+body；引擎规则在告警原文上匹配，"
            "生产入口形态可能不同",
            "“凭证暴露”规则（字段名含 password/token/pwd=）设计初衷是日志里不该出现明文凭据，"
            "不是区分 Web 请求攻击/正常的信号；它在正常文件上同样命中 16.7%，说明命中的是"
            "登录表单结构本身。attack_signal_hit_rate 排除该类别后才是规则层真实信号覆盖率",
        ],
        "evidence_level": "E3-（真实数据，单应用单年代）",
    }
    Path(args.out_json).write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    Path(args.out_md).write_text(render_md(report), encoding="utf-8")
    print(json.dumps(report["summary"], ensure_ascii=False, indent=2))
    print(f"wrote {args.out_json} / {args.out_md}")
    return 0


def render_md(r):
    s = r["summary"]
    rows = []
    for cat, n in sorted(s["attack_by_category"].items(), key=lambda kv: -kv[1]):
        rows.append(f"| {cat} | {n} | {n/s['attack_requests']*100:.1f}% |")
    files_rows = []
    for f in r["files"]:
        files_rows.append(
            f"| `{Path(f['file']).name}` | {f['expected_label']} | {f['requests']} "
            f"| {f['hit_requests']} | {f['hit_rate']*100:.1f}% "
            f"| {f['per_request_ms']:.2f} |"
        )
    return f"""# CSIC 2010 × 引擎规则覆盖率对表

> 自动生成于 {r['generated_at']}。证据级别：{r['evidence_level']}。
> 只回答"检测层数据缺口能否用 CSIC 填"，不是准确率评测。

## 引擎规则

默认规则 {r['rule_count']} 条（指纹 `{r['rules_fingerprint']}`），类别：{', '.join(sorted(set(r['engine_categories'].values())))}

## 命中分布（攻击文件，25065 请求）

| 类别 | 命中请求 | 占比 |
| --- | --- | --- |
""" + "\n".join(rows) + f"""

## 分文件结果

| 文件 | 标签 | 请求数 | 命中 | 命中率 | 单请求耗时 |
| --- | --- | --- | --- | --- | --- |
""" + "\n".join(files_rows) + f"""

## 汇总

- 攻击命中率：**{s['attack_hit_rate']*100:.1f}%**（{s['attack_requests']} 请求）
- 正常文件误报率：**{s['benign_false_positive_rate']*100:.1f}%**（{s['benign_requests']} 请求）
- 引擎类别中未被 CSIC 覆盖：{', '.join(s['uncovered_engine_categories']) or '无'}
- CSIC 命中但引擎没有的类别：{', '.join(s['uncovered_attack_categories']) or '无'}

## 信号命中率（排除噪音规则）

"凭证暴露"规则命中的是登录表单的 `pwd=` 字段本身，攻击/正常文件命中率都含它（见上），
不代表攻击特征检出。排除该类别后：

- **真实信号命中率：{s['attack_signal_hit_rate']*100:.1f}%**（{s['attack_requests']} 请求，
  排除类别：{', '.join(s['noise_categories'])}）
- 信号分布：{', '.join(f"{cat} {n}" for cat, n in sorted(s['attack_signal_by_category'].items(), key=lambda kv: -kv[1])) or '无'}

## 结论边界

""" + "\n".join("- " + c for c in r["caveats"]) + "\n"


if __name__ == "__main__":
    sys.exit(main())