"""AIT-LDS 行级检测层评测（标签 → 引擎 16 类规则映射）。

AIT-LDS 是本项目目前找到的、形态最匹配文本检测层的公开数据源：
Apache/Exim/DNS/auth/audit/syslog 等自由文本日志，`labels/` 按行号给行级多标签。
本脚本只做**检测层**评测：把日志行喂给默认规则（`Detector`），看标签映射到的引擎
类别是否被命中；不调模型、不改规则、不执行任何日志内容。

边界：
- AIT 的标签是攻击步骤（attack step），不是引擎 16 类；映射表是工程近似，
  可用 `--mapping` 覆盖，映射不上的攻击行单独计数、不混入召回分母；
- "无标签即正常"是 AIT 的约定，误报率按这个口径算，可能与真实生产分布不同；
- 数据未随仓库分发（CC BY-NC-SA 4.0、约 206 GB），脚本只读本地已解压的日志与标签。

用法：
    python3 -m bench.real.ait_lds_eval \
        --log /data/ait/.../apache2/access.log \
        --labels /data/ait/.../labels/apache2_access.csv \
        --out-json bench/real/ait_lds_report.json \
        --out-md bench/real/ait_lds_report.md
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from engine.detect.detector import Detector  # noqa: E402
from engine.ingest.ingest import Alert  # noqa: E402

# AIT 的 10 个 attack step（论文口径）到引擎类别的工程近似映射。
# 标签字符串大小写、下划线/空格不敏感；按子串匹配，先长后短。
DEFAULT_MAPPING = {
    "portscan": "端口扫描",
    "port scan": "端口扫描",
    "scanning": "端口扫描",
    "webshell": "WebShell",
    "web shell": "WebShell",
    "brute force": "暴力破解",
    "bruteforce": "暴力破解",
    "password cracking": "暴力破解",
    "credential": "暴力破解",
    "privilege escalation": "持久化/提权",
    "privesc": "持久化/提权",
    "remote command": "代码执行",
    "command execution": "代码执行",
    "code execution": "代码执行",
    "data exfiltration": "数据外传",
    "exfiltration": "数据外传",
    "exfil": "数据外传",
    "sql injection": "SQL 注入",
    "sqli": "SQL 注入",
    "cross site scripting": "XSS",
    "xss": "XSS",
    "path traversal": "路径遍历",
    "directory traversal": "路径遍历",
    "malware": "恶意软件",
    "lateral movement": "横向移动",
    "ssrf": "SSRF",
    "xxe": "XXE",
    "file inclusion": "文件包含",
}
BENIGN_WHITELIST_CATEGORY = "正常公钥登录"


def parse_labels_csv(path: Path) -> dict[int, list[str]]:
    """读 AIT labels CSV → {行号: [标签...]}；兼容逗号/分号/竖线/JSON 列表。"""
    labels: dict[int, list[str]] = {}
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames or "line" not in reader.fieldnames:
            raise ValueError(f"{path} 缺少 line 列；实际列：{reader.fieldnames}")
        label_col = "labels" if "labels" in reader.fieldnames else None
        if label_col is None:
            raise ValueError(f"{path} 缺少 labels 列；实际列：{reader.fieldnames}")
        for row in reader:
            try:
                line_no = int(str(row["line"]).strip())
            except (TypeError, ValueError):
                continue
            raw = (row.get(label_col) or "").strip()
            if not raw:
                continue
            if raw.startswith("["):
                try:
                    items = json.loads(raw)
                except json.JSONDecodeError:
                    items = [raw]
            else:
                items = re.split(r"[;,|]", raw)
            cleaned = [str(item).strip() for item in items if str(item).strip()]
            if cleaned:
                labels.setdefault(line_no, []).extend(cleaned)
    return labels


def normalize_mapping(mapping: dict[str, str] | None = None) -> dict[str, str]:
    return {str(k).strip().lower(): str(v) for k, v in (mapping or DEFAULT_MAPPING).items()}


def map_label(label: str, mapping: dict[str, str]) -> str | None:
    text = str(label).strip().lower().replace("_", " ")
    for needle in sorted(mapping, key=len, reverse=True):
        if needle in text:
            return mapping[needle]
    return None


def evaluate(
    detector,
    lines: list[str],
    labels_by_line: dict[int, list[str]],
    mapping: dict[str, str],
) -> dict:
    expected_categories: Counter = Counter()
    same_category_hits: Counter = Counter()
    any_rule_hits: Counter = Counter()
    unmapped_labels: Counter = Counter()
    attack_lines = 0
    attack_any_hit = 0
    benign_lines = 0
    benign_fp = 0
    benign_whitelist = 0
    fp_examples: list[str] = []
    miss_examples: dict[str, str] = {}

    for i, text in enumerate(lines, start=1):
        labels = labels_by_line.get(i) or []
        alert = Alert(0, "ait-lds", "high", 0, text, text)
        result = detector.detect(alert)
        hit = getattr(result, "category", None) if result is not None else None
        if not labels:
            benign_lines += 1
            if hit == BENIGN_WHITELIST_CATEGORY:
                benign_whitelist += 1
            elif hit is not None:
                benign_fp += 1
                if len(fp_examples) < 10:
                    fp_examples.append(f"line {i}: {hit}")
            continue
        mapped = []
        for label in labels:
            category = map_label(label, mapping)
            if category is None:
                unmapped_labels[label] += 1
            elif category not in mapped:
                mapped.append(category)
        if not mapped:
            continue
        attack_lines += 1
        if hit is not None:
            attack_any_hit += 1
        for category in mapped:
            expected_categories[category] += 1
            if hit == category:
                same_category_hits[category] += 1
            if hit is not None:
                any_rule_hits[category] += 1
            if hit != category:
                miss_examples.setdefault(category, f"line {i}: expected {category}, got {hit}")

    per_category = {}
    for category, support in expected_categories.items():
        per_category[category] = {
            "support": support,
            "hit_same_category": same_category_hits[category],
            "recall_same_category": same_category_hits[category] / support,
            "hit_any_rule": any_rule_hits[category],
            "recall_any_rule": any_rule_hits[category] / support,
        }
    return {
        "lines_read": len(lines),
        "attack_lines_mapped": attack_lines,
        "attack_lines_any_hit": attack_any_hit,
        "attack_recall_any_rule": attack_any_hit / attack_lines if attack_lines else None,
        "benign_lines": benign_lines,
        "benign_false_positives": benign_fp,
        "benign_fpr": benign_fp / benign_lines if benign_lines else None,
        "benign_whitelist_hits": benign_whitelist,
        "per_category": per_category,
        "unmapped_labels": dict(unmapped_labels),
        "fp_examples": fp_examples,
        "miss_examples": miss_examples,
    }


def render_md(report: dict, log_path: str, labels_path: str) -> str:
    rows = []
    for category, item in sorted(report["per_category"].items()):
        rows.append(
            f"| {category} | {item['support']} | {item['recall_same_category']:.4f} | "
            f"{item['recall_any_rule']:.4f} |"
        )
    table = "\n".join(rows) or "| — | 0 | N/A | N/A |"
    return f"""# AIT-LDS 检测层评测（行级标签 → 引擎规则）

> 自动生成于 {report['generated_at']}。证据级别：E3-（真实公开日志，但为测试床合成流量，
> 标签映射为工程近似，未逐条人工复核）。只评检测层规则，不调模型。

- 日志：`{log_path}`
- 标签：`{labels_path}`
- 读取行数：{report['lines_read']}；映射到引擎类别的攻击行：{report['attack_lines_mapped']}
- 攻击行任意规则命中：{report['attack_lines_any_hit']}（recall {report['attack_recall_any_rule']}）
- 正常行（无标签）：{report['benign_lines']}；误报 {report['benign_false_positives']}
  （FPR {report['benign_fpr']}）；白名单类别命中 {report['benign_whitelist_hits']}

| 引擎类别 | 行数 | 同类命中 recall | 任意规则命中 recall |
| --- | ---: | ---: | ---: |
{table}

## 未映射标签

{json.dumps(report['unmapped_labels'], ensure_ascii=False, indent=2)}

## 边界

- 标签是 AIT attack step，不是引擎 16 类；映射表是近似，可用 `--mapping` 覆盖。
- 映射不上的攻击行不计入召回分母，单独列在"未映射标签"。
- "无标签即正常"是 AIT 约定；误报率不等同生产分布。
- 测试床合成流量、单日/单服务；不可外推为生产效果或 A4 通过证据。
"""


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("--labels", type=Path, required=True)
    parser.add_argument("--mapping", type=Path, help="JSON 覆盖默认标签映射")
    parser.add_argument("--limit", type=int, help="只读前 N 行（快速试跑）")
    parser.add_argument("--out-json", default="bench/real/ait_lds_report.json")
    parser.add_argument("--out-md", default="bench/real/ait_lds_report.md")
    args = parser.parse_args(argv)

    mapping = DEFAULT_MAPPING
    if args.mapping:
        mapping.update(json.loads(args.mapping.read_text(encoding="utf-8")))
    mapping = normalize_mapping(mapping)

    labels = parse_labels_csv(args.labels)
    with open(args.log, encoding="utf-8", errors="replace") as f:
        lines = []
        for i, line in enumerate(f):
            if args.limit is not None and i >= args.limit:
                break
            lines.append(line.rstrip("\n"))

    t0 = time.perf_counter()
    report = evaluate(Detector(), lines, labels, mapping)
    report["elapsed_s"] = time.perf_counter() - t0
    report["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    report["log"] = str(args.log)
    report["labels_file"] = str(args.labels)
    report["evidence_level"] = "E3-（公开测试床日志，标签映射近似，未人工复核）"

    Path(args.out_json).write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    Path(args.out_md).write_text(render_md(report, str(args.log), str(args.labels)), encoding="utf-8")
    print(json.dumps({k: report[k] for k in (
        "lines_read", "attack_lines_mapped", "attack_recall_any_rule",
        "benign_lines", "benign_fpr",
    )}, ensure_ascii=False, indent=2))
    print(f"wrote {args.out_json} / {args.out_md}")
    return 0


if __name__ == "__main__":
    sys.exit(main())