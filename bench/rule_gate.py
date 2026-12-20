"""检测规则固定集回归门禁。

规则库（engine/detect/detector.py 的 DEFAULT_RULES）改动后，用固定语料
`bench/rule_gate_cases.jsonl` 做防回退检查：
- 每条 `expect_rule` 非空：必须命中且命中的就是该规则名；
- 每条 `expect_rule` 为 null：必须不命中（正常对照）；
- 同时输出规则集指纹（name|category|pattern 的 SHA-256 前 16 位），
  与报告/审计一起引用即可区分规则批次。

语料来源：19 条内置规则各 1–2 条最小样例 + 负例（含两处历史误报回归：
`login=admin` 不触发 admin_path_probe、`provincia=` 不触发 A 后缀类规则）。
语料是合成最小样例（E2），只防回退、不代表真实效果；真实效果看
bench/real/ 下的数据集评测。

用法：
    python3 -m bench.rule_gate
    python3 -m bench.rule_gate --json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

CASES = Path(__file__).with_name("rule_gate_cases.jsonl")


def rules_fingerprint() -> str:
    """默认规则集指纹：名字/类别/正则的稳定摘要前 16 位。"""
    from engine.detect.detector import DEFAULT_RULES

    digest = hashlib.sha256()
    for rule in DEFAULT_RULES:
        digest.update(f"{rule.name}|{rule.category}|{rule.pattern.pattern}\n".encode("utf-8"))
    return digest.hexdigest()[:16]


def load_cases(path: Path = CASES) -> list[dict]:
    cases = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        item = json.loads(line)
        if not isinstance(item, dict) or "text" not in item or "expect_rule" not in item:
            raise ValueError(f"{path}:{line_no} 缺 text/expect_rule")
        cases.append(item)
    return cases


def run_gate(cases: list[dict] | None = None) -> dict:
    from engine.detect.detector import DEFAULT_RULES, Detector
    from engine.ingest.ingest import Alert

    cases = load_cases() if cases is None else cases
    detector = Detector()
    rule_categories = {rule.name: rule.category for rule in DEFAULT_RULES}
    mismatches = []
    passed = 0
    for i, item in enumerate(cases):
        text = item["text"]
        expect = item["expect_rule"]
        hit = detector.detect(Alert(i, "waf", "high", 0, text, text))
        got = hit.rule if hit else None
        if expect is None:
            ok = hit is None
        else:
            ok = hit is not None and hit.rule == expect and hit.category == rule_categories.get(expect)
        if ok:
            passed += 1
        else:
            mismatches.append({
                "index": i, "text": text, "expect_rule": expect,
                "got_rule": got, "got_category": hit.category if hit else None,
            })
    return {
        "fingerprint": rules_fingerprint(),
        "rule_count": len(DEFAULT_RULES),
        "case_count": len(cases),
        "passed": passed,
        "failed": len(mismatches),
        "ok": not mismatches,
        "mismatches": mismatches,
    }


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--json", action="store_true", help="输出 JSON")
    args = p.parse_args(argv)
    result = run_gate()
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"规则指纹 {result['fingerprint']} · 规则 {result['rule_count']} 条 · "
              f"用例 {result['case_count']} 条 · 通过 {result['passed']} / 失败 {result['failed']}")
        for m in result["mismatches"]:
            print(f"  FAIL #{m['index']} expect={m['expect_rule']} got={m['got_rule']} "
                  f"text={m['text'][:80]!r}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
