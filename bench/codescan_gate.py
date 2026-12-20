"""代码漏洞线 Semgrep 规则固定集门禁（只读，不执行样本代码）。

与 `bench/rule_gate.py` 对应：每条内置 Semgrep 规则至少一个最小正例，另配负例
防误报回退。规则改动后跑一遍，输出规则集指纹（`rules_digest`）便于报告引用时
区分规则批次。

用法：
    python3 -m bench.codescan_gate
    python3 -m bench.codescan_gate --json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from codescan.scanner import Scanner, rules_digest  # noqa: E402

CASES = ROOT / "bench" / "codescan_gate_cases.jsonl"
_RULE_ID = re.compile(r"^\s*-\s*id:\s*(\S+)\s*$", re.MULTILINE)


def load_cases(path: Path = CASES) -> list[dict]:
    cases = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            cases.append(json.loads(line))
    return cases


def rule_ids(scanner) -> list[str]:
    ids: list[str] = []
    for path in scanner.rule_files():
        ids.extend(_RULE_ID.findall(Path(path).read_text(encoding="utf-8")))
    return ids


def run_gate(cases: list[dict] | None = None, scanner=None) -> dict:
    cases = load_cases() if cases is None else cases
    scanner = scanner or Scanner()
    ids = rule_ids(scanner)
    covered = {case["rule"] for case in cases if case.get("kind") == "positive"}
    mismatches: list[dict] = []
    passed = 0

    for case in cases:
        findings, _ = scanner.scan(case["code"])
        hits = sorted({f.rule_id for f in findings if f.engine == "semgrep"})
        expected = case.get("rule", "")
        if case.get("kind") == "positive":
            ok = expected in hits
        else:
            ok = not hits
        if ok:
            passed += 1
        else:
            mismatches.append({
                "id": case.get("id", ""),
                "kind": case.get("kind", ""),
                "expected": expected,
                "hits": hits,
            })

    uncovered = [rule for rule in ids if rule not in covered]
    return {
        "fingerprint": rules_digest(scanner.rule_files()),
        "rule_count": len(ids),
        "case_count": len(cases),
        "passed": passed,
        "failed": len(mismatches),
        "uncovered": uncovered,
        "ok": not mismatches and not uncovered,
        "mismatches": mismatches,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Semgrep 规则固定集门禁")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    args = parser.parse_args(argv)
    result = run_gate()
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(
            f"规则 {result['rule_count']} 条 · 指纹 {result['fingerprint']} · "
            f"样例 {result['passed']}/{result['case_count']} 通过"
        )
        if result["uncovered"]:
            print("未覆盖规则：" + ", ".join(result["uncovered"]))
        for item in result["mismatches"]:
            print(
                f"  失败 {item['id']}（{item['kind']}）：期望 {item['expected'] or '无命中'}，"
                f"实际 {', '.join(item['hits']) or '无命中'}"
            )
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
