"""依赖清单确定性规则固定集回归门禁。

`engine/detect/deps.py` 的解析与规则改动后，用固定合成清单
`bench/deps_gate_cases.jsonl` 做防回退检查：
- 每条 `files` 是 {相对路径: 清单文本}，`expect_rules` 是期望命中的规则 ID 列表；
- 空列表表示正常对照，不得命中任何规则；
- 语料是合成最小样例（E2），只防回退，不代表真实项目依赖风险。

用法：
    python3 -m bench.deps_gate
    python3 -m bench.deps_gate --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

CASES = Path(__file__).with_name("deps_gate_cases.jsonl")


def load_cases(path: Path = CASES) -> list[dict]:
    cases = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        item = json.loads(line)
        if (not isinstance(item, dict) or "files" not in item
                or "expect_rules" not in item):
            raise ValueError(f"{path}:{line_no} 缺 files/expect_rules")
        cases.append(item)
    return cases


def _entries(files: dict[str, str]):
    from engine.detect.deps import parse_manifest

    entries = []
    for relative in sorted(files):
        entries.extend(parse_manifest(relative, files[relative]))
    return entries


def run_gate(cases: list[dict] | None = None) -> dict:
    from engine.detect.deps import DepsDetector

    cases = load_cases() if cases is None else cases
    detector = DepsDetector()
    mismatches = []
    passed = 0
    for i, item in enumerate(cases):
        got = [f.rule_id for f in detector.detect(_entries(item["files"]))]
        expect = list(item["expect_rules"])
        if got == expect:
            passed += 1
        else:
            mismatches.append({
                "index": i,
                "name": item.get("name", f"case-{i}"),
                "expect_rules": expect,
                "got_rules": got,
            })
    return {
        "fingerprint": detector.fingerprint,
        "rule_count": detector.count,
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
            print(f"  FAIL #{m['index']} {m['name']} expect={m['expect_rules']} "
                  f"got={m['got_rules']}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
