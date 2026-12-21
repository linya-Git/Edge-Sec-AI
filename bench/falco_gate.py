"""Falco 离线告警确定性归类固定集回归门禁。

`engine/detect/falco.py` 的归类规则改动后，用固定合成 Falco JSONL 告警
`bench/falco_gate_cases.jsonl` 做防回退检查：
- 每条 `alerts` 是 Falco 原始 JSON 对象列表，`expect_rules` 是期望命中的归类
  规则 ID 列表（按告警顺序与规则表顺序）；
- 空列表表示正常对照（如无告警），不得命中任何规则；
- 语料是合成最小样例（E2），只防回退，不代表真实 Falco 告警效果。

用法：
    python3 -m bench.falco_gate
    python3 -m bench.falco_gate --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

CASES = Path(__file__).with_name("falco_gate_cases.jsonl")


def load_cases(path: Path = CASES) -> list[dict]:
    cases = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        item = json.loads(line)
        if (not isinstance(item, dict) or "alerts" not in item
                or "expect_rules" not in item):
            raise ValueError(f"{path}:{line_no} 缺 alerts/expect_rules")
        cases.append(item)
    return cases


def run_gate(cases: list[dict] | None = None) -> dict:
    from engine.connectors.falco import FalcoAlert
    from engine.detect.falco import FalcoDetector

    cases = load_cases() if cases is None else cases
    detector = FalcoDetector()
    mismatches = []
    passed = 0
    for i, item in enumerate(cases):
        alerts = [
            FalcoAlert.from_falco(raw, where=f"case {i} alert[{j}]")
            for j, raw in enumerate(item["alerts"])
        ]
        got = [finding.rule_id for finding in detector.detect(alerts)]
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
