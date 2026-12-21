"""被动发现检测规则固定集回归门禁。

`engine/detect/inventory.py` 的规则改动后，用固定快照
`bench/inventory_gate_cases.jsonl` 做防回退检查：
- 每条 `expect_rules` 是期望命中的规则 ID 列表（按规则表顺序）；
- 空列表表示正常对照，不得命中任何规则；
- 同时输出规则集指纹，与报告/审计一起引用可区分规则批次。

语料是合成最小样例（E2），只防回退、不代表真实医院设备效果。

用法：
    python3 -m bench.inventory_gate
    python3 -m bench.inventory_gate --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

CASES = Path(__file__).with_name("inventory_gate_cases.jsonl")


def load_cases(path: Path = CASES) -> list[dict]:
    cases = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        item = json.loads(line)
        if (not isinstance(item, dict) or "observation" not in item
                or "expect_rules" not in item):
            raise ValueError(f"{path}:{line_no} 缺 observation/expect_rules")
        cases.append(item)
    return cases


def run_gate(cases: list[dict] | None = None) -> dict:
    from engine.connectors.inventory import DeviceObservation
    from engine.detect.inventory import InventoryDetector, build_baseline

    cases = load_cases() if cases is None else cases
    detector = InventoryDetector()
    mismatches = []
    passed = 0
    for i, item in enumerate(cases):
        observation = DeviceObservation.from_dict(
            item["observation"], where=f"case {i}")
        baseline = None
        if "baseline" in item:
            baseline = build_baseline([
                DeviceObservation.from_dict(raw, where=f"case {i} baseline[{j}]")
                for j, raw in enumerate(item["baseline"])
            ])
        got = [
            finding.rule_id
            for finding in detector.detect(observation, baseline=baseline)
        ]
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
