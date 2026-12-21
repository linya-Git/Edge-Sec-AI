"""离线通告快照匹配固定集回归门禁。

`engine/connectors/advisories.py` 的校验/版本区间与 `engine/detect/deps.py`
的通告匹配改动后，用固定合成通告 `bench/advisory_gate_cases.jsonl` 防回退：
- 每条 `files` 是 {相对路径: 清单文本}，`advisories` 是原始通告对象列表；
- `format` 缺省为内部 schema 1.0 JSONL 记录，取 `"osv"` 时按 OSV JSON 条目校验转换；
- `expect_matches` 是期望命中列表（`通告ID:生态/包名@锁定版本`），空表示不得命中；
- `expect_error` 为真表示该通告应被校验拒绝；
- 语料是合成最小样例（E2），只防回退，不代表真实漏洞情报。

用法：
    python3 -m bench.advisory_gate
    python3 -m bench.advisory_gate --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

CASES = Path(__file__).with_name("advisory_gate_cases.jsonl")


def load_cases(path: Path = CASES) -> list[dict]:
    cases = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        item = json.loads(line)
        if (not isinstance(item, dict) or "files" not in item
                or "advisories" not in item):
            raise ValueError(f"{path}:{line_no} 缺 files/advisories")
        if "expect_matches" not in item and not item.get("expect_error"):
            raise ValueError(f"{path}:{line_no} 缺 expect_matches")
        if item.get("format", "schema1") not in ("schema1", "osv"):
            raise ValueError(f"{path}:{line_no} format 不支持")
        cases.append(item)
    return cases


def _entries(files: dict[str, str]):
    from engine.detect.deps import parse_manifest

    entries = []
    for relative in sorted(files):
        entries.extend(parse_manifest(relative, files[relative]))
    return entries


def run_gate(cases: list[dict] | None = None) -> dict:
    from engine.connectors import ConnectorError
    from engine.connectors.advisories import Advisory
    from engine.connectors.osv import osv_entry_to_advisories
    from engine.detect.deps import match_advisories

    cases = load_cases() if cases is None else cases
    passed = 0
    mismatches = []
    for i, item in enumerate(cases):
        name = item.get("name", f"case-{i}")
        fmt = item.get("format", "schema1")
        try:
            if fmt == "osv":
                converted = []
                for idx, raw in enumerate(item["advisories"]):
                    converted.extend(osv_entry_to_advisories(
                        raw, where=f"{name}#{idx}"))
                advisories = tuple(converted)
            else:
                advisories = tuple(
                    Advisory.from_dict(raw, where=f"{name}#{idx}")
                    for idx, raw in enumerate(item["advisories"])
                )
        except ConnectorError:
            if item.get("expect_error"):
                passed += 1
            else:
                mismatches.append({
                    "index": i, "name": name,
                    "expect_matches": list(item.get("expect_matches", [])),
                    "got_matches": ["<error>"],
                })
            continue
        if item.get("expect_error"):
            mismatches.append({
                "index": i, "name": name,
                "expect_matches": ["<error>"],
                "got_matches": [],
            })
            continue
        got = [
            f"{m.advisory_id}:{m.ecosystem}/{m.name}@{m.version}"
            for m in match_advisories(_entries(item["files"]), advisories)
        ]
        expect = list(item.get("expect_matches", []))
        if got == expect:
            passed += 1
        else:
            mismatches.append({
                "index": i, "name": name,
                "expect_matches": expect, "got_matches": got,
            })
    return {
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
        print(f"用例 {result['case_count']} 条 · 通过 {result['passed']} / "
              f"失败 {result['failed']}")
        for m in result["mismatches"]:
            print(f"  FAIL #{m['index']} {m['name']} "
                  f"expect={m['expect_matches']} got={m['got_matches']}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
