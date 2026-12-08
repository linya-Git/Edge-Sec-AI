#!/usr/bin/env python3
"""误报探针：验证过滤层的义务，秒级可跑，不依赖规则引擎。

- `suppress`：可证明安全的写法，必须被 `codescan/suppress.py` 静态挡掉；
- `reject`  ：人工确认安全但无法证明，只能靠模型判 False（当前已知缺口）；
- `policy`  ：项目口径决定仍要报，模型判 True 符合预期；
- `confirm` ：真漏洞，绝不能被静态证明吃掉（防止过滤层吞召回）。

默认只跑静态层（不需要 Ollama）；`--llm` 再对后三类探针调用模型判定。

用法：
    python3 -m bench.probe
    python3 -m bench.probe --llm
    python3 -m bench.probe --llm --json --strict

退出码：0 跑完（无论是否有缺口）；`--strict` 下有任何义务未满足（含模型降级、
结果没被验证）返回 1；2 参数/依赖错误。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from bench.probe_cases import CONFIRM, POLICY, PROBES, REJECT, SUPPRESS, Probe  # noqa: E402
from codescan.suppress import explain_safe  # noqa: E402

STATUS_PASS = "pass"
STATUS_FAIL = "fail"
STATUS_PENDING = "pending"
STATUS_DEGRADED = "degraded"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bench.probe",
        description="跑误报探针：静态证明 + 可选模型判定",
    )
    parser.add_argument("--llm", action="store_true", help="对未证明的探针调用模型判定")
    parser.add_argument("--json", action="store_true", help="输出 JSON 而不是表格")
    parser.add_argument(
        "--strict", action="store_true", help="有义务未满足时返回退出码 1"
    )
    parser.add_argument(
        "--max-findings",
        type=int,
        default=0,
        help="仅调试用：只跑前 N 条探针（0 表示全部）；--strict 下禁止截断",
    )
    return parser


def _evaluate_static(probe: Probe) -> dict:
    """只跑静态层；返回该探针的静态结论。"""
    reason = explain_safe(probe.code, probe.vuln_type, probe.line)
    if probe.expectation == SUPPRESS:
        status = STATUS_PASS if reason else STATUS_FAIL
    elif probe.expectation in (CONFIRM, POLICY):
        # 真漏洞 / 项目口径要报的项，静态层绝不能放行；是否要模型再判另说。
        status = STATUS_FAIL if reason else STATUS_PASS
    else:  # REJECT：静态层不应放行，交模型
        status = STATUS_FAIL if reason else STATUS_PENDING
    return {
        "id": probe.id,
        "vuln_type": probe.vuln_type,
        "expectation": probe.expectation,
        "line": probe.line,
        "code_line": probe.label,
        "why": probe.why,
        "static": "safe" if reason else "pending",
        "static_reason": reason or "",
        "model": None,
        "latency_ms": None,
        "status": status,
    }


def _ask_model(probe: Probe, judge) -> tuple[str | None, int | None, bool, str]:
    """按线上同样的片段格式问模型；返回 (True/False/None, 延迟, 是否降级, 说明)。"""
    from codescan.scanner import build_snippet

    snippet = build_snippet(probe.code, probe.line, probe.line)
    try:
        result = judge(probe.vuln_type, snippet)
    except Exception as exc:
        # 单条判定异常不应让整轮探针带 traceback 退出；记为降级由 --strict 兜底。
        return None, None, True, f"判定异常：{type(exc).__name__}: {exc}"
    if result.verdict is True:
        verdict = "true"
    elif result.verdict is False:
        verdict = "false"
    else:
        verdict = None
    return verdict, result.latency_ms, result.degraded, result.note


def _build_llm():
    """单独抽出来，单测可以替换成假客户端，不碰真模型。"""
    from codescan.llm import OllamaClient

    return OllamaClient()


def run(args: argparse.Namespace) -> int:
    if args.strict and args.max_findings and args.max_findings > 0:
        print("--strict 不接受截断运行（--max-findings）。", file=sys.stderr)
        return 2
    selected = PROBES
    if args.max_findings and args.max_findings > 0:
        selected = PROBES[: args.max_findings]
    records = [_evaluate_static(probe) for probe in selected]

    if args.llm:
        try:
            llm = _build_llm()
        except Exception as exc:  # pragma: no cover - 依赖缺失时给出明确提示
            print(f"无法加载模型客户端：{exc}", file=sys.stderr)
            return 2
        print("提示：正在预热模型（首次加载约 10–20 秒）", file=sys.stderr)
        if not llm.warmup():
            print("模型预热失败；可去掉 --llm 只跑静态层。", file=sys.stderr)
            return 2

        for probe, record in zip(selected, records):
            # 静态层已定性的探针不再问模型：
            # - SUPPRESS 已挡掉，不必问；
            # - 任何静态层 FAIL（数据与证明不一致）都不该靠模型“救回来”。
            if record["status"] == STATUS_FAIL:
                continue
            if probe.expectation == SUPPRESS and record["status"] == STATUS_PASS:
                continue
            verdict, latency, degraded, note = _ask_model(probe, llm.judge)
            record["model"] = verdict
            record["latency_ms"] = latency
            record["model_note"] = note
            if degraded:
                record["status"] = STATUS_DEGRADED
            elif probe.expectation in (SUPPRESS, REJECT):
                record["status"] = STATUS_PASS if verdict == "false" else STATUS_FAIL
            else:  # CONFIRM / POLICY：模型必须判 True
                record["status"] = STATUS_PASS if verdict == "true" else STATUS_FAIL

    summary = _summarize(records)
    if args.json:
        json.dump({"probes": records, "summary": summary}, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    else:
        _print_table(records, summary)

    # 降级意味着义务根本没被验证，--strict 不能当它通过。
    if args.strict and (summary["fail"] or summary["degraded"]):
        return 1
    return 0


def _summarize(records: list[dict]) -> dict:
    counts = {STATUS_PASS: 0, STATUS_FAIL: 0, STATUS_PENDING: 0, STATUS_DEGRADED: 0}
    for record in records:
        counts[record["status"]] += 1
    return {
        "total": len(records),
        "truncated": len(records) < len(PROBES),
        **counts,
        "by_expectation": {
            name: {
                "total": sum(1 for r in records if r["expectation"] == name),
                "pass": sum(
                    1 for r in records if r["expectation"] == name and r["status"] == STATUS_PASS
                ),
            }
            for name in (SUPPRESS, REJECT, POLICY, CONFIRM)
        },
    }


def _print_table(records: list[dict], summary: dict) -> None:
    marks = {
        STATUS_PASS: "PASS",
        STATUS_FAIL: "FAIL",
        STATUS_PENDING: "待模型",
        STATUS_DEGRADED: "降级",
    }
    print(f"{'探针':34s} {'期望':8s} {'静态':6s} {'模型':6s} {'结论':6s} 说明")
    print("-" * 108)
    for record in records:
        model = {"true": "True", "false": "False", None: "-"}[record["model"]]
        static = "安全" if record["static"] == "safe" else "未证明"
        detail = record["static_reason"] or record["why"]
        print(
            f"{record['id']:34s} {record['expectation']:8s} {static:6s} "
            f"{model:6s} {marks[record['status']]:6s} {detail}"
        )
    print("-" * 108)
    print(
        f"合计 {summary['total']} · 通过 {summary['pass']} · 未满足 {summary['fail']} · "
        f"待模型 {summary['pending']} · 降级 {summary['degraded']}"
    )
    for name, counts in summary["by_expectation"].items():
        print(f"  {name:8s} {counts['pass']}/{counts['total']}")
    if summary.get("truncated"):
        print("  注意：这是截断运行，汇总不代表全部探针。")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
