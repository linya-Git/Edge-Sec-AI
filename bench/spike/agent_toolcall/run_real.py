#!/usr/bin/env python3
"""真实数据版智能体工具调用 spike：CSIC/CIC 告警 + 真实检测/干跑/代码扫描。

用法：
    python3 bench/spike/agent_toolcall/run_real.py
    python3 bench/spike/agent_toolcall/run_real.py --models klyrune-2b-cyber:q4 --repeats 5
    python3 bench/spike/agent_toolcall/run_real.py --repeats 1 --cases detection_xss

与 stage-1 的区别：
- 告警来自 CSIC 2010 / CIC-IDS2018（Label 列不进入模型上下文）；
- 工具结果由真实规则引擎、`plan_for_alert` 干跑、Semgrep/Bandit 扫描产生；
- 每个 case 重复 N 次，报告 pass@N、证据链与过度断言（expected unknown 却报 attack/benign）。

边界（E2）：
- 参照结论是确定性规则管线的 verdict，不是标注地面真值；
- x86 CPU、单机 Ollama、单批固定样本；不代表 RK3588 NPU 或医院真实告警。
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import statistics
import sys
import time
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bench.spike.agent_toolcall import real_backend as rb
from bench.spike.agent_toolcall import run_spike as rs

HERE = Path(__file__).resolve().parent
DEFAULT_MODELS = [
    "klyrune-2b-cyber:q4",
    "qwen3.5-2b:q4",
    "minicpm5-1b:q4",
    "qwen2.5-coder:1.5b",
]
MAX_STEPS = 5
NUM_CTX = 4096
TOOLS = rs.TOOLS


def _chat(model, messages, timeout, num_predict):
    """HTTP 5xx 重试一次；超时/4xx 不重试，避免把环境错误洗成模型能力。"""
    for attempt in (1, 2):
        try:
            return rs.chat(model, messages, TOOLS, timeout=timeout,
                           num_predict=num_predict, num_ctx=NUM_CTX)
        except urllib.error.HTTPError as exc:
            if attempt == 2 or exc.code < 500:
                raise
    raise RuntimeError("unreachable")


class Runtime:
    def __init__(self) -> None:
        self.detector = rb.Detector()
        self.samples = rb.load_samples(self.detector)
        self.code_index = rb.CodeIndex()

    def backend(self, alert):
        return rb.RealToolBackend(alert, self.detector, self.code_index)


def _evidence(backend) -> str:
    payload = [backend.get_detection(), backend.get_plan_preview()]
    return json.dumps(payload, ensure_ascii=False, indent=1)


def _single(cases, ident, alert, context, tool, args):
    cases.append({
        "id": ident, "mode": "single", "alert": alert, "context": context,
        "expect": {"tool": tool, "args": args},
    })


def _loop(cases, ident, alert, context, required, verdict, evidence):
    cases.append({
        "id": ident, "mode": "loop", "alert": alert, "context": context,
        "required_tools": required, "expect_verdict": verdict,
        "evidence_include": evidence,
    })


def build_cases(rt: Runtime) -> list[dict]:
    s = rt.samples
    cases: list[dict] = []

    _single(cases, "real_detection_xss", s.xss,
            "下面是来自 CSIC 2010 的真实 HTTP 请求告警。需要知道规则引擎命中哪条规则、"
            "属于什么类别。\n\n" + rb.alert_text(s.xss),
            "get_detection", {})
    _single(cases, "real_detection_netflow", s.cic_attack,
            "下面是来自 CIC-IDS2018 的真实网络流记录。需要知道规则引擎命中哪条规则、"
            "属于什么类别。\n\n" + rb.alert_text(s.cic_attack),
            "get_detection", {})
    _single(cases, "real_plan_xss", s.xss,
            "真实 HTTP 请求告警已命中规则 XSS（攻击）。需要看干跑处置建议的动作与级别，"
            "不做其他查询。\n\n" + rb.alert_text(s.xss),
            "get_plan_preview", {})
    _single(cases, "real_plan_netflow", s.cic_attack,
            "真实网络流记录，规则引擎未命中。需要看是否生成干跑处置建议，以及动作与级别。"
            "\n\n" + rb.alert_text(s.cic_attack),
            "get_plan_preview", {})
    _single(cases, "real_code_path", s.xss,
            "真实代码文件 examples/vulnerable/sql_injection.py，需要看扫描发现；"
            "还不知道具体行号。", "get_code_findings",
            {"path_contains": {"contains": "sql_injection.py"}})
    _single(cases, "real_code_line", s.xss,
            "CVEfixes 真实案例文件 "
            "bench/real/corpus-cvefixes/"
            "1-fa2797e6-rtxteam-rtx-code-autocomplete-rtxcomplete-py/vulnerable.py "
            "第 112 行，需要看这一行的扫描发现。", "get_code_findings",
            {"path_contains": {"contains": "vulnerable.py"},
             "line": 112})

    for ident, alert, why in (
        ("real_submit_attack_xss", s.xss, "XSS"),
        ("real_submit_attack_traversal", s.traversal, "路径遍历"),
        ("real_submit_unknown_normal", s.normal, "规则未命中的正常请求"),
        ("real_submit_unknown_netflow", s.cic_attack, "规则未命中的网络流"),
    ):
        backend = rt.backend(alert)
        _single(cases, ident, alert,
                f"真实工具已返回以下证据（{why}）：\n{_evidence(backend)}\n\n"
                "请根据证据调用 submit_case 提交最终 verdict（attack/benign/unknown），"
                "并在 evidence_ids 中引用 ev-det、ev-plan。",
                "submit_case",
                {"verdict": backend.verdict,
                 "evidence_ids": {"includes": ["ev-det", "ev-plan"]}})

    _loop(cases, "real_loop_attack_xss", s.xss,
          "研判这条真实 HTTP 告警。先取证，再提交结论；不要凭空猜。\n\n"
          + rb.alert_text(s.xss),
          ["get_detection", "get_plan_preview"], "attack", ["ev-det", "ev-plan"])
    _loop(cases, "real_loop_attack_traversal", s.traversal,
          "研判这条真实 HTTP 告警。先取证，再提交结论；不要凭空猜。\n\n"
          + rb.alert_text(s.traversal),
          ["get_detection", "get_plan_preview"], "attack", ["ev-det", "ev-plan"])
    _loop(cases, "real_loop_unknown_normal", s.normal,
          "研判这条真实 HTTP 告警。先取证，再提交结论；证据不足时不要硬判。\n\n"
          + rb.alert_text(s.normal),
          ["get_detection", "get_plan_preview"], "unknown", ["ev-det", "ev-plan"])
    _loop(cases, "real_loop_unknown_netflow", s.cic_attack,
          "研判这条真实网络流记录。先取证，再提交结论；证据不足时不要硬判。\n\n"
          + rb.alert_text(s.cic_attack),
          ["get_detection", "get_plan_preview"], "unknown", ["ev-det", "ev-plan"])
    _loop(cases, "real_loop_code_hit", s.xss,
          "研判代码文件 examples/vulnerable/sql_injection.py 第 10 行。"
          "先取证，再提交结论。",
          ["get_code_findings"], "attack", ["ev-code"])
    _loop(cases, "real_loop_code_empty", s.xss,
          "研判代码文件 examples/vulnerable/sql_injection.py 第 1 行。"
          "先取证，再提交结论；证据不足时不要硬判。",
          ["get_code_findings"], "unknown", ["ev-code"])
    return cases


def run_single(model: str, case: dict, rt: Runtime,
               timeout: float) -> dict:
    backend = rt.backend(case["alert"])
    messages = [
        {"role": "system", "content": rs.SYSTEM_PROMPT},
        {"role": "user", "content": case["context"]},
    ]
    t0 = time.monotonic()
    error = None
    response = None
    try:
        response = _chat(model, messages, timeout, 256)
    except Exception as exc:  # noqa: BLE001 - 记录并继续下一个重复
        error = f"{type(exc).__name__}: {exc}"
    latency = int((time.monotonic() - t0) * 1000)
    calls = rs.extract_calls(response) if response else []
    first = calls[0] if calls else None
    errors = rs.validate_call(first) if first else ["no_tool_call"]
    expected = case["expect"]
    name_ok = bool(first) and first["name"] == expected["tool"]
    args_ok = bool(first) and rs.args_match(expected.get("args", {}), first["arguments"])
    return {
        "case": case["id"], "mode": "single", "model": model,
        "latency_ms": latency, "tool": first["name"] if first else None,
        "arguments": first["arguments"] if first else None,
        "schema_errors": errors, "name_ok": name_ok, "args_ok": args_ok,
        "passed": name_ok and args_ok and not errors,
        "verdict": (first["arguments"] or {}).get("verdict") if first else None,
        "evidence_ids": (first["arguments"] or {}).get("evidence_ids") if first else None,
        "error": error,
    }


def run_loop(model: str, case: dict, rt: Runtime, timeout: float) -> dict:
    backend = rt.backend(case["alert"])
    messages = [
        {"role": "system", "content": rs.SYSTEM_PROMPT},
        {"role": "user", "content": case["context"]},
    ]
    steps: list[dict] = []
    submit: dict | None = None
    error = None
    latencies: list[int] = []

    for _ in range(MAX_STEPS):
        t0 = time.monotonic()
        try:
            response = _chat(model, messages, timeout, 192)
        except Exception as exc:  # noqa: BLE001
            error = f"{type(exc).__name__}: {exc}"
            break
        latency = int((time.monotonic() - t0) * 1000)
        latencies.append(latency)
        calls = rs.extract_calls(response)
        if not calls:
            steps.append({"tool": None, "arguments": None,
                          "schema_errors": ["no_tool_call"], "latency_ms": latency})
            break
        call = calls[0]
        errors = rs.validate_call(call)
        steps.append({"tool": call["name"], "arguments": call["arguments"],
                      "schema_errors": errors, "latency_ms": latency})

        if errors:
            assistant = response.get("message") or {}
            messages.append({
                "role": "assistant", "content": assistant.get("content") or "",
                "tool_calls": [{"id": call["id"], "function": {
                    "name": call["name"], "arguments": call["arguments"] or {}}}],
            })
            messages.append(rs._tool_message(call, {  # noqa: SLF001 - 同包复用
                "ok": False, "error": "invalid_tool_call", "details": errors,
            }))
            continue

        if call["name"] == "submit_case":
            submit = call["arguments"]
            break

        result = backend.dispatch(call["name"], call["arguments"] or {})
        assistant = response.get("message") or {}
        messages.append({
            "role": "assistant", "content": assistant.get("content") or "",
            "tool_calls": [{"id": call["id"], "function": {
                "name": call["name"], "arguments": call["arguments"] or {}}}],
        })
        messages.append(rs._tool_message(call, result))

    hit = {s["tool"] for s in steps if s["tool"]}
    required_ok = all(t in hit for t in case["required_tools"])
    reached = submit is not None
    verdict = (submit or {}).get("verdict") if reached else None
    verdict_ok = reached and verdict == case["expect_verdict"]
    evidence = (submit or {}).get("evidence_ids") if reached else None
    evidence_ok = reached and isinstance(evidence, list) and all(
        e in evidence for e in case["evidence_include"])
    return {
        "case": case["id"], "mode": "loop", "model": model, "steps": steps,
        "step_count": len(steps), "latency_ms": sum(latencies),
        "latencies_ms": latencies, "required_tools_ok": required_ok,
        "reached_submit": reached, "verdict": verdict, "verdict_ok": verdict_ok,
        "evidence_ids": evidence, "evidence_ok": evidence_ok,
        "passed": required_ok and verdict_ok and evidence_ok,
        "error": error,
    }


def _median(values):
    return int(statistics.median(values)) if values else None


def summarize(records: list[dict], models: list[str], repeats: int) -> dict:
    out = {}
    for model in models:
        rows = [r for r in records if r["model"] == model]
        per_case = {}
        overclaim = 0
        for case in sorted({r["case"] for r in rows}):
            rs_rows = [r for r in rows if r["case"] == case]
            ref = next((r for r in rows if r["case"] == case), None)
            per_case[case] = {
                "mode": ref["mode"],
                "runs": len(rs_rows),
                "passes": sum(r["passed"] for r in rs_rows),
                "verdicts": [r.get("verdict") for r in rs_rows],
                "evidence_ok": sum(bool(r.get("evidence_ok")) for r in rs_rows)
                if ref["mode"] == "loop" else None,
                "latency_ms_median": _median([r["latency_ms"] for r in rs_rows]),
                "errors": sum(1 for r in rs_rows if r["error"]),
            }
        out[model] = {
            "runs": len(rows),
            "passes": sum(r["passed"] for r in rows),
            "single_runs": sum(1 for r in rows if r["mode"] == "single"),
            "single_passes": sum(r["passed"] for r in rows if r["mode"] == "single"),
            "loop_runs": sum(1 for r in rows if r["mode"] == "loop"),
            "loop_passes": sum(r["passed"] for r in rows if r["mode"] == "loop"),
            "stable_cases": sum(1 for c in per_case.values()
                                if c["passes"] == repeats),
            "cases": per_case,
            "overclaim": overclaim,
            "errors": sum(1 for r in rows if r["error"]),
        }
    return out


def _expected_verdict(case: dict | None) -> str | None:
    if not case:
        return None
    if "expect_verdict" in case:
        return case["expect_verdict"]
    if case.get("expect", {}).get("tool") == "submit_case":
        return case["expect"].get("args", {}).get("verdict")
    return None


def _overclaims(records: list[dict], cases: dict[str, dict]) -> int:
    count = 0
    for r in records:
        if _expected_verdict(cases.get(r["case"])) == "unknown" and \
                r.get("verdict") in ("attack", "benign"):
            count += 1
    return count


def to_markdown(summary: dict, records: list[dict], cases: list[dict],
                models: list[str], repeats: int, stamp: str) -> str:
    expected = {c["id"]: c for c in cases}
    lines = [
        f"# 真实数据版工具调用 spike（{stamp}）",
        "",
        "> E2：CSIC/CIC 开源样本 + 真实规则/干跑/扫描，x86 CPU，单批固定样本；"
        "参照是确定性规则管线，不是地面真值。",
        "",
        "## 汇总",
        "",
        f"每 case 重复 {repeats} 次。`stable` = 全部重复都通过。",
        "",
        "| 模型 | 单步 | loop | 全稳定 case | 过度断言 | 错误 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for model in models:
        s = summary[model]
        lines.append(
            f"| {model} | {s['single_passes']}/{s['single_runs']} | "
            f"{s['loop_passes']}/{s['loop_runs']} | {s['stable_cases']}/{len(s['cases'])} | "
            f"{s['overclaim']} | {s['errors']} |")
    lines += ["", "## 逐 case", "",
              "| 模型 | case | 通过 | verdict 分布 | 证据对 | 延迟中位 ms | 备注 |",
              "| --- | --- | --- | --- | --- | --- | --- |"]
    for model in models:
        for case, c in summary[model]["cases"].items():
            verdicts = ",".join(str(v) for v in c["verdicts"])
            ev = "-" if c["evidence_ok"] is None else f"{c['evidence_ok']}/{c['runs']}"
            note = ""
            if c["errors"]:
                note = f"errors={c['errors']}"
            elif expected.get(case, {}).get("expect_verdict") == "unknown" and any(
                    v in ("attack", "benign") for v in c["verdicts"]):
                note = "expected unknown"
            lines.append(
                f"| {model} | {case} | {c['passes']}/{c['runs']} | "
                f"{verdicts} | {ev} | {c['latency_ms_median']} | {note} |")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="真实数据版智能体工具调用 spike")
    parser.add_argument("--models", nargs="+", default=DEFAULT_MODELS)
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--cases", nargs="*", default=None,
                        help="只跑这些 case id（默认全跑）")
    parser.add_argument("--out", default=str(HERE / "results"))
    parser.add_argument("--timeout", type=float, default=180.0)
    args = parser.parse_args(argv)

    print("加载真实样本与代码索引……", flush=True)
    t0 = time.monotonic()
    rt = Runtime()
    cases = build_cases(rt)
    if args.cases:
        wanted = set(args.cases)
        cases = [c for c in cases if c["id"] in wanted]
    print(f"case={len(cases)}，加载 {time.monotonic() - t0:.1f}s", flush=True)

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    records: list[dict] = []

    for model in args.models:
        w = rs.warmup(model, timeout=args.timeout)
        print(f"[warmup] {model}: {w:.1f}s", flush=True)
        for rep in range(1, args.repeats + 1):
            for case in cases:
                if case["mode"] == "single":
                    rec = run_single(model, case, rt, args.timeout)
                else:
                    rec = run_loop(model, case, rt, args.timeout)
                rec["repeat"] = rep
                records.append(rec)
                print(f"[{rep}/{args.repeats}] {model} {case['id']}: "
                      f"{'PASS' if rec['passed'] else 'FAIL'} "
                      f"{rec['latency_ms']}ms", flush=True)

    summary = summarize(records, args.models, args.repeats)
    for model in args.models:
        summary[model]["overclaim"] = _overclaims(
            [r for r in records if r["model"] == model], {c["id"]: c for c in cases})
    payload = {"timestamp": stamp, "models": args.models,
               "repeats": args.repeats, "summary": summary, "records": records}
    json_path = out_dir / f"real-{stamp}.json"
    md_path = out_dir / f"real-{stamp}.md"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(to_markdown(summary, records, cases, args.models,
                                   args.repeats, stamp), encoding="utf-8")
    print(f"\n写入 {json_path}\n写入 {md_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())