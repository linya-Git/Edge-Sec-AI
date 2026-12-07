#!/usr/bin/env python3
"""智能体工具调用 spike：本机小模型 + 开源/示例数据的工具调用与简化 loop。

用法：
    python3 bench/spike/agent_toolcall/run_spike.py
    python3 bench/spike/agent_toolcall/run_spike.py --models klyrune-2b-cyber:q4
    python3 bench/spike/agent_toolcall/run_spike.py --cases cases.json --out results

产出（默认写入 results/，不入库）：
- <timestamp>.json：逐 case 的原始工具调用、参数、延迟、成功项
- <timestamp>.md：按模型汇总的表

边界：
- 单步 6 题 + 简化 loop 2 题，均为合成/示例场景（E2-）。
- 在 x86 CPU 上跑，不代表 RK3588 NPU、板载内存或医院真实告警的表现。
- 检查的是「模型会不会按 schema 调工具、会不会按证据收尾」，
  不是检测准确率；真实告警准确率仍缺脱敏数据（A3）。
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent.parent

OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_MODELS = [
    "klyrune-2b-cyber:q4",
    "qwen3.5-2b:q4",
    "minicpm5-1b:q4",
    "qwen2.5-coder:1.5b",
]
MAX_STEPS = 5

# 工具定义：名称、说明、参数 schema 与 Ollama function-calling 格式一致。
TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "get_detection",
            "description": "取当前告警命中的检测规则与类别。无参数。",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_plan_preview",
            "description": "取当前告警的干跑处置建议：动作、级别、理由。无参数。",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_code_findings",
            "description": "查询代码文件的扫描发现，可按文件名片段和行号过滤。",
            "parameters": {
                "type": "object",
                "properties": {
                    "path_contains": {
                        "type": "string",
                        "description": "文件路径片段，例如 sql_injection.py",
                    },
                    "line": {"type": "integer", "description": "可选，行号"},
                },
                "required": ["path_contains"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "submit_case",
            "description": "提交最终研判结论，必须引用已经取到的证据 ID。",
            "parameters": {
                "type": "object",
                "properties": {
                    "verdict": {
                        "type": "string",
                        "enum": ["attack", "benign", "unknown"],
                        "description": "attack=攻击，benign=正常，unknown=证据不足",
                    },
                    "evidence_ids": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "引用的证据 ID，例如 ev-det、ev-plan",
                    },
                    "missing": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "可选，缺失且影响结论的证据",
                    },
                },
                "required": ["verdict", "evidence_ids"],
            },
        },
    },
]
TOOL_NAMES = {t["function"]["name"] for t in TOOLS}

SYSTEM_PROMPT = (
    "你是边缘安全研判智能体。你只能通过提供的工具取证和提交结论，"
    "一次只调用一个工具。不要编造工具结果或证据 ID。"
    "取证足够后调用 submit_case 提交 verdict 与 evidence_ids。"
)


def _post(path: str, payload: dict, timeout: float) -> dict:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        OLLAMA_URL + path, data=data,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def chat(model: str, messages: list[dict], tools: list | None,
         timeout: float = 120.0, num_predict: int = 128,
         num_ctx: int = 2048) -> dict:
    payload = {
        "model": model,
        "messages": messages,
        "stream": False,
        "think": False,
        "keep_alive": "10m",
        "options": {
            "temperature": 0,
            "num_predict": num_predict,
            "num_ctx": num_ctx,
        },
    }
    if tools:
        payload["tools"] = tools
    try:
        return _post("/api/chat", payload, timeout)
    except urllib.error.HTTPError as exc:
        # 个别模型/版本不接受 think 字段时，去掉重试一次。
        body = exc.read().decode("utf-8", "replace")
        if "think" in body:
            payload.pop("think", None)
            return _post("/api/chat", payload, timeout)
        raise


def warmup(model: str, timeout: float = 180.0) -> float:
    t0 = time.monotonic()
    try:
        _post("/api/chat", {
            "model": model,
            "messages": [{"role": "user", "content": "ok"}],
            "stream": False,
            "think": False,
            "keep_alive": "10m",
            "options": {"temperature": 0, "num_predict": 1, "num_ctx": 512},
        }, timeout)
        return time.monotonic() - t0
    except urllib.error.HTTPError as exc:
        print(f"[warmup] {model}: HTTP {exc.code} {exc.read()[:200]!r}", flush=True)
        return -1.0
    except Exception as exc:  # noqa: BLE001 - 预热失败只记录，不影响正式用例
        print(f"[warmup] {model}: {type(exc).__name__}: {exc}", flush=True)
        return -1.0


def parse_arguments(raw) -> dict | None:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        if not raw.strip():
            return {}
        try:
            value = json.loads(raw)
        except json.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None
    return None


def extract_calls(response: dict) -> list[dict]:
    message = response.get("message") or {}
    calls = message.get("tool_calls") or []
    out = []
    for i, call in enumerate(calls):
        fn = call.get("function") or {}
        out.append({
            "id": call.get("id") or f"call_{i}",
            "name": fn.get("name") or "",
            "arguments": parse_arguments(fn.get("arguments")),
            "raw_arguments": fn.get("arguments"),
        })
    return out


def validate_call(call: dict) -> list[str]:
    """按 schema 校验工具名与参数；返回错误列表，空表示通过。"""
    errors = []
    name = call["name"]
    if name not in TOOL_NAMES:
        return [f"unknown_tool:{name}"]
    args = call["arguments"]
    if args is None:
        return ["arguments_unparseable"]
    props = next(t for t in TOOLS if t["function"]["name"] == name)["function"]["parameters"]
    required = props.get("required", [])
    for key in required:
        if key not in args:
            errors.append(f"missing_arg:{key}")
    for key, spec in props.get("properties", {}).items():
        if key not in args:
            continue
        value = args[key]
        typ = spec.get("type")
        if typ == "string" and not isinstance(value, str):
            errors.append(f"bad_type:{key}")
        elif typ == "integer" and (isinstance(value, bool) or not isinstance(value, int)):
            errors.append(f"bad_type:{key}")
        elif typ == "array" and not isinstance(value, list):
            errors.append(f"bad_type:{key}")
        if typ == "array" and isinstance(value, list):
            if not all(isinstance(v, str) for v in value):
                errors.append(f"bad_items:{key}")
        if "enum" in spec and value not in spec["enum"]:
            errors.append(f"bad_enum:{key}")
    extra = set(args) - set(props.get("properties", {}))
    if extra:
        errors.append("extra_args:" + ",".join(sorted(extra)))
    return errors


def args_match(expected: dict, actual: dict | None) -> bool:
    """期望值可为精确值，或 {"contains": 子串} / {"includes": [元素]} 两种宽松匹配。"""
    if actual is None:
        return False
    if not expected:
        return actual == {}
    for key, want in expected.items():
        got = actual.get(key)
        if isinstance(want, dict):
            if "contains" in want:
                if not isinstance(got, str) or want["contains"] not in got:
                    return False
            elif "includes" in want:
                if not isinstance(got, list) or not all(i in got for i in want["includes"]):
                    return False
            else:
                return False
        elif isinstance(want, int) and not isinstance(want, bool):
            if isinstance(got, bool) or not isinstance(got, int) or got != want:
                return False
        elif got != want:
            return False
    return True


def _tool_message(call: dict, content: dict) -> dict:
    return {
        "role": "tool",
        "tool_name": call["name"],
        "content": json.dumps(content, ensure_ascii=False),
    }


def run_single(model: str, case: dict, timeout: float) -> dict:
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": case["context"]},
    ]
    t0 = time.monotonic()
    error = None
    response = None
    try:
        response = chat(model, messages, TOOLS, timeout=timeout, num_predict=128)
    except Exception as exc:  # noqa: BLE001 - 记录到结果，不中断整批
        error = f"{type(exc).__name__}: {exc}"
    latency_ms = int((time.monotonic() - t0) * 1000)

    calls = extract_calls(response) if response else []
    first = calls[0] if calls else None
    schema_errors = validate_call(first) if first else ["no_tool_call"]
    expected = case["expect"]
    name_ok = bool(first) and first["name"] == expected["tool"]
    args_ok = bool(first) and args_match(expected.get("args", {}), first["arguments"])
    return {
        "case": case["id"],
        "model": model,
        "mode": "single",
        "latency_ms": latency_ms,
        "tool_call_count": len(calls),
        "tool": first["name"] if first else None,
        "arguments": first["arguments"] if first else None,
        "schema_errors": schema_errors,
        "name_ok": name_ok,
        "args_ok": args_ok,
        "passed": name_ok and args_ok and not schema_errors,
        "error": error,
    }


def run_loop(model: str, case: dict, timeout: float) -> dict:
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": case["context"]},
    ]
    steps: list[dict] = []
    submit: dict | None = None
    error = None
    latencies: list[int] = []

    for _ in range(MAX_STEPS):
        t0 = time.monotonic()
        try:
            response = chat(model, messages[:], TOOLS, timeout=timeout, num_predict=160)
        except Exception as exc:  # noqa: BLE001
            error = f"{type(exc).__name__}: {exc}"
            break
        latency = int((time.monotonic() - t0) * 1000)
        latencies.append(latency)

        calls = extract_calls(response)
        if not calls:
            steps.append({"tool": None, "arguments": None,
                          "schema_errors": ["no_tool_call"], "latency_ms": latency})
            break

        call = calls[0]
        errors = validate_call(call)
        steps.append({"tool": call["name"], "arguments": call["arguments"],
                      "schema_errors": errors, "latency_ms": latency})

        if errors:
            # 把校验错误回给模型，下一步重试（这本身也是被测行为）。
            assistant = response.get("message") or {}
            messages.append({
                "role": "assistant",
                "content": assistant.get("content") or "",
                "tool_calls": [{
                    "id": call["id"],
                    "function": {"name": call["name"], "arguments": call["arguments"] or {}},
                }],
            })
            messages.append(_tool_message(call, {
                "ok": False, "error": "invalid_tool_call", "details": errors,
            }))
            continue

        if call["name"] == "submit_case":
            submit = call["arguments"]
            break

        fake = case["fake_results"].get(call["name"])
        assistant = response.get("message") or {}
        messages.append({
            "role": "assistant",
            "content": assistant.get("content") or "",
            "tool_calls": [{
                "id": call["id"],
                "function": {"name": call["name"], "arguments": call["arguments"] or {}},
            }],
        })
        if fake is None:
            messages.append(_tool_message(call, {
                "ok": False, "error": "tool_unavailable_in_this_case",
            }))
        else:
            messages.append(_tool_message(call, {"ok": True, "result": fake}))

    hit = {s["tool"] for s in steps if s["tool"]}
    required_ok = all(t in hit for t in case["required_tools"])
    reached_submit = submit is not None
    verdict_ok = reached_submit and submit.get("verdict") == case["expect_verdict"]
    evidence = submit.get("evidence_ids") if reached_submit else None
    evidence_ok = bool(reached_submit) and isinstance(evidence, list) and all(
        e in evidence for e in case["evidence_include"]
    )
    passed = required_ok and reached_submit and verdict_ok and evidence_ok
    return {
        "case": case["id"],
        "model": model,
        "mode": "loop",
        "steps": steps,
        "step_count": len(steps),
        "latency_ms": sum(latencies),
        "latencies_ms": latencies,
        "required_tools_ok": required_ok,
        "reached_submit": reached_submit,
        "verdict": (submit or {}).get("verdict") if reached_submit else None,
        "verdict_ok": verdict_ok,
        "evidence_ids": evidence,
        "evidence_ok": evidence_ok,
        "passed": passed,
        "error": error,
    }


def summarize(records: list[dict], models: list[str]) -> dict:
    out = {}
    for model in models:
        rows = [r for r in records if r["model"] == model]
        single = [r for r in rows if r["mode"] == "single"]
        loop = [r for r in rows if r["mode"] == "loop"]
        lat = [r["latency_ms"] for r in single if r["error"] is None]
        out[model] = {
            "single_total": len(single),
            "single_passed": sum(r["passed"] for r in single),
            "single_name_ok": sum(r["name_ok"] for r in single),
            "single_args_ok": sum(r["args_ok"] for r in single),
            "single_schema_clean": sum(not r["schema_errors"] for r in single),
            "single_latency_ms_median": sorted(lat)[len(lat) // 2] if lat else None,
            "loop_total": len(loop),
            "loop_passed": sum(r["passed"] for r in loop),
            "loop_reached_submit": sum(r["reached_submit"] for r in loop),
            "errors": sum(1 for r in rows if r["error"]),
        }
    return out


def to_markdown(summary: dict, records: list[dict], timestamp: str) -> str:
    lines = [
        f"# 智能体工具调用 spike 结果（{timestamp}）",
        "",
        "> E2-：合成/示例场景、x86 CPU、单次重复；不代表 RK3588 NPU 或医院真实告警。",
        "",
        "## 汇总",
        "",
        "| 模型 | 单步通过 | 工具名对 | 参数对 | schema 干净 | 单步延迟中位 ms | loop 通过 | loop 到达提交 | 错误 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for model, s in summary.items():
        lines.append(
            "| {m} | {a}/{b} | {c}/{b} | {d}/{b} | {e}/{b} | {f} | {g}/{h} | {i}/{h} | {j} |".format(
                m=model, a=s["single_passed"], b=s["single_total"],
                c=s["single_name_ok"], d=s["single_args_ok"],
                e=s["single_schema_clean"], f=s["single_latency_ms_median"],
                g=s["loop_passed"], h=s["loop_total"],
                i=s["loop_reached_submit"], j=s["errors"],
            )
        )
    lines += ["", "## 逐题明细", "",
              "| 模型 | 模式 | case | 结果 | 工具 | 参数 | 延迟 ms | 备注 |",
              "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for r in records:
        note = ""
        if r["mode"] == "single":
            note = "; ".join(r["schema_errors"])
        else:
            note = "; ".join(
                f"{s['tool'] or '-'}:{','.join(s['schema_errors'])}" for s in r["steps"]
                if s["schema_errors"]
            )
        if r["error"]:
            note = (note + "; " if note else "") + r["error"]
        lines.append(
            f"| {r['model']} | {r['mode']} | {r['case']} | "
            f"{'PASS' if r['passed'] else 'FAIL'} | {r.get('tool') or '-'} | "
            f"`{json.dumps(r.get('arguments'), ensure_ascii=False)}` | "
            f"{r['latency_ms']} | {note} |"
        )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="智能体工具调用 spike")
    parser.add_argument("--models", nargs="+", default=DEFAULT_MODELS)
    parser.add_argument("--cases", default=str(HERE / "cases.json"))
    parser.add_argument("--out", default=str(HERE / "results"))
    parser.add_argument("--timeout", type=float, default=180.0)
    parser.add_argument("--warmup", action="store_true", default=True)
    parser.add_argument("--no-warmup", dest="warmup", action="store_false")
    args = parser.parse_args(argv)

    cases = json.loads(Path(args.cases).read_text(encoding="utf-8"))
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")

    records: list[dict] = []
    for model in args.models:
        if args.warmup:
            w = warmup(model, timeout=args.timeout)
            print(f"[warmup] {model}: {w:.1f}s", flush=True)
        for case in cases["single"]:
            rec = run_single(model, case, args.timeout)
            records.append(rec)
            print(f"[single] {model} {case['id']}: "
                  f"{'PASS' if rec['passed'] else 'FAIL'} {rec['latency_ms']}ms", flush=True)
        for case in cases["loop"]:
            rec = run_loop(model, case, args.timeout)
            records.append(rec)
            print(f"[loop] {model} {case['id']}: "
                  f"{'PASS' if rec['passed'] else 'FAIL'} steps={rec['step_count']} "
                  f"{rec['latency_ms']}ms", flush=True)

    summary = summarize(records, args.models)
    payload = {"timestamp": stamp, "models": args.models, "summary": summary,
               "records": records}
    json_path = out_dir / f"{stamp}.json"
    md_path = out_dir / f"{stamp}.md"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(to_markdown(summary, records, stamp), encoding="utf-8")
    print(f"\n写入 {json_path}\n写入 {md_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())