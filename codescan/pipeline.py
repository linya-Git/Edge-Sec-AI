"""分析管线的共用部分：静态排除与单条判定。

服务层 app.py 用流式版本驱动 UI；目录扫描 CLI 用这里的非流式版本。
两边共用 `partition_findings` / `judge_one`，避免规则口径分叉。
本模块不依赖 scanner / llm / rag 的具体实现，调用方传入可调用对象，
单测可以用纯函数替身。
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from codescan.suppress import explain_safe
from codescan.verify_advice import verification_for

STATUS_CONFIRMED = "confirmed"
STATUS_FALSE_POSITIVE = "false_positive"
STATUS_DEGRADED = "degraded"
STATUS_DROPPED = "dropped"


@dataclass(frozen=True)
class Verdict:
    """单条候选的判定结果，与 JudgeResult 解耦，便于测试。"""

    status: str
    note: str = ""
    latency_ms: int | None = None


@dataclass
class Analysis:
    findings: list[dict] = field(default_factory=list)
    summary: dict = field(default_factory=dict)
    error: str | None = None


def partition_findings(code: str, findings):
    """按静态证明把候选分成「已排除」和「待研判」两组，保持原序号。"""
    suppressed = []
    judgeable = []
    for position, finding in enumerate(findings, start=1):
        reason = explain_safe(code, finding.vuln_type, finding.line)
        if reason:
            suppressed.append((position, finding, reason))
        else:
            judgeable.append((position, finding))
    return suppressed, judgeable


def judge_one(finding, judge) -> Verdict:
    """调用模型判定单条候选；模型不可用时标为 degraded 而不是丢掉。"""
    result = judge(finding.vuln_type, finding.snippet)
    if result.verdict is False:
        return Verdict(
            STATUS_FALSE_POSITIVE,
            "小模型输出 False，认为这不是漏洞，已过滤。",
            result.latency_ms,
        )
    if result.verdict is None:
        if result.degraded:
            return Verdict(
                STATUS_DEGRADED, result.note or "判定超时/熔断", result.latency_ms
            )
        return Verdict(
            STATUS_DROPPED,
            result.note or "模型输出不是 True/False，无法判定。",
            result.latency_ms,
        )
    return Verdict(STATUS_CONFIRMED, "", result.latency_ms)


def _base(finding, index: int, latency_ms: int | None) -> dict:
    return {
        "index": index,
        "vuln_type": finding.vuln_type,
        "line": finding.line,
        "end_line": finding.end_line,
        "severity": finding.severity,
        "rule_id": finding.rule_id,
        "latency_ms": latency_ms,
    }


def analyze(
    code: str,
    *,
    scanner,
    judge,
    retrieve=None,
    explain=None,
    max_findings: int = 3,
) -> Analysis:
    """跑一遍「粗筛 → 静态排除 → 判定 → 模板（→ 解释）」，返回结构化结果。

    retrieve(vuln_type) 返回模板字典或 None；explain(**kwargs) 返回文本片段迭代器。
    两个都是可选的，缺省时报告里只保留告警与模板说明。
    """
    started = time.perf_counter()
    code = code or ""
    if not code.strip():
        # 目录里空文件很常见（如空的 __init__.py），不是执行失败。
        return Analysis(
            summary={
                "total": 0,
                "confirmed": 0,
                "false_positive": 0,
                "dropped": 0,
                "degraded": 0,
                "suppressed": 0,
                "unjudged": 0,
                "scan_ms": 0,
                "total_ms": 0,
            }
        )

    try:
        findings, scan_ms = scanner.scan(code, "python")
    except Exception as exc:
        return Analysis(error=f"扫描失败：{type(exc).__name__}: {exc}")

    total = len(findings)
    suppressed, judgeable = partition_findings(code, findings)
    to_judge = judgeable[: max(0, int(max_findings))]
    confirmed = false_positive = dropped = degraded = 0
    results: list[dict] = []

    for index, finding, reason in suppressed:
        results.append(
            {
                **_base(finding, index, None),
                "status": STATUS_FALSE_POSITIVE,
                "note": f"静态判定：{reason}，无需模型研判。",
            }
        )

    for index, finding in to_judge:
        try:
            verdict = judge_one(finding, judge)
        except Exception as exc:
            # 单条判定异常不应中断整个目录扫描，标为降级并保留原因。
            verdict = Verdict(
                STATUS_DEGRADED, f"判定异常：{type(exc).__name__}: {exc}", None
            )
        entry = {
            **_base(finding, index, verdict.latency_ms),
            "status": verdict.status,
            "note": verdict.note,
        }
        if verdict.status == STATUS_CONFIRMED:
            confirmed += 1
            entry["message"] = finding.message
            entry["snippet"] = finding.snippet
            verification = verification_for(finding.vuln_type)
            if verification:
                entry["verification"] = verification
            entry["template"] = ""
            entry["template_note"] = "未检索到匹配模板"
            if retrieve is not None:
                try:
                    template = retrieve(finding.vuln_type)
                except Exception:
                    template = None
                    entry["template_note"] = "检索失败，改用通用安全建议"
                if template:
                    method = "精确匹配" if template.get("method") == "exact" else "向量检索"
                    entry["template"] = template.get("template", "")
                    entry["template_note"] = (
                        f"{method} · 相似度 {float(template.get('score') or 0):.2f}"
                    )
            if explain is not None:
                chunks: list[str] = []
                try:
                    for chunk in explain(
                        vuln_type=finding.vuln_type,
                        snippet=finding.snippet,
                        template=entry["template"],
                        language="python",
                    ):
                        chunks.append(chunk)
                except Exception as exc:
                    chunks.append(f"\n\n> 解释生成失败：{exc}\n")
                entry["advice"] = "".join(chunks)
        elif verdict.status == STATUS_DEGRADED:
            degraded += 1
            entry["message"] = finding.message
            entry["snippet"] = finding.snippet
        elif verdict.status == STATUS_FALSE_POSITIVE:
            # 模型明确判否：算「误报/排除」，与「无法判定」分开统计。
            false_positive += 1
        else:
            # 模型输出不可用：算「无法判定」，不能算成误报。
            dropped += 1
        results.append(entry)

    results.sort(key=lambda item: item["index"])
    # 各状态分别计数，互不混算：
    # - false_positive：模型明确判否；suppressed：静态证明排除；
    # - dropped：模型输出不可用（无法判定）；
    # - unjudged：超出 max_findings 未研判。
    summary = {
        "total": total,
        "confirmed": confirmed,
        "false_positive": false_positive,
        "dropped": dropped,
        "degraded": degraded,
        "suppressed": len(suppressed),
        "unjudged": len(judgeable) - len(to_judge),
        "scan_ms": round(scan_ms),
        "total_ms": round((time.perf_counter() - started) * 1000),
    }
    return Analysis(findings=results, summary=summary)
