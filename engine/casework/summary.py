"""模板摘要：不调用模型，按证据逐条渲染；模型摘要只留可选接口，默认关。

摘要只引用 evidence_id，不写告警原文；模型后端失败时显式回退模板并在文本里注明。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Protocol


@dataclass(frozen=True)
class Summary:
    text: str
    generated_by: str = "template"
    fallback: bool = False
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "text": self.text,
            "generated_by": self.generated_by,
            "fallback": self.fallback,
            "note": self.note,
        }


class SummaryBackend(Protocol):
    """Phase B 可接的摘要接口；Phase A 不实现、CLI 不接。"""

    name: str

    def summarize_case(self, case) -> str: ...


def _get(evidence, key: str) -> str:
    if isinstance(evidence, dict):
        return str(evidence.get(key) or "")
    return str(getattr(evidence, key, "") or "")


def render_summary(
    case_id: str,
    alert: dict,
    adjudication: dict,
    plan: dict,
    evidence,
    *,
    generated_by: str = "template",
    note: str = "",
) -> str:
    verdict = str(adjudication.get("verdict") or "unknown")
    category = str(adjudication.get("category") or "")
    backend = str(adjudication.get("backend") or "未知")
    latency = adjudication.get("latency_ms")
    source = alert.get("source") or "未知"
    severity = alert.get("severity") or "未知"
    timestamp = alert.get("timestamp") or "未知"

    lines = [
        f"案件 {case_id}｜来源 {source}｜级别 {severity}｜时间 {timestamp}",
    ]
    if verdict == "attack":
        head = f"结论：attack（后端 {backend}"
        if isinstance(latency, int):
            head += f"，{latency}ms"
        head += "）"
        if category:
            head += f"；类别={category}"
        lines.append(head + "。")
    elif verdict == "benign":
        lines.append("结论：benign（无攻击证据）；不做处置。")
    else:
        lines.append("结论：unknown（规则未命中或证据不足）；不做处置，转人工复核。")

    lines.append("证据：")
    for item in evidence:
        lines.append(f"- {_get(item, 'evidence_id')}：{_get(item, 'summary')}")

    action = str(plan.get("action") or "none")
    level = str(plan.get("level") or "L0")
    if action == "none":
        lines.append(f"处置：无动作（{level}）；干跑，不执行。")
    else:
        label = str(plan.get("label") or action)
        target = str(plan.get("target") or "")
        line = f"处置：{label}（{action}，{level}）"
        if target:
            line += f"；目标={target}"
        lines.append(line + "；干跑，不执行。")

    lines.append("限制：关联告警与资产数据未接入（unavailable）。")
    if generated_by == "template":
        lines.append("摘要：模板生成，未调用模型。")
    else:
        lines.append(f"摘要：模型生成（{generated_by}），需人工复核。")
    if note:
        lines.append(f"注：{note}")
    return "\n".join(lines)


def template_summary(case_id: str, alert: dict, adjudication: dict,
                     plan: dict, evidence, *, note: str = "",
                     fallback: bool = False) -> Summary:
    text = render_summary(case_id, alert, adjudication, plan, evidence, note=note)
    return Summary(text=text, generated_by="template", fallback=fallback, note=note)


def summarize_case(case, backend: Optional[SummaryBackend] = None,
                   *, note: str = "") -> Summary:
    """默认模板；只有显式传 backend 才尝试模型摘要，失败显式回退。"""
    alert = case.alert_meta()
    if backend is not None:
        try:
            text = backend.summarize_case(case)
            if not isinstance(text, str) or not text.strip():
                raise ValueError("模型摘要为空")
            if note:
                text = text.rstrip() + f"\n注：{note}"
            return Summary(
                text=text, generated_by=getattr(backend, "name", "model"),
                fallback=False, note=note,
            )
        except Exception as exc:  # noqa: BLE001 - 失败必须回退并留痕
            reason = f"模型摘要失败，已回退模板：{type(exc).__name__}"
            if note:
                reason += f"；{note}"
            return template_summary(
                case.case_id, alert, case.adjudication, case.plan,
                case.evidence, note=reason, fallback=True,
            )
    return template_summary(
        case.case_id, alert, case.adjudication, case.plan, case.evidence,
        note=note,
    )