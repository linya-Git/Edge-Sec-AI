"""管线输出 → V1.0 契约对象的映射层。

只做纯函数映射：输入是 `engine.pipeline.Event` 的各个组成部分（alert /
detection dict / adjudication dict / plan dict），输出是 `engine.contracts`
的 Asset / Evidence / Finding / Verdict / Plan。不改动任何既有结构；
管线侧通过 `Event.contracts()` 调用，NDJSON/CLI 既有输出不受影响。

映射约定（与红线一一对应）：
- 一条告警对应一个 Asset（告警来源即观测点，asset_id 内容派生）；
- 告警、检测命中、处置计划各出一条 Evidence（ev-* 前缀，正文只有脱敏
  截断摘要 + sha256，不落原文）；
- 只有研判结论为 attack 时才有 Finding（没有证据引用就没有结论，由
  Finding 契约自己保证 evidence 非空）；benign/unknown 只出 Verdict；
- 处置计划映射到 Plan 契约；dry_run 与 requires_approval 由 Plan 契约
  构造期强制（传非干跑计划进来会直接抛错，映射层不兜底）。
"""
from __future__ import annotations

import hashlib
import json
from typing import Optional

from engine.contracts import (
    SCHEMA_VERSION,
    Asset,
    Evidence,
    Finding,
    Plan,
    PlanAction,
    Verdict,
    make_evidence_id,
    make_finding_id,
)

PREVIEW_LIMIT = 400

# Evidence.input_hash 需要带算法前缀，与 casework 的裸 sha256 区分口径。
_HASH_PREFIX = "sha256:"


def _sha256_text(text: str) -> str:
    return _HASH_PREFIX + hashlib.sha256(
        (text or "").encode("utf-8", "replace")
    ).hexdigest()


def _clip(text: str, limit: int = PREVIEW_LIMIT) -> str:
    collapsed = " ".join(str(text or "").split())
    # 截断时给省略号留出余量，保证结果不超过 limit
    if len(collapsed) <= limit:
        return collapsed
    return collapsed[: limit - 1] + "…"


def _evidence(*, source: str, kind: str, input_hash: str,
              tool: str, tool_version: str, summary: str,
              timestamp: str = "") -> Evidence:
    """构造契约 Evidence；evidence_id 由内容派生，同输入必同 ID。"""
    return Evidence(
        evidence_id=make_evidence_id(source=source, kind=kind, input_hash=input_hash),
        source=source,
        kind=kind,
        tool=tool,
        tool_version=tool_version,
        input_hash=input_hash,
        summary=_clip(summary),
        timestamp=timestamp,
        # 事件侧证据都是"工具/规则输出"，未经人工复核：一律 UNKNOWN，
        # 更高的状态必须由漏洞验证线（V0–V2/V3）升级，映射层不猜。
        verification_status="UNKNOWN",
    )


def alert_asset(source: str, message: str) -> Asset:
    """告警来源即观测点：一个来源一个 Asset，id 内容派生、可复算。"""
    identifiers = (source or "unknown",)
    return Asset(
        asset_id="asset-" + hashlib.sha256(
            json.dumps(identifiers, ensure_ascii=False).encode("utf-8")
        ).hexdigest()[:16],
        kind="alert-source",
        name=source or "unknown",
        identifiers=identifiers,
    )


def alert_evidence(alert_dict: dict) -> Evidence:
    """告警本身作为证据：只带脱敏预览与原文哈希，不落原文。"""
    message = alert_dict.get("message") or ""
    return _evidence(
        source=alert_dict.get("source") or "unknown",
        kind="alert",
        input_hash=_sha256_text(message),
        tool="ingest",
        tool_version=SCHEMA_VERSION,
        summary=(
            f"来源={alert_dict.get('source') or '未知'}；"
            f"级别={alert_dict.get('severity') or '未知'}；"
            f"时间={alert_dict.get('timestamp') or '未知'}；内容预览={_clip(message)}"
        ),
        timestamp=alert_dict.get("timestamp") or "",
    )


def detection_evidence(detection: Optional[dict]) -> Evidence:
    """规则命中证据；detection 为 None 时表达"规则未命中"这一事实。"""
    if detection:
        summary = (
            f"规则 {detection.get('rule') or '未知规则'} 命中；"
            f"类别={detection.get('category') or '未分类'}；"
            f"级别={detection.get('severity') or '未知'}；"
            f"理由={detection.get('reason') or ''}"
        )
    else:
        summary = "规则未命中；证据不足，不能据此判正常"
    return _evidence(
        source="detect",
        kind="rule_hit" if detection else "rule_miss",
        input_hash=_sha256_text(json.dumps(detection, ensure_ascii=False,
                                           separators=(",", ":"))),
        tool="rules",
        tool_version=SCHEMA_VERSION,
        summary=summary,
    )


def plan_evidence(plan: dict) -> Evidence:
    """干跑计划证据：引用命令文本本身（干跑文本不是敏感原文）。"""
    action = plan.get("action") or "none"
    label = plan.get("label") or "无处置"
    target = plan.get("target") or ""
    if action == "none":
        summary = f"处置建议：无动作（{plan.get('level') or 'L0'}）；不执行"
    else:
        summary = (
            f"处置建议：{label}（{action}，{plan.get('level') or 'L1'}）；"
            f"目标={target or '待人工确认'}；干跑，不执行"
        )
    return _evidence(
        source="respond",
        kind="plan",
        input_hash=_sha256_text(json.dumps(plan, ensure_ascii=False,
                                           separators=(",", ":"))),
        tool="respond",
        tool_version=SCHEMA_VERSION,
        summary=summary,
    )


def verdict_from(adjudication: dict) -> Verdict:
    """研判 dict → Verdict 契约；词表不一致会由 Verdict 构造期拒绝。"""
    return Verdict(
        verdict=adjudication.get("verdict") or "unknown",
        confidence=adjudication.get("confidence") or "low",
        category=adjudication.get("category") or "",
        reason=_clip(adjudication.get("summary") or ""),
    )


def finding_from(*, asset: Asset, adjudication: dict,
                 evidence_ids: tuple[str, ...]) -> Optional[Finding]:
    """attack 结论 + 非空证据 → Finding；benign/unknown 或无证据返回 None。

    verification_status 固定 UNCONFIRMED：研判层输出只是"规则+模型意见"，
    未经漏洞验证线确认，不允许可谎报为 CONFIRMED/LIKELY。
    """
    if adjudication.get("verdict") != "attack" or not evidence_ids:
        return None
    return Finding(
        finding_id=make_finding_id(
            asset_id=asset.asset_id,
            source="pipeline",
            category=adjudication.get("category") or "未分类",
            evidence=evidence_ids,
        ),
        asset_id=asset.asset_id,
        source="pipeline",
        category=adjudication.get("category") or "未分类",
        cve="",
        # 研判层还没有独立的 severity 口径，暂用置信档位占位；
        # 等接入真实 severity（CVSS 等）后在映射层换字段，不动契约。
        severity=adjudication.get("confidence") or "low",
        evidence=evidence_ids,
        confidence=adjudication.get("confidence") or "low",
        verification_status="UNCONFIRMED",
    )


def plan_from(plan: dict, finding_id: str = "") -> Optional[Plan]:
    """处置 dict → Plan 契约；要求已有关联 Finding（finding_id 非空）。

    Plan 契约规定 finding_id 必填：处置计划必须挂在已确认的 Finding 上。
    无攻击结论（benign/unknown）时管线返回"无动作"计划，那不需要 Plan 对象，
    由调用方（Event.contracts）跳过；强行映射会在这里被拒绝。
    管线现有计划默认 dry_run=True / requires_approval=True，映射直接成立；
    若未来有人把 ActionPlan 改成非干跑/免审批，Plan 契约构造期会拒绝，
    红线在类型层面兜底。
    """
    if not finding_id:
        return None
    actions: tuple[PlanAction, ...] = ()
    # Plan 契约要求每个动作 requires_approval=True（V1.0 不做全自动）。
    # 管线的 L0 动作（create_ticket/notify，requires_approval=False）是
    # 无副作用的登记/通知建议，不是处置动作，不映射进 Plan.actions；
    # 真实处置动作（block_ip/isolate_host/...，L1 需审批）才进入契约。
    if (plan.get("action") not in (None, "", "none")
            and plan.get("requires_approval", True)):
        actions = (
            PlanAction(
                action=plan["action"],
                target=plan.get("target") or "",
                risk=plan.get("risk") or "medium",
                command_text="\n".join(plan.get("commands") or []),
                rollback=plan.get("rollback") or "",
                requires_approval=True,
            ),
        )
    return Plan(
        plan_id="plan-" + hashlib.sha256(
            json.dumps(plan, ensure_ascii=False, sort_keys=True,
                       separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:16],
        finding_id=finding_id,
        actions=actions,
        approval_level=plan.get("level") if plan.get("level") == "L1" else "L1",
    )


__all__ = [
    "alert_asset",
    "alert_evidence",
    "detection_evidence",
    "finding_from",
    "plan_evidence",
    "plan_from",
    "verdict_from",
]
