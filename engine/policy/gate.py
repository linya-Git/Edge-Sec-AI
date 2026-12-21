"""策略门：结构化请求在这里校验授权、目标与风险分级，模型不能绕过。

对应红线「AI 不能直接执行工具：LLM 只提交结构化任务，由策略层校验授权、目标和
风险」。`PolicyGate` 不关心请求是谁发起的（模型、人工脚本还是未来的主动探测
provider），只认 `PolicyRequest` 这组结构化字段；调用方负责把请求翻译成这个结构，
翻译错了会被这里的校验挡住，而不是信任调用方自称的分级。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from engine.audit import AuditLogger
from engine.policy.registry import AuthorizationRegistry

# 三级分级，字面对应 AGENTS.md「权限与策略」行的「只读/非破坏/利用分级」：
#   read-only              —— 不需要授权，平台默认允许；
#   active-non-destructive —— 主动探测但不改变目标状态，需要命中有效授权范围；
#   exploitation           —— 漏洞利用验证，需要授权范围 + 显式隔离环境标记。
TIERS = ("read-only", "active-non-destructive", "exploitation")


@dataclass(frozen=True)
class PolicyRequest:
    asset_id: str
    side_effect: str  # read-only / active / write，口径与 Capability.side_effect 一致
    tier: str = "read-only"
    isolated_environment: bool = False


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str


class PolicyGate:
    """所有主动/利用类请求的唯一校验入口；read-only 请求也经过这里，便于统一审计。"""

    def __init__(
        self,
        registry: AuthorizationRegistry,
        audit: Optional[AuditLogger] = None,
    ) -> None:
        self.registry = registry
        self.audit = audit

    def _decide(self, request: PolicyRequest) -> PolicyDecision:
        if request.side_effect == "write":
            return PolicyDecision(False, "平台禁止写入/执行能力")
        if request.tier not in TIERS:
            return PolicyDecision(False, f"未知分级：{request.tier!r}")
        if request.tier == "exploitation" and not request.isolated_environment:
            return PolicyDecision(False, "利用验证（exploitation）必须显式标注隔离环境")
        if request.tier == "read-only":
            if request.side_effect != "read-only":
                return PolicyDecision(
                    False, "分级为 read-only 但 side_effect 不是 read-only"
                )
            return PolicyDecision(True, "只读，无需授权")
        if request.side_effect != "active":
            return PolicyDecision(
                False, f"分级 {request.tier} 要求 side_effect=active：{request.side_effect!r}"
            )
        if not self.registry.is_authorized(asset_id=request.asset_id, side_effect="active"):
            return PolicyDecision(
                False, f"资产 {request.asset_id} 没有覆盖 active 的有效书面授权"
            )
        return PolicyDecision(True, "命中有效授权范围")

    def check(self, request: PolicyRequest) -> PolicyDecision:
        decision = self._decide(request)
        if self.audit is not None:
            # 审计只落元数据（资产标识、分级、结果），不落请求原文或自由文本理由。
            self.audit.record(
                "policy_check",
                mode="policy",
                target=request.asset_id,
                tier=request.tier,
                side_effect=request.side_effect,
                outcome="allowed" if decision.allowed else "denied",
            )
        return decision


__all__ = ["PolicyDecision", "PolicyGate", "PolicyRequest", "TIERS"]
