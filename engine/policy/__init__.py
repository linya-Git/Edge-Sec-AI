"""V1.0 权限与策略层：授权范围、工具白名单、策略门。

本片只建结构，不改动任何既有 provider/casework/respond 行为；现有
`Capability.side_effect`/`requires_authorization` 的声明方式保持不变，这里补的是
「声明之后谁来校验」——把 AGENTS.md「权限与策略」行里的「工具白名单、授权范围、
只读/非破坏/利用分级」落成可测试的代码，供后续渗透辅助线、主动探测类 provider
接入时复用（接入是后续适配层的事，这一片只建结构）。

红线对应：
- write 能力一律拒绝（PolicyGate 独立拒绝一次，不依赖 Capability 那边的校验）；
- active 能力必须命中覆盖该资产、覆盖当前时间的书面授权范围才放行；
- exploitation 分级必须显式标注隔离环境，否则一律拒绝（对应 V3 复现只能在隔离环境）；
- 授权范围不支持通配资产，必须逐条列出，防止"走了流程就默认全授权"。
"""
from engine.policy.gate import PolicyDecision, PolicyGate, PolicyRequest, TIERS
from engine.policy.loader import (
    AUTH_SCHEMA_VERSION,
    AuthorizationLoadError,
    load_authorizations,
)
from engine.policy.registry import AuthorizationRegistry
from engine.policy.scope import ALLOWED_SCOPE_EFFECTS, AuthorizationScope, ScopeError
from engine.policy.whitelist import ToolWhitelist, WhitelistError

__all__ = [
    "ALLOWED_SCOPE_EFFECTS",
    "AUTH_SCHEMA_VERSION",
    "TIERS",
    "AuthorizationLoadError",
    "AuthorizationRegistry",
    "AuthorizationScope",
    "PolicyDecision",
    "PolicyGate",
    "PolicyRequest",
    "ScopeError",
    "ToolWhitelist",
    "WhitelistError",
    "load_authorizations",
]
