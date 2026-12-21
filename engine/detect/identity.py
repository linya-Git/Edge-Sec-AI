"""身份/账号快照确定性检测规则：跑 CPU，不调用模型。

口径：
- 输入是 `IdentitySnapshot` 列表（离线身份快照，不连 IdP、不查目录服务、不改账号）；
- 规则只看身份域策略（口令最小长度、锁定阈值）与启用账号的属性（角色、MFA、
  口令年龄、最近登录间隔）；
- 禁用账号不参与账号级规则；未导出的策略字段（默认 0）不猜测为弱配置；
- 命中即出候选 Finding，`verification_status` 固定 `UNCONFIRMED`
  （离线快照不等于风险成立，需人工复核）；
- 建议只写人工核对文本，不生成或执行命令。
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from engine.connectors.identity import IdentitySnapshot

WEAK_PASSWORD_LENGTH = 8
MAX_LOCKOUT_THRESHOLD = 5
STALE_PASSWORD_DAYS = 90
DORMANT_DAYS = 90
DEFAULT_ACCOUNT_NAMES = frozenset((
    "admin", "administrator", "root", "guest", "test", "test1", "user",
))
_EVIDENCE_NAMES = 5


def _names(items: list[tuple[str, int | None]]) -> str:
    shown = [
        name if days is None else f"{name}（{days} 天）"
        for name, days in items[:_EVIDENCE_NAMES]
    ]
    text = "、".join(shown)
    if len(items) > _EVIDENCE_NAMES:
        text += f" 等 {len(items)} 个"
    return text


@dataclass(frozen=True)
class IdentityRule:
    rule_id: str
    category: str
    severity: str
    reason: str
    recommendation: str

    def evidence(self, snapshot: IdentitySnapshot) -> str:
        """规则命中依据；未命中返回空串。"""
        policy = snapshot.policy
        if self.rule_id == "weak_password_policy":
            if 0 < policy.min_password_length < WEAK_PASSWORD_LENGTH:
                return (
                    f"最小口令长度 {policy.min_password_length}，"
                    f"低于 {WEAK_PASSWORD_LENGTH}"
                )
            return ""
        if self.rule_id == "weak_lockout_policy":
            if policy.lockout_threshold > MAX_LOCKOUT_THRESHOLD:
                return f"锁定阈值 {policy.lockout_threshold} 次"
            return ""
        enabled = [user for user in snapshot.users if user.enabled]
        if self.rule_id == "admin_without_mfa":
            hits = [(user.name, None) for user in enabled
                    if user.role == "admin" and not user.mfa]
            return f"管理员 {_names(hits)} 未启用 MFA" if hits else ""
        if self.rule_id == "default_account_enabled":
            hits = [(user.name, None) for user in enabled
                    if user.name.lower() in DEFAULT_ACCOUNT_NAMES]
            return f"启用中的通用/默认账号 {_names(hits)}" if hits else ""
        if self.rule_id == "stale_password":
            hits = [
                (user.name, user.password_age_days)
                for user in enabled
                if user.password_age_days is not None
                and user.password_age_days > STALE_PASSWORD_DAYS
            ]
            return f"口令超过 {STALE_PASSWORD_DAYS} 天未更换：{_names(hits)}" if hits else ""
        if self.rule_id == "dormant_privileged_account":
            hits = [
                (user.name, user.last_login_days)
                for user in enabled
                if user.role == "admin"
                and user.last_login_days is not None
                and user.last_login_days > DORMANT_DAYS
            ]
            return f"超过 {DORMANT_DAYS} 天未登录的管理员：{_names(hits)}" if hits else ""
        return ""


IDENTITY_RULES: tuple[IdentityRule, ...] = (
    IdentityRule(
        rule_id="weak_password_policy",
        category="弱口令策略",
        severity="high",
        reason="身份域口令最小长度低于安全基线",
        recommendation="人工核对口令策略与业务兼容性；确认是否提高最小口令长度并启用复杂度要求。",
    ),
    IdentityRule(
        rule_id="weak_lockout_policy",
        category="登录锁定策略",
        severity="medium",
        reason="身份域登录失败锁定阈值过宽",
        recommendation="人工核对锁定阈值与告警联动；确认是否收紧失败次数限制。",
    ),
    IdentityRule(
        rule_id="admin_without_mfa",
        category="管理员未启用双因素",
        severity="high",
        reason="存在未启用 MFA 的启用管理员账号",
        recommendation="人工核对管理员账号清单；确认是否启用 MFA 或收敛管理员权限。",
    ),
    IdentityRule(
        rule_id="default_account_enabled",
        category="通用/默认账号启用",
        severity="medium",
        reason="存在启用中的通用/默认命名账号",
        recommendation="人工核对账号归属与业务必要性；确认是否停用或改用实名账号。",
    ),
    IdentityRule(
        rule_id="stale_password",
        category="口令长期未更换",
        severity="medium",
        reason="启用账号口令超过 90 天未更换",
        recommendation="人工核对口令轮换要求；确认是否重置口令或调整口令最大有效期策略。",
    ),
    IdentityRule(
        rule_id="dormant_privileged_account",
        category="特权账号长期未登录",
        severity="medium",
        reason="管理员账号超过 90 天未登录",
        recommendation="人工核对该管理员账号是否仍需要；确认是否停用或降权。",
    ),
)


@dataclass(frozen=True)
class IdentityFinding:
    finding_id: str
    identity_key: str
    rule_id: str
    category: str
    severity: str
    reason: str
    evidence: str
    domain: str
    idp: str
    recommendation: str
    verification_status: str = "UNCONFIRMED"

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "identity_key": self.identity_key,
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "reason": self.reason,
            "evidence": self.evidence,
            "domain": self.domain,
            "idp": self.idp,
            "recommendation": self.recommendation,
            "verification_status": self.verification_status,
        }


def _finding_id(identity_key: str, rule_id: str) -> str:
    digest = hashlib.sha256(f"{identity_key}|{rule_id}".encode("utf-8"))
    return "idf-" + digest.hexdigest()[:16]


def _make_finding(snapshot: IdentitySnapshot, rule: IdentityRule,
                  evidence: str) -> IdentityFinding:
    return IdentityFinding(
        finding_id=_finding_id(snapshot.identity_key, rule.rule_id),
        identity_key=snapshot.identity_key,
        rule_id=rule.rule_id,
        category=rule.category,
        severity=rule.severity,
        reason=rule.reason,
        evidence=evidence,
        domain=snapshot.domain,
        idp=snapshot.idp,
        recommendation=rule.recommendation,
    )


def identity_rules_fingerprint(
    rules: tuple[IdentityRule, ...] | None = None,
) -> str:
    rules = IDENTITY_RULES if rules is None else tuple(rules)
    lines = [
        f"{rule.rule_id}|{rule.category}|{rule.severity}|"
        f"{WEAK_PASSWORD_LENGTH}|{MAX_LOCKOUT_THRESHOLD}|"
        f"{STALE_PASSWORD_DAYS}|{DORMANT_DAYS}\n"
        for rule in rules
    ]
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()[:16]


class IdentityDetector:
    """对身份/账号快照跑确定性规则；同一身份域命中多条时按规则表顺序输出。"""

    def __init__(self, rules: tuple[IdentityRule, ...] | None = None) -> None:
        self.rules = IDENTITY_RULES if rules is None else tuple(rules)

    @property
    def count(self) -> int:
        return len(self.rules)

    @property
    def fingerprint(self) -> str:
        return identity_rules_fingerprint(self.rules)

    def detect(self, snapshots) -> tuple[IdentityFinding, ...]:
        findings: list[IdentityFinding] = []
        for snapshot in snapshots:
            for rule in self.rules:
                evidence = rule.evidence(snapshot)
                if not evidence:
                    continue
                findings.append(_make_finding(snapshot, rule, evidence))
        return tuple(findings)


__all__ = [
    "DEFAULT_ACCOUNT_NAMES",
    "IDENTITY_RULES",
    "IdentityDetector",
    "IdentityFinding",
    "IdentityRule",
    "identity_rules_fingerprint",
]
