"""Falco 离线告警确定性归类规则：跑 CPU，不调用模型。

口径：
- 输入是 `FalcoAlert` 列表（外部 Falco 导出的离线告警，不运行 Falco、不连接主机）；
- Falco 规则已经触发；这里只做**确定性归类与级别映射**（按 Falco 规则名关键词
  与 tags 归类，级别来自 Falco priority 固定映射），不重新检测、不宣称独立检出；
- 每条告警都产出一条候选 Finding，`verification_status` 固定 `UNCONFIRMED`
  （外部规则触发不等于攻击成立，需人工复核）；
- 证据只写元数据（Falco 规则名/priority/时间/主机/进程/容器/tags），不含
  Falco output 原文或命令/文件路径；
- 建议只写人工核对文本，不生成或执行命令。
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from engine.connectors.falco import FalcoAlert


@dataclass(frozen=True)
class FalcoRule:
    rule_id: str
    category: str
    reason: str
    recommendation: str
    keywords: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()

    def matches(self, alert: FalcoAlert) -> bool:
        if not self.keywords and not self.tags:
            return True
        text = alert.rule.lower()
        if any(keyword in text for keyword in self.keywords):
            return True
        alert_tags = set(alert.tags)
        return any(tag in alert_tags for tag in self.tags)


FALCO_RULES: tuple[FalcoRule, ...] = (
    FalcoRule(
        rule_id="credential_access",
        category="凭证访问",
        reason="Falco 运行时告警：疑似凭证/敏感文件访问",
        recommendation="人工核对告警主机与进程上下文；确认是否授权访问敏感文件或凭据，必要时轮换凭据。",
        keywords=("sensitive file", "credential", "secret", "shadow",
                  "passwd", "password", "token", "private key",
                  "ssh key", "keyring"),
        tags=("mitre_credential_access", "t1555", "t1552", "t1003"),
    ),
    FalcoRule(
        rule_id="command_execution",
        category="命令执行",
        reason="Falco 运行时告警：疑似交互终端或命令执行行为",
        recommendation="人工核对告警主机、进程与容器上下文；确认是否为授权运维操作。",
        keywords=("terminal shell", "shell in", "shell spawned",
                  "spawned process", "unexpected exec", "command",
                  "run shell"),
        tags=("mitre_execution", "t1059"),
    ),
    FalcoRule(
        rule_id="system_tamper",
        category="系统文件篡改",
        reason="Falco 运行时告警：疑似系统目录或关键文件写入/修改",
        recommendation="人工核对告警主机上的变更来源与变更单；确认是否为授权变更。",
        keywords=("write below", "file modified", "binary dir",
                  "system file", "delete", "/etc", "/bin", "/usr"),
    ),
    FalcoRule(
        rule_id="network_activity",
        category="异常网络连接",
        reason="Falco 运行时告警：疑似异常外联或网络行为",
        recommendation="人工核对告警主机的目的地址、进程与业务用途；确认是否存在未授权外联。",
        keywords=("outbound", "connection", "network", "dns", "socket",
                  "listen", "remote"),
        tags=("mitre_exfiltration", "mitre_command_and_control",
              "t1048", "t1071", "t1571"),
    ),
    FalcoRule(
        rule_id="privilege_escalation",
        category="提权行为",
        reason="Falco 运行时告警：疑似提权或权限变更行为",
        recommendation="人工核对告警主机上的账号、进程与权限变更；确认是否为授权操作。",
        keywords=("privilege", "setuid", "sudo", "ptrace", "capability",
                  "setns", "unshare"),
        tags=("mitre_privilege_escalation", "t1548", "t1068"),
    ),
    FalcoRule(
        rule_id="persistence",
        category="持久化行为",
        reason="Falco 运行时告警：疑似持久化配置变更",
        recommendation="人工核对告警主机上的计划任务/服务/启动项变更；确认是否为授权变更。",
        keywords=("cron", "systemd", "authorized_keys", "startup",
                  "persistence", "schedule"),
        tags=("mitre_persistence", "t1053", "t1543", "t1547"),
    ),
    FalcoRule(
        rule_id="runtime_alert",
        category="运行时告警",
        reason="Falco 运行时告警（未归类到已知类别，保留原始规则名）",
        recommendation="人工核对 Falco 告警上下文与主机行为；确认是否误报或需要处置。",
    ),
)


@dataclass(frozen=True)
class FalcoFinding:
    finding_id: str
    alert_id: str
    rule_id: str
    category: str
    severity: str
    reason: str
    evidence: str
    falco_rule: str
    priority: str
    timestamp: str
    hostname: str
    process: str
    recommendation: str
    verification_status: str = "UNCONFIRMED"

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "alert_id": self.alert_id,
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "reason": self.reason,
            "evidence": self.evidence,
            "falco_rule": self.falco_rule,
            "priority": self.priority,
            "timestamp": self.timestamp,
            "hostname": self.hostname,
            "process": self.process,
            "recommendation": self.recommendation,
            "verification_status": self.verification_status,
        }


def _finding_id(alert_id: str, rule_id: str) -> str:
    digest = hashlib.sha256(f"{alert_id}|{rule_id}".encode("utf-8"))
    return "fr-" + digest.hexdigest()[:16]


def _evidence(alert: FalcoAlert) -> str:
    parts = [
        f"Falco 规则 {alert.rule}",
        f"priority={alert.priority}",
        f"time={alert.time}",
        f"host={alert.hostname or '-'}",
    ]
    if alert.source:
        parts.append(f"source={alert.source}")
    if alert.process:
        parts.append(f"process={alert.process}")
    if alert.container:
        parts.append(f"container={alert.container}")
    if alert.tags:
        parts.append("tags=" + ",".join(alert.tags))
    return "；".join(parts)


def falco_rules_fingerprint(
    rules: tuple[FalcoRule, ...] | None = None,
) -> str:
    rules = FALCO_RULES if rules is None else tuple(rules)
    lines = [
        f"{rule.rule_id}|{rule.category}|{','.join(rule.keywords)}|"
        f"{','.join(rule.tags)}\n"
        for rule in rules
    ]
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()[:16]


class FalcoDetector:
    """对 Falco 告警跑确定性归类规则；按告警顺序、规则表顺序输出。"""

    def __init__(self, rules: tuple[FalcoRule, ...] | None = None) -> None:
        self.rules = FALCO_RULES if rules is None else tuple(rules)

    @property
    def count(self) -> int:
        return len(self.rules)

    @property
    def fingerprint(self) -> str:
        return falco_rules_fingerprint(self.rules)

    def detect(self, alerts) -> tuple[FalcoFinding, ...]:
        findings: list[FalcoFinding] = []
        for alert in alerts:
            rule = next(
                (item for item in self.rules if item.matches(alert)),
                None,
            )
            if rule is None:
                continue
            findings.append(FalcoFinding(
                finding_id=_finding_id(alert.alert_id, rule.rule_id),
                alert_id=alert.alert_id,
                rule_id=rule.rule_id,
                category=rule.category,
                severity=alert.severity,
                reason=rule.reason,
                evidence=_evidence(alert),
                falco_rule=alert.rule,
                priority=alert.priority,
                timestamp=alert.time,
                hostname=alert.hostname,
                process=alert.process,
                recommendation=rule.recommendation,
            ))
        return tuple(findings)


__all__ = [
    "FALCO_RULES",
    "FalcoDetector",
    "FalcoFinding",
    "FalcoRule",
    "falco_rules_fingerprint",
]
