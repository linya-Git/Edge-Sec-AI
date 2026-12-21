"""云资源配置快照确定性检测规则：跑 CPU，不调用模型。

口径：
- 输入是 `CloudResource` 列表（离线导出快照，不调用云 API、不改配置）；
- 规则只看资源类型、public、encryption 与 open_ports 字段；
- 命中即出候选 Finding，`verification_status` 固定 `UNCONFIRMED`
  （离线导出快照不等于风险成立，需人工复核）；
- 建议只写人工核对文本，不生成或执行命令。
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from engine.connectors.cloud import CloudResource


@dataclass(frozen=True)
class CloudRule:
    rule_id: str
    category: str
    severity: str
    reason: str
    recommendation: str
    resource_types: tuple[str, ...] = ()
    ports: tuple[int, ...] = ()
    require_public: bool = False
    require_encryption: str = ""

    def evidence(self, resource: CloudResource) -> str:
        """规则命中依据；未命中返回空串。"""
        if self.resource_types and resource.resource_type not in self.resource_types:
            return ""
        if self.require_public and not resource.public:
            return ""
        if self.require_encryption and resource.encryption != self.require_encryption:
            return ""
        hits: list[str] = []
        if self.resource_types:
            hits.append(f"类型 {resource.resource_type}")
        if self.require_public:
            hits.append("public=true")
        if self.require_encryption:
            hits.append(f"加密={resource.encryption}")
        if self.ports:
            matched = [port for port in self.ports if port in resource.open_ports]
            if not matched:
                return ""
            hits.append("端口 " + "、".join(str(port) for port in matched))
        return "；".join(hits)


_STORAGE_TYPES = ("storage_bucket", "object_storage")
_DATABASE_TYPES = ("database", "rds", "sql_instance")
_INSTANCE_TYPES = ("instance", "vm", "ecs")
_K8S_TYPES = ("k8s_cluster", "kubernetes_cluster")


CLOUD_RULES: tuple[CloudRule, ...] = (
    CloudRule(
        rule_id="public_storage",
        category="公共存储暴露",
        severity="high",
        reason="存储桶公网可访问",
        recommendation="人工核对桶策略与业务必要性；确认是否关闭公网访问或限制来源。",
        resource_types=_STORAGE_TYPES,
        require_public=True,
    ),
    CloudRule(
        rule_id="unencrypted_storage",
        category="存储未加密",
        severity="medium",
        reason="存储/数据库未启用加密",
        recommendation="人工核对数据敏感级别与加密要求；评估启用服务端加密。",
        resource_types=_STORAGE_TYPES + _DATABASE_TYPES + ("disk", "volume"),
        require_encryption="none",
    ),
    CloudRule(
        rule_id="public_database",
        category="数据库公网暴露",
        severity="high",
        reason="数据库实例公网可访问",
        recommendation="人工核对数据库访问来源；确认是否关闭公网地址或限制到内网。",
        resource_types=_DATABASE_TYPES,
        require_public=True,
    ),
    CloudRule(
        rule_id="open_admin_port",
        category="管理端口暴露",
        severity="high",
        reason="管理端口对外开放",
        recommendation="人工核对安全组/主机端口来源；确认是否限制到管理网段。",
        ports=(22, 23, 3389, 5900),
    ),
    CloudRule(
        rule_id="open_database_port",
        category="数据库端口暴露",
        severity="high",
        reason="数据库/缓存端口对外开放",
        recommendation="人工核对端口暴露范围；确认是否仅允许应用网段访问。",
        ports=(1433, 3306, 5432, 6379, 27017),
    ),
    CloudRule(
        rule_id="public_k8s_api",
        category="容器/K8s 暴露",
        severity="high",
        reason="Kubernetes 集群 API 公网暴露",
        recommendation="人工核对集群 API 访问控制与来源限制；确认是否收敛到内网或堡垒机。",
        resource_types=_K8S_TYPES,
        require_public=True,
    ),
    CloudRule(
        rule_id="public_instance",
        category="公网实例暴露",
        severity="medium",
        reason="云主机具有公网地址",
        recommendation="人工核对主机公网暴露必要性；确认是否收敛入口或加访问控制。",
        resource_types=_INSTANCE_TYPES,
        require_public=True,
    ),
)


@dataclass(frozen=True)
class CloudFinding:
    finding_id: str
    resource_key: str
    rule_id: str
    category: str
    severity: str
    reason: str
    evidence: str
    provider: str
    account_id: str
    resource_id: str
    resource_type: str
    region: str
    recommendation: str
    verification_status: str = "UNCONFIRMED"

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "resource_key": self.resource_key,
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "reason": self.reason,
            "evidence": self.evidence,
            "provider": self.provider,
            "account_id": self.account_id,
            "resource_id": self.resource_id,
            "resource_type": self.resource_type,
            "region": self.region,
            "recommendation": self.recommendation,
            "verification_status": self.verification_status,
        }


def _finding_id(resource_key: str, rule_id: str) -> str:
    digest = hashlib.sha256(f"{resource_key}|{rule_id}".encode("utf-8"))
    return "cf-" + digest.hexdigest()[:16]


def _make_finding(resource: CloudResource, rule: CloudRule,
                  evidence: str) -> CloudFinding:
    return CloudFinding(
        finding_id=_finding_id(resource.resource_key, rule.rule_id),
        resource_key=resource.resource_key,
        rule_id=rule.rule_id,
        category=rule.category,
        severity=rule.severity,
        reason=rule.reason,
        evidence=evidence,
        provider=resource.provider,
        account_id=resource.account_id,
        resource_id=resource.resource_id,
        resource_type=resource.resource_type,
        region=resource.region,
        recommendation=rule.recommendation,
    )


def cloud_rules_fingerprint(
    rules: tuple[CloudRule, ...] | None = None,
) -> str:
    rules = CLOUD_RULES if rules is None else tuple(rules)
    lines = [
        f"{rule.rule_id}|{rule.category}|{rule.severity}|"
        f"{','.join(rule.resource_types)}|{','.join(map(str, rule.ports))}|"
        f"{int(rule.require_public)}|{rule.require_encryption}\n"
        for rule in rules
    ]
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()[:16]


class CloudDetector:
    """对云配置快照跑确定性规则；同一资源命中多条时按规则表顺序输出。"""

    def __init__(self, rules: tuple[CloudRule, ...] | None = None) -> None:
        self.rules = CLOUD_RULES if rules is None else tuple(rules)

    @property
    def count(self) -> int:
        return len(self.rules)

    @property
    def fingerprint(self) -> str:
        return cloud_rules_fingerprint(self.rules)

    def detect(self, resources) -> tuple[CloudFinding, ...]:
        findings: list[CloudFinding] = []
        for resource in resources:
            for rule in self.rules:
                evidence = rule.evidence(resource)
                if not evidence:
                    continue
                findings.append(_make_finding(resource, rule, evidence))
        return tuple(findings)


__all__ = [
    "CLOUD_RULES",
    "CloudDetector",
    "CloudFinding",
    "CloudRule",
    "cloud_rules_fingerprint",
]
