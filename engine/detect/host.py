"""主机/端点快照确定性检测规则：跑 CPU，不调用模型。

口径：
- 输入是 `HostSnapshot` 列表（离线主机快照，不连主机、不执行命令、不主动探测）；
- 规则只看监听端口（端口/协议/绑定地址）与运行中的服务名；
- 监听在回环地址（127.x / ::1 / localhost）的端口不算暴露；未运行的服务不算命中；
- 命中即出候选 Finding，`verification_status` 固定 `UNCONFIRMED`
  （离线快照不等于风险成立，需人工复核）；
- 建议只写人工核对文本，不生成或执行命令。
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from engine.connectors.host import HostSnapshot


def _is_loopback(bind: str) -> bool:
    value = (bind or "").strip().lower()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if value in ("localhost", "::1"):
        return True
    return value.startswith("127.")


@dataclass(frozen=True)
class HostRule:
    rule_id: str
    category: str
    severity: str
    reason: str
    recommendation: str
    ports: tuple[int, ...] = ()
    services: tuple[str, ...] = ()

    def evidence(self, snapshot: HostSnapshot) -> str:
        """规则命中依据；未命中返回空串。"""
        if self.ports:
            hits = [
                f"{port}/{proto}@{bind}"
                for port, proto, bind in snapshot.listening
                if port in self.ports and not _is_loopback(bind)
            ]
            if hits:
                return "暴露监听 " + "、".join(hits)
        if self.services:
            hits = [
                name
                for name, state in snapshot.services
                if state == "running" and name in self.services
            ]
            if hits:
                return "运行中服务 " + "、".join(hits)
        return ""


HOST_RULES: tuple[HostRule, ...] = (
    HostRule(
        rule_id="plaintext_admin_port",
        category="明文管理端口",
        severity="high",
        reason="主机在非回环地址监听明文管理端口",
        recommendation="人工核对端口监听来源与业务必要性；确认是否停用明文管理协议或限制到管理网段。",
        ports=(21, 23, 69, 161, 512, 513, 514),
    ),
    HostRule(
        rule_id="remote_desktop_port",
        category="远程桌面暴露",
        severity="high",
        reason="主机在非回环地址监听远程桌面/VNC 端口",
        recommendation="人工核对远程桌面服务暴露范围；确认是否限制来源地址或关闭不必要服务。",
        ports=(3389, 5900),
    ),
    HostRule(
        rule_id="database_port",
        category="数据库端口暴露",
        severity="high",
        reason="主机在非回环地址监听数据库端口",
        recommendation="人工核对数据库监听地址与访问来源；确认是否仅绑定本机或限制到应用网段。",
        ports=(1433, 3306, 5432, 6379, 27017),
    ),
    HostRule(
        rule_id="file_share_port",
        category="文件共享端口暴露",
        severity="high",
        reason="主机在非回环地址监听文件共享端口",
        recommendation="人工核对文件共享服务暴露范围；确认是否限制来源或停用不必要共享。",
        ports=(139, 445),
    ),
    HostRule(
        rule_id="risky_service",
        category="高危服务运行",
        severity="medium",
        reason="主机运行明文管理/文件传输类高危服务",
        recommendation="人工核对服务运行必要性；确认是否停用明文管理或文件传输服务。",
        services=("telnetd", "telnet", "ftpd", "vsftpd", "proftpd",
                  "ftp", "rshd", "rlogind", "tftpd"),
    ),
)


@dataclass(frozen=True)
class HostFinding:
    finding_id: str
    host_key: str
    rule_id: str
    category: str
    severity: str
    reason: str
    evidence: str
    hostname: str
    os: str
    recommendation: str
    verification_status: str = "UNCONFIRMED"

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "host_key": self.host_key,
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "reason": self.reason,
            "evidence": self.evidence,
            "hostname": self.hostname,
            "os": self.os,
            "recommendation": self.recommendation,
            "verification_status": self.verification_status,
        }


def _finding_id(host_key: str, rule_id: str) -> str:
    digest = hashlib.sha256(f"{host_key}|{rule_id}".encode("utf-8"))
    return "hf-" + digest.hexdigest()[:16]


def _make_finding(snapshot: HostSnapshot, rule: HostRule,
                  evidence: str) -> HostFinding:
    return HostFinding(
        finding_id=_finding_id(snapshot.host_key, rule.rule_id),
        host_key=snapshot.host_key,
        rule_id=rule.rule_id,
        category=rule.category,
        severity=rule.severity,
        reason=rule.reason,
        evidence=evidence,
        hostname=snapshot.hostname,
        os=snapshot.os,
        recommendation=rule.recommendation,
    )


def host_rules_fingerprint(
    rules: tuple[HostRule, ...] | None = None,
) -> str:
    rules = HOST_RULES if rules is None else tuple(rules)
    lines = [
        f"{rule.rule_id}|{rule.category}|{rule.severity}|"
        f"{','.join(map(str, rule.ports))}|"
        f"{','.join(rule.services)}\n"
        for rule in rules
    ]
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()[:16]


class HostDetector:
    """对主机快照跑确定性规则；同一主机命中多条时按规则表顺序输出。"""

    def __init__(self, rules: tuple[HostRule, ...] | None = None) -> None:
        self.rules = HOST_RULES if rules is None else tuple(rules)

    @property
    def count(self) -> int:
        return len(self.rules)

    @property
    def fingerprint(self) -> str:
        return host_rules_fingerprint(self.rules)

    def detect(self, snapshots) -> tuple[HostFinding, ...]:
        findings: list[HostFinding] = []
        for snapshot in snapshots:
            for rule in self.rules:
                evidence = rule.evidence(snapshot)
                if not evidence:
                    continue
                findings.append(_make_finding(snapshot, rule, evidence))
        return tuple(findings)


__all__ = [
    "HOST_RULES",
    "HostDetector",
    "HostFinding",
    "HostRule",
    "host_rules_fingerprint",
]
