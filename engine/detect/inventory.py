"""医疗设备/OT 被动快照检测规则：确定性、跑 CPU，不调用模型。

口径：
- 输入是 `DeviceObservation`（离线被动观测快照，不是主动探测结果）；
- 规则只看端口与协议字段，命中即出候选 Finding，`verification_status` 固定
  `UNCONFIRMED`（被动观测不等于漏洞存在，需人工复核）；
- 建议只写人工核对/收紧暴露面的文本，不生成或执行命令。
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from engine.connectors.inventory import DeviceObservation


@dataclass(frozen=True)
class InventoryRule:
    rule_id: str
    category: str
    severity: str
    reason: str
    recommendation: str
    ports: tuple[int, ...] = ()
    protocols: tuple[str, ...] = ()

    def evidence(self, observation: DeviceObservation) -> str:
        """返回命中依据（端口/协议），未命中返回空串。"""
        hits: list[str] = []
        for port in self.ports:
            if port in observation.open_ports:
                hits.append(f"端口 {port}")
        lowered = {item.lower() for item in observation.protocols}
        for protocol in self.protocols:
            if protocol in lowered:
                hits.append(f"协议 {protocol}")
        return "、".join(hits)


INVENTORY_RULES: tuple[InventoryRule, ...] = (
    InventoryRule(
        rule_id="telnet_exposed",
        category="不安全管理服务",
        severity="high",
        reason="Telnet 明文管理端口暴露",
        recommendation="人工核对设备是否需要 Telnet；如非必需，在维护窗口关闭或限制到管理网段。",
        ports=(23,),
    ),
    InventoryRule(
        rule_id="ftp_exposed",
        category="不安全管理服务",
        severity="high",
        reason="FTP 明文文件传输端口暴露",
        recommendation="人工核对是否需要 FTP；优先改为加密传输或限制来源。",
        ports=(21,),
    ),
    InventoryRule(
        rule_id="smb_exposed",
        category="不安全管理服务",
        severity="high",
        reason="SMB 文件共享端口暴露",
        recommendation="人工核对共享是否必需；限制到必要网段并核对补丁状态。",
        ports=(445,),
    ),
    InventoryRule(
        rule_id="rdp_exposed",
        category="不安全管理服务",
        severity="medium",
        reason="RDP 远程桌面端口暴露",
        recommendation="人工核对远程桌面是否必需；限制来源并确认访问审计。",
        ports=(3389,),
    ),
    InventoryRule(
        rule_id="vnc_exposed",
        category="不安全管理服务",
        severity="medium",
        reason="VNC 远程桌面端口暴露",
        recommendation="人工核对 VNC 是否必需；确认认证方式并限制来源。",
        ports=(5900,),
    ),
    InventoryRule(
        rule_id="rservices_exposed",
        category="不安全管理服务",
        severity="high",
        reason="r 系列明文服务端口暴露",
        recommendation="人工核对 r 系列服务是否必需；非必需时关闭。",
        ports=(512, 513, 514),
    ),
    InventoryRule(
        rule_id="dicom_cleartext",
        category="明文医疗协议",
        severity="medium",
        reason="DICOM 明文协议（无传输加密）",
        recommendation="人工核对 DICOM 是否仅限医疗网段；评估传输加密或网络隔离。",
        ports=(104, 11112),
        protocols=("dicom",),
    ),
    InventoryRule(
        rule_id="hl7_cleartext",
        category="明文医疗协议",
        severity="medium",
        reason="HL7 明文协议（无传输加密）",
        recommendation="人工核对 HL7 接口是否仅限医疗网段；评估 TLS 网关或网络隔离。",
        ports=(2575,),
        protocols=("hl7", "hl7v2"),
    ),
    InventoryRule(
        rule_id="modbus_exposed",
        category="明文工控协议",
        severity="high",
        reason="Modbus 明文无认证协议暴露",
        recommendation="人工核对 Modbus 是否仅限隔离网段；评估网络分段与访问控制。",
        ports=(502,),
        protocols=("modbus",),
    ),
)


BASELINE_RULES: tuple[InventoryRule, ...] = (
    InventoryRule(
        rule_id="baseline_new_device",
        category="基线漂移",
        severity="medium",
        reason="新设备出现（基线中未见过）",
        recommendation="人工核对设备归属与接入审批；确认是否为临时接入。",
    ),
    InventoryRule(
        rule_id="baseline_new_port",
        category="基线漂移",
        severity="high",
        reason="设备新增开放端口（基线中未见）",
        recommendation="人工核对新增端口用途；确认是否为配置变更或异常开放。",
    ),
    InventoryRule(
        rule_id="baseline_new_protocol",
        category="基线漂移",
        severity="medium",
        reason="设备新增协议（基线中未见）",
        recommendation="人工核对新增协议用途；确认是否在预期网段与业务内。",
    ),
)


BASELINE_RULE_IDS: frozenset[str] = frozenset(
    rule.rule_id for rule in BASELINE_RULES
)


@dataclass(frozen=True)
class DeviceBaseline:
    """基线里某台设备的观测面（端口/协议并集）。"""

    ip: str
    ports: frozenset[int]
    protocols: frozenset[str]


def build_baseline(observations) -> dict[str, DeviceBaseline]:
    """按 IP 汇总基线快照的端口与协议并集；同一 IP 多条观测取并集。"""
    merged: dict[str, tuple[set[int], set[str]]] = {}
    for observation in observations:
        ports, protocols = merged.setdefault(observation.ip, (set(), set()))
        ports.update(observation.open_ports)
        protocols.update(item.lower() for item in observation.protocols)
    return {
        ip: DeviceBaseline(ip=ip, ports=frozenset(ports),
                           protocols=frozenset(protocols))
        for ip, (ports, protocols) in merged.items()
    }


def baseline_rules_fingerprint(
    rules: tuple[InventoryRule, ...] | None = None,
) -> str:
    rules = BASELINE_RULES if rules is None else tuple(rules)
    lines = [
        f"{rule.rule_id}|{rule.category}|{rule.severity}\n"
        for rule in rules
    ]
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()[:16]


def _baseline_findings(
    observation: DeviceObservation,
    baseline: dict[str, DeviceBaseline],
) -> tuple[InventoryFinding, ...]:
    rules = {rule.rule_id: rule for rule in BASELINE_RULES}
    out: list[InventoryFinding] = []
    profile = baseline.get(observation.ip)
    if profile is None:
        rule = rules["baseline_new_device"]
        out.append(_make_finding(observation, rule, f"基线无该 IP：{observation.ip}"))
        return tuple(out)
    new_ports = sorted(set(observation.open_ports) - set(profile.ports))
    if new_ports:
        rule = rules["baseline_new_port"]
        evidence = "、".join(f"端口 {port}" for port in new_ports)
        out.append(_make_finding(observation, rule, evidence))
    new_protocols = sorted(
        {item.lower() for item in observation.protocols} - set(profile.protocols))
    if new_protocols:
        rule = rules["baseline_new_protocol"]
        evidence = "、".join(f"协议 {item}" for item in new_protocols)
        out.append(_make_finding(observation, rule, evidence))
    return tuple(out)


@dataclass(frozen=True)
class InventoryFinding:
    finding_id: str
    observation_id: str
    rule_id: str
    category: str
    severity: str
    reason: str
    evidence: str
    ip: str
    device_class: str
    recommendation: str
    verification_status: str = "UNCONFIRMED"

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "observation_id": self.observation_id,
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "reason": self.reason,
            "evidence": self.evidence,
            "ip": self.ip,
            "device_class": self.device_class,
            "recommendation": self.recommendation,
            "verification_status": self.verification_status,
        }


def _finding_id(observation_id: str, rule_id: str) -> str:
    digest = hashlib.sha256(f"{observation_id}|{rule_id}".encode("utf-8"))
    return "if-" + digest.hexdigest()[:16]


def _make_finding(observation: DeviceObservation, rule: InventoryRule,
                  evidence: str) -> InventoryFinding:
    return InventoryFinding(
        finding_id=_finding_id(observation.observation_id, rule.rule_id),
        observation_id=observation.observation_id,
        rule_id=rule.rule_id,
        category=rule.category,
        severity=rule.severity,
        reason=rule.reason,
        evidence=evidence,
        ip=observation.ip,
        device_class=observation.device_class,
        recommendation=rule.recommendation,
    )


def inventory_rules_fingerprint(
    rules: tuple[InventoryRule, ...] | None = None,
) -> str:
    rules = INVENTORY_RULES if rules is None else tuple(rules)
    lines = [
        f"{rule.rule_id}|{rule.category}|{rule.severity}|"
        f"{','.join(map(str, rule.ports))}|{','.join(rule.protocols)}\n"
        for rule in rules
    ]
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()[:16]


class InventoryDetector:
    """对被动设备快照跑确定性规则；同一观测命中多条时按规则表顺序输出。"""

    def __init__(self, rules: tuple[InventoryRule, ...] | None = None) -> None:
        self.rules = INVENTORY_RULES if rules is None else tuple(rules)

    @property
    def count(self) -> int:
        return len(self.rules)

    @property
    def fingerprint(self) -> str:
        return inventory_rules_fingerprint(self.rules)

    def detect(
        self,
        observation: DeviceObservation,
        *,
        baseline: dict[str, DeviceBaseline] | None = None,
    ) -> tuple[InventoryFinding, ...]:
        """跑规则；给出 baseline 时再追加基线漂移发现（None 表示不做基线对比）。"""
        findings: list[InventoryFinding] = []
        for rule in self.rules:
            evidence = rule.evidence(observation)
            if not evidence:
                continue
            findings.append(_make_finding(observation, rule, evidence))
        if baseline is not None:
            findings.extend(_baseline_findings(observation, baseline))
        return tuple(findings)


__all__ = [
    "BASELINE_RULE_IDS",
    "BASELINE_RULES",
    "INVENTORY_RULES",
    "DeviceBaseline",
    "InventoryDetector",
    "InventoryFinding",
    "InventoryRule",
    "baseline_rules_fingerprint",
    "build_baseline",
    "inventory_rules_fingerprint",
]
