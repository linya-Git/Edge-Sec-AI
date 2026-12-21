"""网络流快照确定性检测规则：跑 CPU，不调用模型。

口径：
- 输入是 `FlowRecord` 列表（离线被动导出快照，不抓包、不主动探测）；
- 单流规则只看目的端口与字节数，聚合规则按源地址统计不同目的端口数；
- 命中即出候选 Finding，`verification_status` 固定 `UNCONFIRMED`
  （离线流快照不等于攻击成立，需人工复核）；
- 建议只写人工核对文本，不生成或执行命令。
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from engine.connectors.flows import FlowRecord


@dataclass(frozen=True)
class FlowRule:
    rule_id: str
    category: str
    severity: str
    reason: str
    recommendation: str
    ports: tuple[int, ...] = ()
    min_bytes: int = 0
    threshold: int = 0

    def evidence(self, flow: FlowRecord) -> str:
        """单流规则命中依据；未命中或非单流规则返回空串。"""
        if not self.ports and not self.min_bytes:
            return ""
        if self.ports and flow.dst_port not in self.ports:
            return ""
        if self.min_bytes and flow.bytes < self.min_bytes:
            return ""
        hits: list[str] = []
        if self.ports:
            hits.append(f"目的端口 {flow.dst_port}")
        if self.min_bytes:
            hits.append(f"字节数 {flow.bytes} ≥ {self.min_bytes}")
        return "、".join(hits)


FLOW_RULES: tuple[FlowRule, ...] = (
    FlowRule(
        rule_id="telnet_flow",
        category="明文管理服务",
        severity="high",
        reason="Telnet 明文管理流量",
        recommendation="人工核对源/目的资产与业务用途；确认是否需要改为加密管理协议。",
        ports=(23,),
    ),
    FlowRule(
        rule_id="ftp_flow",
        category="明文管理服务",
        severity="high",
        reason="FTP 明文文件传输流量",
        recommendation="人工核对文件传输业务；确认是否需要改为加密传输。",
        ports=(21,),
    ),
    FlowRule(
        rule_id="rservices_flow",
        category="明文管理服务",
        severity="high",
        reason="r 系列明文服务流量",
        recommendation="人工核对 r 系列服务是否仍在用；非必需时关闭。",
        ports=(512, 513, 514),
    ),
    FlowRule(
        rule_id="smb_flow",
        category="明文管理服务",
        severity="high",
        reason="SMB 文件共享流量",
        recommendation="人工核对共享访问双方与业务必要性；确认是否限制在必要网段。",
        ports=(445,),
    ),
    FlowRule(
        rule_id="dicom_flow",
        category="明文医疗协议",
        severity="medium",
        reason="DICOM 明文医疗流量",
        recommendation="人工核对是否为医疗网段内影像业务；评估网络隔离或加密网关。",
        ports=(104, 11112),
    ),
    FlowRule(
        rule_id="modbus_flow",
        category="明文工控协议",
        severity="high",
        reason="Modbus 明文工控流量",
        recommendation="人工核对是否为隔离网段内工控业务；评估分段与访问控制。",
        ports=(502,),
    ),
    FlowRule(
        rule_id="dns_large_payload",
        category="异常流量特征",
        severity="medium",
        reason="DNS 流量载荷异常偏大（疑似隧道）",
        recommendation="人工核对 DNS 查询类型与目的服务器；确认是否存在异常外联。",
        ports=(53,),
        min_bytes=4096,
    ),
    FlowRule(
        rule_id="large_transfer",
        category="异常流量特征",
        severity="medium",
        reason="单条流字节数异常偏大",
        recommendation="人工核对大流量传输的业务背景与目的地址归属。",
        min_bytes=10_000_000,
    ),
    FlowRule(
        rule_id="port_scan_suspect",
        category="端口探测",
        severity="high",
        reason="同一源地址访问多个不同目的端口（疑似端口扫描）",
        recommendation="人工核对源地址归属与访问目的；确认是否为授权扫描或异常探测。",
        threshold=8,
    ),
)

_FLOW_RULE_IDS = frozenset(rule.rule_id for rule in FLOW_RULES)


@dataclass(frozen=True)
class FlowFinding:
    finding_id: str
    flow_id: str
    rule_id: str
    category: str
    severity: str
    reason: str
    evidence: str
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    recommendation: str
    verification_status: str = "UNCONFIRMED"

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "flow_id": self.flow_id,
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "reason": self.reason,
            "evidence": self.evidence,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "recommendation": self.recommendation,
            "verification_status": self.verification_status,
        }


def _finding_id(seed: str, rule_id: str) -> str:
    digest = hashlib.sha256(f"{seed}|{rule_id}".encode("utf-8"))
    return "ff-" + digest.hexdigest()[:16]


def _make_flow_finding(flow: FlowRecord, rule: FlowRule,
                       evidence: str) -> FlowFinding:
    return FlowFinding(
        finding_id=_finding_id(flow.flow_id, rule.rule_id),
        flow_id=flow.flow_id,
        rule_id=rule.rule_id,
        category=rule.category,
        severity=rule.severity,
        reason=rule.reason,
        evidence=evidence,
        src_ip=flow.src_ip,
        dst_ip=flow.dst_ip,
        dst_port=flow.dst_port,
        protocol=flow.protocol,
        recommendation=rule.recommendation,
    )


def _make_aggregate_finding(src_ip: str, rule: FlowRule,
                            evidence: str) -> FlowFinding:
    return FlowFinding(
        finding_id=_finding_id(f"src:{src_ip}", rule.rule_id),
        flow_id="",
        rule_id=rule.rule_id,
        category=rule.category,
        severity=rule.severity,
        reason=rule.reason,
        evidence=evidence,
        src_ip=src_ip,
        dst_ip="",
        dst_port=0,
        protocol="",
        recommendation=rule.recommendation,
    )


def flow_rules_fingerprint(
    rules: tuple[FlowRule, ...] | None = None,
) -> str:
    rules = FLOW_RULES if rules is None else tuple(rules)
    lines = [
        f"{rule.rule_id}|{rule.category}|{rule.severity}|"
        f"{','.join(map(str, rule.ports))}|{rule.min_bytes}|{rule.threshold}\n"
        for rule in rules
    ]
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()[:16]


class FlowDetector:
    """对离线网络流快照跑确定性规则；单流命中按流顺序，聚合命中按源地址排序。"""

    def __init__(self, rules: tuple[FlowRule, ...] | None = None) -> None:
        self.rules = FLOW_RULES if rules is None else tuple(rules)

    @property
    def count(self) -> int:
        return len(self.rules)

    @property
    def fingerprint(self) -> str:
        return flow_rules_fingerprint(self.rules)

    def detect(self, flows) -> tuple[FlowFinding, ...]:
        flows = list(flows)
        findings: list[FlowFinding] = []
        for flow in flows:
            for rule in self.rules:
                evidence = rule.evidence(flow)
                if not evidence:
                    continue
                findings.append(_make_flow_finding(flow, rule, evidence))
        findings.extend(self._aggregate(flows))
        return tuple(findings)

    def _aggregate(self, flows: list[FlowRecord]) -> list[FlowFinding]:
        rules = [rule for rule in self.rules
                 if rule.rule_id == "port_scan_suspect" and rule.threshold > 0]
        if not rules:
            return []
        rule = rules[0]
        by_src: dict[str, set[int]] = {}
        for flow in flows:
            by_src.setdefault(flow.src_ip, set()).add(flow.dst_port)
        out: list[FlowFinding] = []
        for src_ip in sorted(by_src):
            ports = by_src[src_ip]
            if len(ports) >= rule.threshold:
                evidence = (
                    f"源 {src_ip} 访问 {len(ports)} 个不同目的端口"
                    f"（阈值 {rule.threshold}）"
                )
                out.append(_make_aggregate_finding(src_ip, rule, evidence))
        return out


__all__ = [
    "FLOW_RULES",
    "FlowDetector",
    "FlowFinding",
    "FlowRule",
    "flow_rules_fingerprint",
]
