"""内置垂直包定义：与 docs/能力覆盖矩阵.md 的现状保持一致。"""
from __future__ import annotations

from engine.packs.base import DomainPack

BUILTIN_PACKS = (
    DomainPack(
        id="hospital-edge",
        title="医院边缘包",
        scenario="医院离线边缘：主机/Web 日志、主机快照、医疗设备被动发现、网络流快照、代码扫描",
        domains=("主机/端点", "Web", "OT/医疗设备", "网络", "代码/供应链"),
        providers=("logfile", "codetree", "inventory", "flow", "web", "host",
                   "falco"),
        required_capabilities=(
            "logs.file", "code.tree", "inventory.passive", "network.flow",
            "web.log", "host.snapshot", "runtime.falco",
        ),
        status="partial",
        evidence_level="E1/E2",
        note="日志、代码、主机快照（含规则/契约/报告/casework）、医疗设备被动发现（含基线漂移与报告）、网络流快照（含规则/报告/关联）、Web 访问日志快照（含规则/报告/casework）、Falco 离线告警导入（归类/报告/统一报告）已接，离线依赖清单检测（含可选离线通告快照匹配）已接入统一报告与 runpack，跨域统一报告 overview 已汇集各线，包级统一运行入口 runpack 已接",
    ),
    DomainPack(
        id="code-security",
        title="代码安全包",
        scenario="代码目录 SAST 与密钥粗筛，接统一 CLI 与评测集",
        domains=("代码/供应链",),
        providers=("codetree",),
        required_capabilities=("code.tree",),
        status="available",
        evidence_level="E1/E2；真实 CVE E3-",
        note="离线依赖清单检测（配置卫生规则 + 可选离线通告快照匹配，命中为 UNCONFIRMED 候选）已接并经 overview --deps / runpack（含 --advisories）并入统一报告；真实通告源、CI/IDE 集成未接",
    ),
    DomainPack(
        id="enterprise",
        title="通用企业包",
        scenario="身份、云/容器与网络域，按客户场景逐步接入",
        domains=("身份/账号", "云/容器/K8s", "网络"),
        providers=("cloud", "flow", "identity"),
        required_capabilities=("cloud.config", "network.flow", "identity.snapshot"),
        status="partial",
        evidence_level="E1/E2",
        note="云配置快照（规则/门禁/契约/报告/casework）、网络流快照（含设备上下文）与身份/账号快照（规则/门禁/契约/报告/casework）已接，跨域统一报告 overview 已汇集三条线，包级统一运行入口 runpack 已接",
    ),
)

__all__ = ["BUILTIN_PACKS"]