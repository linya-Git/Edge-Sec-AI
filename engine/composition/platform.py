"""平台组合根：装配 provider 与垂直包，输出 doctor/capabilities 报告。

组合根分层：这里只做装配与自检，不承载检测逻辑；
后续接入新数据源时，在 build_platform 注册 provider、在 packs 声明域组合。
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from engine.packs.base import DomainPack, PackRegistry
from engine.packs.builtin import BUILTIN_PACKS
from engine.policy import (
    TIERS,
    AuthorizationRegistry,
    PolicyGate,
    PolicyRequest,
)
from engine.providers.base import Capability
from engine.providers.cloud import CloudConfigProvider
from engine.providers.codetree import CodeTreeProvider
from engine.providers.falco import FalcoFileProvider
from engine.providers.flows import FlowFileProvider
from engine.providers.host import HostSnapshotProvider
from engine.providers.identity import IdentitySnapshotProvider
from engine.providers.inventory import InventoryFileProvider
from engine.providers.logfile import LogFileProvider
from engine.providers.registry import ProviderRegistry
from engine.providers.web import WebLogProvider


@dataclass
class Platform:
    providers: ProviderRegistry
    packs: PackRegistry
    policy: PolicyGate

    def policy_check(
        self,
        *,
        asset_id: str,
        side_effect: str,
        tier: str = "read-only",
        isolated_environment: bool = False,
    ):
        """策略门统一入口：调用方提交结构化请求，由 PolicyGate 校验授权与分级。"""
        return self.policy.check(
            PolicyRequest(
                asset_id=asset_id,
                side_effect=side_effect,
                tier=tier,
                isolated_environment=isolated_environment,
            )
        )

    def doctor(self) -> dict:
        providers = []
        issues: list[str] = []
        for provider in self.providers.list():
            health = provider.health()
            entry = {
                "name": provider.name,
                "status": health.status,
                "detail": health.detail,
                "capabilities": [cap.id for cap in provider.capabilities()],
            }
            if isinstance(provider, LogFileProvider) and health.status == "ready":
                probe = _probe_log_connector(provider)
                entry["connector"] = probe
                if not probe["ok"]:
                    issues.append(
                        f"provider {provider.name}：连接器校验失败（{probe['error']}）"
                    )
            elif isinstance(provider, InventoryFileProvider) and health.status == "ready":
                probe = _probe_inventory_connector(provider)
                entry["connector"] = probe
                if not probe["ok"]:
                    issues.append(
                        f"provider {provider.name}：连接器校验失败（{probe['error']}）"
                    )
            elif isinstance(provider, FlowFileProvider) and health.status == "ready":
                probe = _probe_flow_connector(provider)
                entry["connector"] = probe
                if not probe["ok"]:
                    issues.append(
                        f"provider {provider.name}：连接器校验失败（{probe['error']}）"
                    )
            elif isinstance(provider, CloudConfigProvider) and health.status == "ready":
                probe = _probe_cloud_connector(provider)
                entry["connector"] = probe
                if not probe["ok"]:
                    issues.append(
                        f"provider {provider.name}：连接器校验失败（{probe['error']}）"
                    )
            elif isinstance(provider, WebLogProvider) and health.status == "ready":
                probe = _probe_web_connector(provider)
                entry["connector"] = probe
                if not probe["ok"]:
                    issues.append(
                        f"provider {provider.name}：连接器校验失败（{probe['error']}）"
                    )
            elif isinstance(provider, HostSnapshotProvider) and health.status == "ready":
                probe = _probe_host_connector(provider)
                entry["connector"] = probe
                if not probe["ok"]:
                    issues.append(
                        f"provider {provider.name}：连接器校验失败（{probe['error']}）"
                    )
            elif isinstance(provider, FalcoFileProvider) and health.status == "ready":
                probe = _probe_falco_connector(provider)
                entry["connector"] = probe
                if not probe["ok"]:
                    issues.append(
                        f"provider {provider.name}：连接器校验失败（{probe['error']}）"
                    )
            elif isinstance(provider, IdentitySnapshotProvider) and health.status == "ready":
                probe = _probe_identity_connector(provider)
                entry["connector"] = probe
                if not probe["ok"]:
                    issues.append(
                        f"provider {provider.name}：连接器校验失败（{probe['error']}）"
                    )
            policy_checks = []
            for capability in provider.capabilities():
                tier = (
                    "read-only"
                    if capability.side_effect == "read-only"
                    else "active-non-destructive"
                )
                # 能力作用域以 provider 名作为资产标识，由策略门校验授权与分级。
                decision = self.policy_check(
                    asset_id=provider.name,
                    side_effect=capability.side_effect,
                    tier=tier,
                )
                policy_checks.append(
                    {
                        "capability": capability.id,
                        "side_effect": capability.side_effect,
                        "tier": tier,
                        "allowed": decision.allowed,
                        "reason": decision.reason,
                    }
                )
                if not decision.allowed:
                    issues.append(
                        f"provider {provider.name} 能力 {capability.id}："
                        f"策略拒绝（{decision.reason}）"
                    )
            entry["policy"] = policy_checks
            providers.append(entry)
            if health.status in ("degraded", "unavailable"):
                issues.append(f"provider {provider.name}：{health.status}（{health.detail}）")

        packs = [
            {
                "id": pack.id,
                "title": pack.title,
                "status": pack.status,
                "domains": list(pack.domains),
                "providers": list(pack.providers),
                "evidence_level": pack.evidence_level,
            }
            for pack in self.packs.list()
        ]
        return {
            "ready": not issues,
            "providers": providers,
            "packs": packs,
            "policy": {
                "tiers": list(TIERS),
                "authorization_scopes": len(self.policy.registry.names()),
            },
            "issues": issues,
        }

    def capabilities(self) -> dict:
        providers: dict[str, list[dict]] = {}
        for name, capability in self.providers.capabilities():
            providers.setdefault(name, []).append(
                {
                    "id": capability.id,
                    "domains": list(capability.domains),
                    "side_effect": capability.side_effect,
                    "offline": capability.offline,
                    "requires_authorization": capability.requires_authorization,
                    "description": capability.description,
                }
            )
        packs = [
            {
                "id": pack.id,
                "status": pack.status,
                "domains": list(pack.domains),
                "required_capabilities": list(pack.required_capabilities),
            }
            for pack in self.packs.list()
        ]
        from engine.detect.detector import Detector

        from engine.connectors import RECORD_KINDS, RECORD_SCHEMA_VERSION

        detector = Detector()
        return {
            "providers": providers,
            "packs": packs,
            "policy": {
                "tiers": list(TIERS),
                "authorization_scopes": len(self.policy.registry.names()),
            },
            "connector_schema": {
                "version": RECORD_SCHEMA_VERSION,
                "kinds": sorted(RECORD_KINDS),
            },
            "detector": {
                "rule_count": detector.count,
                "rules_fingerprint": detector.fingerprint,
            },
        }

    def close(self) -> None:
        self.providers.close()


def _probe_log_connector(provider: LogFileProvider) -> dict:
    """用 LogConnector 试读少量行，确认 provider 输出能通过 Record schema。"""
    from engine.connectors import ConnectorError, LogConnector, RECORD_SCHEMA_VERSION

    try:
        records = LogConnector(provider.path, max_records=5).records()
    except (ConnectorError, ValueError) as exc:
        return {
            "schema_version": RECORD_SCHEMA_VERSION,
            "ok": False,
            "checked": 0,
            "error": str(exc),
        }
    return {
        "schema_version": RECORD_SCHEMA_VERSION,
        "ok": True,
        "checked": len(records),
    }


def _probe_inventory_connector(provider: InventoryFileProvider) -> dict:
    """用 InventoryConnector 试读少量行，确认被动观测快照符合 schema。"""
    from engine.connectors import ConnectorError
    from engine.connectors.inventory import (
        InventoryConnector,
        OBSERVATION_SCHEMA_VERSION,
    )

    try:
        records = InventoryConnector(provider.path, max_records=5).records()
    except (ConnectorError, ValueError) as exc:
        return {
            "schema_version": OBSERVATION_SCHEMA_VERSION,
            "ok": False,
            "checked": 0,
            "error": str(exc),
        }
    return {
        "schema_version": OBSERVATION_SCHEMA_VERSION,
        "ok": True,
        "checked": len(records),
    }


def _probe_flow_connector(provider: FlowFileProvider) -> dict:
    """用 FlowConnector 试读少量行，确认网络流快照符合 schema。"""
    from engine.connectors import ConnectorError
    from engine.connectors.flows import FlowConnector, FLOW_SCHEMA_VERSION

    try:
        records = FlowConnector(provider.path, max_records=5).records()
    except (ConnectorError, ValueError) as exc:
        return {
            "schema_version": FLOW_SCHEMA_VERSION,
            "ok": False,
            "checked": 0,
            "error": str(exc),
        }
    return {
        "schema_version": FLOW_SCHEMA_VERSION,
        "ok": True,
        "checked": len(records),
    }


def _probe_cloud_connector(provider: CloudConfigProvider) -> dict:
    """用 CloudConnector 试读少量行，确认云配置快照符合 schema。"""
    from engine.connectors import ConnectorError
    from engine.connectors.cloud import CloudConnector, CLOUD_SCHEMA_VERSION

    try:
        records = CloudConnector(provider.path, max_records=5).records()
    except (ConnectorError, ValueError) as exc:
        return {
            "schema_version": CLOUD_SCHEMA_VERSION,
            "ok": False,
            "checked": 0,
            "error": str(exc),
        }
    return {
        "schema_version": CLOUD_SCHEMA_VERSION,
        "ok": True,
        "checked": len(records),
    }


def _probe_web_connector(provider: WebLogProvider) -> dict:
    """用 WebAccessConnector 试读少量行，确认 Web 访问日志符合 schema。"""
    from engine.connectors import ConnectorError
    from engine.connectors.web import WEB_SCHEMA_VERSION, WebAccessConnector

    try:
        records = WebAccessConnector(provider.path, max_records=5).records()
    except (ConnectorError, ValueError) as exc:
        return {
            "schema_version": WEB_SCHEMA_VERSION,
            "ok": False,
            "checked": 0,
            "error": str(exc),
        }
    return {
        "schema_version": WEB_SCHEMA_VERSION,
        "ok": True,
        "checked": len(records),
    }


def _probe_host_connector(provider: HostSnapshotProvider) -> dict:
    """用 HostSnapshotConnector 试读少量行，确认主机快照符合 schema。"""
    from engine.connectors import ConnectorError
    from engine.connectors.host import HOST_SCHEMA_VERSION, HostSnapshotConnector

    try:
        records = HostSnapshotConnector(provider.path, max_records=5).records()
    except (ConnectorError, ValueError) as exc:
        return {
            "schema_version": HOST_SCHEMA_VERSION,
            "ok": False,
            "checked": 0,
            "error": str(exc),
        }
    return {
        "schema_version": HOST_SCHEMA_VERSION,
        "ok": True,
        "checked": len(records),
    }


def _probe_falco_connector(provider: FalcoFileProvider) -> dict:
    """用 FalcoConnector 试读少量行，确认 Falco 告警导出符合 schema。"""
    from engine.connectors import ConnectorError
    from engine.connectors.falco import FALCO_SCHEMA_VERSION, FalcoConnector

    try:
        records = FalcoConnector(provider.path, max_records=5).records()
    except (ConnectorError, ValueError) as exc:
        return {
            "schema_version": FALCO_SCHEMA_VERSION,
            "ok": False,
            "checked": 0,
            "error": str(exc),
        }
    return {
        "schema_version": FALCO_SCHEMA_VERSION,
        "ok": True,
        "checked": len(records),
    }


def _probe_identity_connector(provider: IdentitySnapshotProvider) -> dict:
    """用 IdentitySnapshotConnector 试读少量行，确认身份/账号快照符合 schema。"""
    from engine.connectors import ConnectorError
    from engine.connectors.identity import (
        IDENTITY_SCHEMA_VERSION,
        IdentitySnapshotConnector,
    )

    try:
        records = IdentitySnapshotConnector(provider.path, max_records=5).records()
    except (ConnectorError, ValueError) as exc:
        return {
            "schema_version": IDENTITY_SCHEMA_VERSION,
            "ok": False,
            "checked": 0,
            "error": str(exc),
        }
    return {
        "schema_version": IDENTITY_SCHEMA_VERSION,
        "ok": True,
        "checked": len(records),
    }


def _packs() -> tuple[DomainPack, ...]:
    return BUILTIN_PACKS


def build_platform(
    log_file: str | Path | None = None,
    code_root: str | Path | None = None,
    authorizations: AuthorizationRegistry | None = None,
    audit=None,
    inventory_file: str | Path | None = None,
    flow_file: str | Path | None = None,
    cloud_file: str | Path | None = None,
    web_file: str | Path | None = None,
    host_file: str | Path | None = None,
    identity_file: str | Path | None = None,
    falco_file: str | Path | None = None,
) -> Platform:
    """装配内置 provider/pack 与策略门；装配期失败直接抛出，不静默降级。"""
    registry = ProviderRegistry()
    registry.register(LogFileProvider(log_file))
    registry.register(CodeTreeProvider(code_root))
    registry.register(InventoryFileProvider(inventory_file))
    registry.register(FlowFileProvider(flow_file))
    registry.register(CloudConfigProvider(cloud_file))
    registry.register(WebLogProvider(web_file))
    registry.register(HostSnapshotProvider(host_file))
    registry.register(IdentitySnapshotProvider(identity_file))
    registry.register(FalcoFileProvider(falco_file))

    packs = PackRegistry()
    for pack in _packs():
        packs.register(pack)
    packs.validate_all(registry)
    policy = PolicyGate(authorizations or AuthorizationRegistry(), audit=audit)
    return Platform(providers=registry, packs=packs, policy=policy)


def describe_capability(capability: Capability) -> str:
    domains = ",".join(capability.domains)
    auth = "，需书面授权" if capability.requires_authorization else ""
    return f"{capability.id}（{capability.side_effect}；域={domains}{auth}）"


__all__ = ["Platform", "build_platform", "describe_capability"]