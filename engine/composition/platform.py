"""平台组合根：装配 provider 与垂直包，输出 doctor/capabilities 报告。

组合根分层：这里只做装配与自检，不承载检测逻辑；
后续接入新数据源时，在 build_platform 注册 provider、在 packs 声明域组合。
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from engine.packs.base import DomainPack, PackRegistry
from engine.packs.builtin import BUILTIN_PACKS
from engine.providers.base import Capability
from engine.providers.codetree import CodeTreeProvider
from engine.providers.logfile import LogFileProvider
from engine.providers.registry import ProviderRegistry


@dataclass
class Platform:
    providers: ProviderRegistry
    packs: PackRegistry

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


def _packs() -> tuple[DomainPack, ...]:
    return BUILTIN_PACKS


def build_platform(
    log_file: str | Path | None = None,
    code_root: str | Path | None = None,
) -> Platform:
    """装配内置 provider/pack；装配期失败直接抛出，不静默降级。"""
    registry = ProviderRegistry()
    registry.register(LogFileProvider(log_file))
    registry.register(CodeTreeProvider(code_root))

    packs = PackRegistry()
    for pack in _packs():
        packs.register(pack)
    packs.validate_all(registry)
    return Platform(providers=registry, packs=packs)


def describe_capability(capability: Capability) -> str:
    domains = ",".join(capability.domains)
    auth = "，需书面授权" if capability.requires_authorization else ""
    return f"{capability.id}（{capability.side_effect}；域={domains}{auth}）"


__all__ = ["Platform", "build_platform", "describe_capability"]