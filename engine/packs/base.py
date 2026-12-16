"""垂直包：按场景声明域组合、provider 与必需能力。

包只做装配声明，不复制检测代码；一个包是否“覆盖”某域仍按
docs/能力覆盖矩阵.md 的五件套判定。
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from engine.providers.registry import ProviderRegistry

PACK_STATUSES = frozenset({"available", "partial", "planned"})
_EVIDENCE_RE = re.compile(r"^E[0-4]")


class PackError(RuntimeError):
    """垂直包装配或校验失败。"""


@dataclass(frozen=True)
class DomainPack:
    id: str
    title: str
    scenario: str
    domains: tuple[str, ...]
    providers: tuple[str, ...] = ()
    required_capabilities: tuple[str, ...] = ()
    status: str = "planned"
    evidence_level: str = "E0"
    note: str = ""

    def __post_init__(self) -> None:
        if not self.id or not self.title or not self.domains:
            raise PackError("垂直包必须有 id、title 和至少一个域")
        if self.status not in PACK_STATUSES:
            raise PackError(f"垂直包 {self.id} 状态非法：{self.status!r}")
        if not _EVIDENCE_RE.match(self.evidence_level):
            raise PackError(f"垂直包 {self.id} 证据等级非法：{self.evidence_level!r}")
        if self.status == "available" and not self.providers:
            raise PackError(f"垂直包 {self.id} 标为 available 但没有 provider")

    def validate(self, registry: ProviderRegistry) -> None:
        available = set(registry.names())
        missing = [name for name in self.providers if name not in available]
        if missing:
            raise PackError(f"垂直包 {self.id} 引用未注册 provider：{', '.join(missing)}")
        capability_ids = {cap.id for _, cap in registry.capabilities()}
        missing_caps = [cap for cap in self.required_capabilities if cap not in capability_ids]
        if missing_caps:
            raise PackError(
                f"垂直包 {self.id} 缺少必需能力：{', '.join(missing_caps)}"
            )


class PackRegistry:
    def __init__(self) -> None:
        self._packs: dict[str, DomainPack] = {}

    def register(self, pack: DomainPack) -> None:
        if pack.id in self._packs:
            raise PackError(f"垂直包重复注册：{pack.id}")
        self._packs[pack.id] = pack

    def get(self, pack_id: str) -> DomainPack:
        pack = self._packs.get(pack_id)
        if pack is None:
            raise PackError(f"未知垂直包：{pack_id}")
        return pack

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._packs))

    def list(self) -> tuple[DomainPack, ...]:
        return tuple(self._packs[name] for name in sorted(self._packs))

    def validate_all(self, registry: ProviderRegistry) -> None:
        for pack in self.list():
            pack.validate(registry)


__all__ = [
    "PACK_STATUSES",
    "DomainPack",
    "PackError",
    "PackRegistry",
]