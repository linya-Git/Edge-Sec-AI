"""Provider 协议：只读采集适配的能力声明、健康检查与生命周期。

按“能力声明 → 组合装配”分层：provider 只描述“能读什么、有什么副作用”，
平台按能力装配，不把采集逻辑写进检测管线。平台 provider 必须能离线运行；
active 能力（主动探测）必须显式声明需要书面授权；write 能力直接拒绝。
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

SIDE_EFFECTS = frozenset({"read-only", "active", "write"})
HEALTH_STATUSES = frozenset({"ready", "degraded", "unavailable", "unconfigured"})


class ProviderError(RuntimeError):
    """Provider 装配或读取失败。"""


@dataclass(frozen=True)
class Capability:
    """一个可被平台装配的数据能力（不是处置动作）。"""

    id: str
    domains: tuple[str, ...]
    side_effect: str = "read-only"
    description: str = ""
    offline: bool = True
    requires_authorization: bool = False

    def __post_init__(self) -> None:
        if not self.id or not self.domains:
            raise ValueError("能力必须有 id 和至少一个域")
        if self.side_effect not in SIDE_EFFECTS:
            raise ValueError(f"未知副作用：{self.side_effect!r}")
        if self.side_effect == "write":
            raise ValueError("平台禁止写入/执行能力；处置只出干跑计划")
        if self.side_effect == "active" and not self.requires_authorization:
            raise ValueError("active 能力必须声明 requires_authorization=True")


@dataclass(frozen=True)
class ProviderHealth:
    status: str
    detail: str = ""

    def __post_init__(self) -> None:
        if self.status not in HEALTH_STATUSES:
            raise ValueError(f"未知健康状态：{self.status!r}")

    @property
    def ok(self) -> bool:
        return self.status == "ready"


class Provider(ABC):
    """数据源适配器基类；只读优先，关闭由组合根统一负责。"""

    name: str = ""

    @abstractmethod
    def capabilities(self) -> tuple[Capability, ...]:
        """返回该 provider 能提供的数据能力。"""

    @abstractmethod
    def health(self) -> ProviderHealth:
        """返回当前配置下的可用状态。"""

    def close(self) -> None:
        """释放连接/句柄；默认无操作，组合根按注册逆序调用。"""


__all__ = [
    "HEALTH_STATUSES",
    "SIDE_EFFECTS",
    "Capability",
    "Provider",
    "ProviderError",
    "ProviderHealth",
]