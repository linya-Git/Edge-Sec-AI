"""平台 provider：只读采集适配器。"""
from engine.providers.base import (
    HEALTH_STATUSES,
    SIDE_EFFECTS,
    Capability,
    Provider,
    ProviderError,
    ProviderHealth,
)
from engine.providers.codetree import CodeFile, CodeTreeProvider, CodeTreeScan
from engine.providers.inventory import InventoryFileProvider
from engine.providers.logfile import LogFileProvider
from engine.providers.registry import ProviderRegistry

__all__ = [
    "HEALTH_STATUSES",
    "SIDE_EFFECTS",
    "Capability",
    "CodeFile",
    "CodeTreeProvider",
    "CodeTreeScan",
    "InventoryFileProvider",
    "LogFileProvider",
    "Provider",
    "ProviderError",
    "ProviderHealth",
    "ProviderRegistry",
]