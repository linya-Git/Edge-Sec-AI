"""平台 provider：只读采集适配器。"""
from engine.providers.base import (
    HEALTH_STATUSES,
    SIDE_EFFECTS,
    Capability,
    Provider,
    ProviderError,
    ProviderHealth,
)
from engine.providers.cloud import CloudConfigProvider
from engine.providers.codetree import CodeFile, CodeTreeProvider, CodeTreeScan
from engine.providers.falco import FalcoFileProvider
from engine.providers.flows import FlowFileProvider
from engine.providers.host import HostSnapshotProvider
from engine.providers.identity import IdentitySnapshotProvider
from engine.providers.inventory import InventoryFileProvider
from engine.providers.logfile import LogFileProvider
from engine.providers.registry import ProviderRegistry
from engine.providers.web import WebLogProvider

__all__ = [
    "HEALTH_STATUSES",
    "SIDE_EFFECTS",
    "Capability",
    "CodeFile",
    "CodeTreeProvider",
    "CloudConfigProvider",
    "CodeTreeScan",
    "FalcoFileProvider",
    "FlowFileProvider",
    "HostSnapshotProvider",
    "IdentitySnapshotProvider",
    "InventoryFileProvider",
    "LogFileProvider",
    "Provider",
    "ProviderError",
    "ProviderHealth",
    "ProviderRegistry",
    "WebLogProvider",
]