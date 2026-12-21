"""医疗设备/OT 被动发现快照 provider：只读、离线、有界读取。

数据形态是外部被动观测（网络 TAP/ARP 表导出等）落成的 JSONL 快照，
provider 只负责读取原始行，不做主动探测、不联网、不执行任何命令。
"""
from __future__ import annotations

import itertools
import os
from pathlib import Path

from engine.providers.base import Capability, Provider, ProviderError, ProviderHealth


class InventoryFileProvider(Provider):
    name = "inventory"

    def __init__(self, path: str | Path | None = None, max_lines: int = 20_000) -> None:
        if max_lines <= 0:
            raise ValueError("max_lines 必须为正")
        self.path = None if path is None else Path(path)
        self.max_lines = max_lines

    def capabilities(self) -> tuple[Capability, ...]:
        return (
            Capability(
                id="inventory.passive",
                domains=("OT/医疗设备",),
                side_effect="read-only",
                description="读取离线被动发现设备快照（JSONL；不主动探测、不联网）",
            ),
        )

    def health(self) -> ProviderHealth:
        if self.path is None:
            return ProviderHealth("unconfigured", "未指定被动发现快照文件")
        if not self.path.exists():
            return ProviderHealth("unavailable", f"文件不存在：{self.path}")
        if not self.path.is_file():
            return ProviderHealth("unavailable", f"不是普通文件：{self.path}")
        if not os.access(self.path, os.R_OK):
            return ProviderHealth("unavailable", f"文件不可读：{self.path}")
        return ProviderHealth("ready", str(self.path))

    def read(self) -> list[str]:
        """按行读取至多 max_lines 行；未配置或不可读时抛 ProviderError。"""
        health = self.health()
        if health.status != "ready":
            raise ProviderError(f"被动发现 provider 不可用：{health.detail}")
        assert self.path is not None
        try:
            with self.path.open("r", encoding="utf-8", errors="replace") as handle:
                return [line.rstrip("\n") for line in itertools.islice(handle, self.max_lines)]
        except OSError as exc:
            raise ProviderError(f"读取被动发现快照失败：{exc}") from exc


__all__ = ["InventoryFileProvider"]
