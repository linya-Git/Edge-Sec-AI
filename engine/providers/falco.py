"""Falco 离线告警 provider：只读、离线、有界读取。

数据形态是外部 Falco 导出落成的 JSONL 告警文件（Falco 自身规则触发的结果），
provider 只负责读取原始行，不运行 Falco、不连接主机、不执行命令、不主动探测。
"""
from __future__ import annotations

import itertools
import os
from pathlib import Path

from engine.providers.base import Capability, Provider, ProviderError, ProviderHealth


class FalcoFileProvider(Provider):
    name = "falco"

    def __init__(self, path: str | Path | None = None,
                 max_lines: int = 20_000) -> None:
        if max_lines <= 0:
            raise ValueError("max_lines 必须为正")
        self.path = None if path is None else Path(path)
        self.max_lines = max_lines

    def capabilities(self) -> tuple[Capability, ...]:
        return (
            Capability(
                id="runtime.falco",
                domains=("主机/端点",),
                side_effect="read-only",
                description="读取离线 Falco JSONL 告警导出（不运行 Falco、不连接主机、不执行命令）",
            ),
        )

    def health(self) -> ProviderHealth:
        if self.path is None:
            return ProviderHealth("unconfigured", "未指定 Falco 告警文件")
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
            raise ProviderError(f"Falco 告警 provider 不可用：{health.detail}")
        assert self.path is not None
        try:
            with self.path.open("r", encoding="utf-8", errors="replace") as handle:
                return [line.rstrip("\n")
                        for line in itertools.islice(handle, self.max_lines)]
        except OSError as exc:
            raise ProviderError(f"读取 Falco 告警失败：{exc}") from exc


__all__ = ["FalcoFileProvider"]
