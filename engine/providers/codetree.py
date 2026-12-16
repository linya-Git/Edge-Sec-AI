"""代码目录 provider：只读枚举受支持语言的文件，供代码漏洞线装配。"""
from __future__ import annotations

import os
from pathlib import Path

from engine.providers.base import Capability, Provider, ProviderError, ProviderHealth


class CodeTreeProvider(Provider):
    name = "codetree"

    def __init__(self, root: str | Path | None = None, max_files: int = 20_000) -> None:
        if max_files <= 0:
            raise ValueError("max_files 必须为正")
        self.root = None if root is None else Path(root)
        self.max_files = max_files

    def capabilities(self) -> tuple[Capability, ...]:
        return (
            Capability(
                id="code.tree",
                domains=("代码/供应链",),
                side_effect="read-only",
                description="枚举代码目录内受支持语言的文件（不执行被扫代码）",
            ),
        )

    def health(self) -> ProviderHealth:
        if self.root is None:
            return ProviderHealth("unconfigured", "未指定代码目录")
        if not self.root.exists():
            return ProviderHealth("unavailable", f"目录不存在：{self.root}")
        if not self.root.is_dir():
            return ProviderHealth("unavailable", f"不是目录：{self.root}")
        return ProviderHealth("ready", str(self.root))

    def read(self) -> list[str]:
        """返回按相对路径排序的代码文件；隐藏目录不进入。"""
        health = self.health()
        if health.status != "ready":
            raise ProviderError(f"代码 provider 不可用：{health.detail}")
        assert self.root is not None
        # 懒加载：doctor/capabilities 只做自检时不必把扫描器模块（含子进程桥）带进来。
        from codescan.scanner import LANG_EXT

        supported = frozenset(LANG_EXT.values())
        found: list[str] = []
        try:
            for current, dirs, files in os.walk(self.root):
                dirs[:] = sorted(d for d in dirs if not d.startswith("."))
                for name in sorted(files):
                    if Path(name).suffix not in supported:
                        continue
                    found.append(str(Path(current, name).relative_to(self.root)))
                    if len(found) >= self.max_files:
                        return found
        except OSError as exc:
            raise ProviderError(f"枚举代码目录失败：{exc}") from exc
        return found


__all__ = ["CodeTreeProvider"]