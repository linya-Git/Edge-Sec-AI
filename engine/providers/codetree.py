"""代码目录 provider：只读枚举受支持语言的文件，供代码漏洞线装配。"""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from engine.providers.base import Capability, Provider, ProviderError, ProviderHealth


@dataclass(frozen=True)
class CodeFile:
    """枚举到的单个代码文件（只读元数据，不含内容）。"""

    path: Path
    relative: str
    size: int
    dev: int = 0
    ino: int = 0


@dataclass
class CodeTreeScan:
    root: Path
    files: list[CodeFile] = field(default_factory=list)
    skipped: dict[str, int] = field(default_factory=dict)
    truncated: bool = False


class CodeTreeProvider(Provider):
    name = "codetree"

    def __init__(
        self,
        root: str | Path | None = None,
        max_files: int = 20_000,
        *,
        extensions: tuple[str, ...] | frozenset[str] | None = None,
        excluded_dirs: frozenset[str] | set[str] | None = None,
        skip_symlinks: bool = False,
        max_file_bytes: int | None = None,
        max_total_bytes: int | None = None,
        scan_limit: int | None = None,
    ) -> None:
        if max_files <= 0:
            raise ValueError("max_files 必须为正")
        for label, value in (
            ("max_file_bytes", max_file_bytes),
            ("max_total_bytes", max_total_bytes),
            ("scan_limit", scan_limit),
        ):
            if value is not None and value <= 0:
                raise ValueError(f"{label} 必须为正")
        self.root = None if root is None else Path(root)
        self.max_files = max_files
        self.extensions = None if extensions is None else frozenset(extensions)
        # 未指定 excluded_dirs 时沿用默认口径：跳过隐藏目录。
        self.excluded_dirs = None if excluded_dirs is None else frozenset(excluded_dirs)
        self.skip_symlinks = skip_symlinks
        self.max_file_bytes = max_file_bytes
        self.max_total_bytes = max_total_bytes
        self.scan_limit = scan_limit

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

    def _supported_extensions(self) -> frozenset[str]:
        if self.extensions is not None:
            return self.extensions
        # 懒加载：doctor/capabilities 只做自检时不必把扫描器模块（含子进程桥）带进来。
        from codescan.scanner import LANG_EXT

        return frozenset(LANG_EXT.values())

    def scan(self) -> CodeTreeScan:
        """枚举代码文件并返回跳过计数与截断标记；结果按相对路径全局排序。"""
        health = self.health()
        if health.status != "ready":
            raise ProviderError(f"代码 provider 不可用：{health.detail}")
        assert self.root is not None
        supported = self._supported_extensions()
        excluded = self.excluded_dirs
        scan_limit = self.scan_limit or max(self.max_files * 50, 1000)
        plan = CodeTreeScan(root=self.root)
        candidates: list[CodeFile] = []

        def bump(key: str) -> None:
            plan.skipped[key] = plan.skipped.get(key, 0) + 1

        def on_error(_: OSError) -> None:
            bump("unreadable")

        for dirpath, dirnames, filenames in os.walk(
            self.root, followlinks=False, onerror=on_error
        ):
            kept: list[str] = []
            for name in sorted(dirnames):
                if excluded is None:
                    if name.startswith("."):
                        continue
                elif name in excluded:
                    continue
                if self.skip_symlinks and (Path(dirpath) / name).is_symlink():
                    bump("symlink")
                    continue
                kept.append(name)
            dirnames[:] = kept

            for name in sorted(filenames):
                if Path(name).suffix not in supported:
                    continue
                path = Path(dirpath) / name
                if self.skip_symlinks and path.is_symlink():
                    bump("symlink")
                    continue
                try:
                    # 不跟随链接取元数据：FIFO/设备/套接字等特殊文件不收集。
                    info = os.stat(path, follow_symlinks=False)
                except OSError:
                    bump("unreadable")
                    continue
                if not stat.S_ISREG(info.st_mode):
                    bump("not_regular")
                    continue
                if self.max_file_bytes is not None and info.st_size > self.max_file_bytes:
                    bump("too_large")
                    continue
                candidates.append(
                    CodeFile(
                        path=path,
                        relative=path.relative_to(self.root).as_posix(),
                        size=info.st_size,
                        dev=info.st_dev,
                        ino=info.st_ino,
                    )
                )
                if len(candidates) >= scan_limit:
                    plan.truncated = True
                    break
            if len(candidates) >= scan_limit:
                break

        candidates.sort(key=lambda item: item.relative)
        total = 0
        for item in candidates:
            if len(plan.files) >= self.max_files or (
                self.max_total_bytes is not None and total + item.size > self.max_total_bytes
            ):
                plan.truncated = True
                break
            plan.files.append(item)
            total += item.size
        return plan

    def read(self) -> list[str]:
        """返回按相对路径排序的代码文件；默认跳过隐藏目录。"""
        return [item.relative for item in self.scan().files]


__all__ = ["CodeFile", "CodeTreeProvider", "CodeTreeScan"]
