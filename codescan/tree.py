"""目录扫描的文件收集：只读、确定顺序、有硬上限。

只收集 `.py` 普通文件，不跟随符号链接，跳过常见构建/缓存目录。
上限用于保护低配设备：默认 200 个文件、单文件 200 KB、总量 20 MB。
收集阶段不读文件内容，也不执行任何代码。
"""
from __future__ import annotations

import errno
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from engine.providers.base import ProviderError
from engine.providers.codetree import CodeTreeProvider

DEFAULT_MAX_FILES = 200
DEFAULT_MAX_FILE_BYTES = 200_000
DEFAULT_MAX_TOTAL_BYTES = 20_000_000

DEFAULT_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        "dist",
        "build",
        "site-packages",
    }
)


class TreeError(ValueError):
    """目录不可用或参数不合法。"""


@dataclass(frozen=True)
class SourceFile:
    path: Path
    relative: str
    size: int
    dev: int = 0
    ino: int = 0


@dataclass
class ScanPlan:
    root: Path
    files: list[SourceFile] = field(default_factory=list)
    skipped: dict[str, int] = field(default_factory=dict)
    truncated: bool = False

    @property
    def total_bytes(self) -> int:
        return sum(item.size for item in self.files)


def collect_python_files(
    root: Path | str,
    *,
    max_files: int = DEFAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    excluded_dirs: set[str] | frozenset[str] = DEFAULT_EXCLUDED_DIRS,
) -> ScanPlan:
    """返回可扫描的 Python 文件清单；超过上限时截断并置 truncated。"""
    if max_files < 1:
        raise TreeError("max_files 必须大于 0")
    if max_file_bytes < 1 or max_total_bytes < 1:
        raise TreeError("文件大小上限必须大于 0")

    try:
        resolved = Path(root).expanduser().resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise TreeError(f"目录不可用：{root}") from exc
    if not resolved.is_dir():
        raise TreeError(f"不是目录：{root}")

    # 目录遍历与符号链接/特殊文件/大小上限统一收口到 CodeTreeProvider；
    # 这里只把枚举结果映射成扫描计划。
    provider = CodeTreeProvider(
        resolved,
        max_files=max_files,
        extensions=(".py",),
        excluded_dirs=frozenset(excluded_dirs),
        skip_symlinks=True,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
    )
    try:
        scan = provider.scan()
    except ProviderError as exc:
        raise TreeError(str(exc)) from exc
    plan = ScanPlan(root=resolved, skipped=dict(scan.skipped), truncated=scan.truncated)
    for item in scan.files:
        plan.files.append(
            SourceFile(
                path=item.path,
                relative=item.relative,
                size=item.size,
                dev=item.dev,
                ino=item.ino,
            )
        )
    return plan


def read_source(
    path: Path | str,
    max_bytes: int,
    *,
    expect: tuple[int, int] | None = None,
) -> tuple[str | None, str | None]:
    """读取源码：不跟随符号链接，先看大小再按上限读取，避免整文件进内存。

    返回 (源码, None) 或 (None, 原因)。目录扫描 CLI 与服务端目录任务共用，
    两边的读取口径（UTF-8-SIG、不跟随链接、收集后变大就拒绝）保持一致。
    `expect` 是收集时记录的 (st_dev, st_ino)；给出时要求仍是同一个普通文件，
    防止收集后被替换。`O_NONBLOCK` 保证 FIFO 之类不会卡住打开。
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except ValueError:
        # 路径含 NUL 或非法编码。
        return None, "路径不合法，已跳过"
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None, "符号链接，已跳过"
        return None, f"读取失败：{exc.strerror or exc}"
    try:
        try:
            info = os.fstat(fd)
        except OSError as exc:
            return None, f"读取失败：{exc.strerror or exc}"
        if not stat.S_ISREG(info.st_mode):
            return None, "不是普通文件"
        if expect is not None and (info.st_dev, info.st_ino) != expect:
            return None, "文件在收集后被替换，已跳过"
        if info.st_size > max_bytes:
            return None, "文件在收集后变大，超过单文件上限"
        chunks = []
        remaining = max_bytes + 1
        try:
            while remaining > 0:
                chunk = os.read(fd, min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
        except OSError as exc:
            return None, f"读取失败：{exc.strerror or exc}"
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    raw = b"".join(chunks)
    if len(raw) > max_bytes:
        return None, "文件在收集后变大，超过单文件上限"
    try:
        return raw.decode("utf-8-sig"), None
    except UnicodeDecodeError:
        return None, "非 UTF-8 编码"
