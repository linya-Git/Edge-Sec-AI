"""服务端目录扫描：受限根目录、只读收集、逐文件分析。

与本地 CLI 的区别：
- 请求的目录必须落在 `SECAI_SCAN_ROOTS` 配置的根目录内，服务端不能读任意路径；
- 不写报告、不写回被扫描目录，也不执行被扫描代码；
- 令牌、互斥与审计由 `app.py` 负责，本模块只做路径校验、限制解析与逐文件分析。

文件读取复用 `core.tree.read_source`（不跟随符号链接、UTF-8-SIG、收集后变大就拒绝），
与目录扫描 CLI 保持同一口径。
"""
from __future__ import annotations

import os
import threading
import time
from pathlib import Path

from codescan.pipeline import Analysis, analyze
from codescan.tree import (
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_TOTAL_BYTES,
    ScanPlan,
    TreeError,
    collect_python_files,
    read_source,
)

HARD_MAX_FILES = 1000
HARD_MAX_FILE_BYTES = 1_000_000
HARD_MAX_TOTAL_BYTES = 50_000_000
HARD_MAX_FINDINGS = 10
HARD_MAX_SECONDS = 900
DEFAULT_MAX_SECONDS = 300


class DirScanError(ValueError):
    """目录不在允许范围、参数不合法或目录不可用。"""


def _clean(text: str) -> str:
    """把无法编码的代理字符换成替换符，避免 NDJSON/JSON 序列化中断整条流。"""
    return text.encode("utf-8", "replace").decode("utf-8")


class DirScanLease:
    """带租约的互斥锁：正常释放之外，超时也强制释放，避免慢客户端永久占锁。

    超时释放后，旧任务可能仍在跑（读文件、生成事件），此时新任务可以开始；
    两者都是只读分析，最坏情况是资源竞争，由日志告警提示。
    """

    def __init__(self) -> None:
        self._mutex = threading.Lock()
        self._lock = threading.Lock()
        self._next = 0
        self._active: int | None = None
        self._timer: threading.Timer | None = None

    def acquire(self, seconds: float) -> int | None:
        if not self._lock.acquire(blocking=False):
            return None
        with self._mutex:
            self._next += 1
            token = self._next
            self._active = token
            timer = threading.Timer(max(0.05, float(seconds)), self._expire, args=(token,))
            timer.daemon = True
            self._timer = timer
        timer.start()
        return token

    def _expire(self, token: int) -> None:
        with self._mutex:
            if self._active != token:
                return
            self._active = None
            self._timer = None
            self._lock.release()

    def release(self, token: int) -> None:
        with self._mutex:
            if self._active != token:
                return
            self._active = None
            timer, self._timer = self._timer, None
            self._lock.release()
        if timer is not None:
            timer.cancel()

    @property
    def held(self) -> bool:
        return self._lock.locked()


def parse_roots(value: str | None) -> tuple[Path, ...]:
    """解析 SECAI_SCAN_ROOTS：按系统路径分隔符拆分，必须是已存在的绝对目录。"""
    if not value:
        return ()
    roots: list[Path] = []
    for raw in value.split(os.pathsep):
        raw = raw.strip()
        if not raw:
            continue
        try:
            path = Path(raw).expanduser()
        except (OSError, RuntimeError, ValueError) as exc:
            raise DirScanError(f"目录不可用：{raw}") from exc
        if not path.is_absolute():
            raise DirScanError(f"SECAI_SCAN_ROOTS 必须是绝对路径：{raw}")
        try:
            resolved = path.resolve(strict=True)
        except (OSError, RuntimeError, ValueError) as exc:
            raise DirScanError(f"目录不可用：{raw}") from exc
        if not resolved.is_dir():
            raise DirScanError(f"不是目录：{raw}")
        if resolved == Path(resolved.anchor):
            raise DirScanError(f"不允许把文件系统根目录配为扫描根：{raw}")
        if resolved not in roots:
            roots.append(resolved)
    return tuple(roots)


def resolve_root(requested: str, roots: tuple[Path, ...]) -> tuple[Path, str]:
    """把请求目录解析成真实路径，并确认它落在某个允许根目录内。

    返回 (真实路径, 审计用标签)。标签只含配置根的名字与相对子目录，不含完整路径。
    """
    if not roots:
        raise DirScanError("未配置目录扫描根目录（SECAI_SCAN_ROOTS），接口未启用")
    requested = (requested or "").strip()
    if not requested:
        raise DirScanError("缺少 root 参数")
    try:
        path = Path(requested).expanduser()
    except (OSError, RuntimeError, ValueError):
        raise DirScanError("目录不可用或路径不合法") from None
    if not path.is_absolute():
        raise DirScanError("root 必须是绝对路径")
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        # 不回显请求串：NUL/孤立代理字符等非法输入可能在编码响应时再次失败。
        raise DirScanError("目录不可用或路径不合法") from None
    if not resolved.is_dir():
        raise DirScanError("不是目录")

    for root in roots:
        if resolved == root or resolved.is_relative_to(root):
            relative = resolved.relative_to(root).as_posix()
            label = root.name if relative in ("", ".") else f"{root.name}/{relative}"
            return resolved, _clean(label)
    raise DirScanError("目录不在 SECAI_SCAN_ROOTS 允许范围内")


def _limit(payload: dict, key: str, default: int, maximum: int) -> int:
    value = payload.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise DirScanError(f"{key} 必须是整数")
    if value < 1:
        raise DirScanError(f"{key} 必须大于 0")
    return min(value, maximum)


def parse_limits(payload: dict, *, default_findings: int = 3) -> dict:
    """解析请求里的上限；超上限时夹到硬顶，不报错（与 CLI 的截断口径一致）。"""
    default_findings = max(1, min(int(default_findings), HARD_MAX_FINDINGS))
    return {
        "max_files": _limit(payload, "max_files", DEFAULT_MAX_FILES, HARD_MAX_FILES),
        "max_file_bytes": _limit(
            payload, "max_file_bytes", DEFAULT_MAX_FILE_BYTES, HARD_MAX_FILE_BYTES
        ),
        "max_total_bytes": _limit(
            payload, "max_total_bytes", DEFAULT_MAX_TOTAL_BYTES, HARD_MAX_TOTAL_BYTES
        ),
        "max_findings": _limit(payload, "max_findings", default_findings, HARD_MAX_FINDINGS),
        "max_seconds": _limit(payload, "max_seconds", DEFAULT_MAX_SECONDS, HARD_MAX_SECONDS),
    }


def make_plan(root: Path, *, max_files: int, max_file_bytes: int, max_total_bytes: int) -> ScanPlan:
    try:
        return collect_python_files(
            root,
            max_files=max_files,
            max_file_bytes=max_file_bytes,
            max_total_bytes=max_total_bytes,
        )
    except TreeError as exc:
        raise DirScanError(_clean(str(exc))) from exc


def _inside(path: Path, root: Path) -> bool:
    try:
        return path.resolve(strict=False).is_relative_to(root)
    except (OSError, RuntimeError, ValueError):
        return False


def iter_results(plan: ScanPlan, analyze_one, *, max_seconds: int | None = None):
    """逐文件读取并分析，边跑边产出；单个文件失败只记在该文件上，不中断整批。

    analyze_one(code) 返回 `core.pipeline.Analysis`，由调用方绑定 scanner / judge。
    调用方一边转发事件一边累计结果，最后交给 `summarize_results` 发 dir_end。
    `max_seconds` 是整批预算：超时后停止并置 truncated，避免一次请求长时间占锁。
    """
    deadline = None if max_seconds is None else time.monotonic() + max_seconds
    for item in plan.files:
        if deadline is not None and time.monotonic() > deadline:
            plan.truncated = True
            plan.skipped["time_limit"] = plan.skipped.get("time_limit", 0) + 1
            break
        if not _inside(item.path, plan.root):
            yield {"path": _clean(item.relative), "size": item.size, "error": "路径已不在扫描根目录内，已跳过"}
            continue
        expect = (item.dev, item.ino) if item.dev or item.ino else None
        code, error = read_source(item.path, max(item.size, 1), expect=expect)
        if error:
            yield {
                "path": _clean(item.relative),
                "size": item.size,
                "error": _clean(error),
            }
            continue
        try:
            analysis: Analysis = analyze_one(code)
        except Exception as exc:  # 单文件异常不应中断整批
            yield {
                "path": _clean(item.relative),
                "size": item.size,
                "error": _clean(f"分析失败：{type(exc).__name__}: {exc}"),
            }
            continue
        entry = {
            "path": _clean(item.relative),
            "size": item.size,
            "summary": analysis.summary,
            "findings": analysis.findings,
        }
        if analysis.error:
            entry["error"] = _clean(analysis.error)
        yield entry


def summarize_results(plan: ScanPlan, results: list[dict], duration_ms: int) -> dict:
    summary = {
        "files": len(plan.files),
        "errors": 0,
        "total": 0,
        "confirmed": 0,
        "false_positive": 0,
        "dropped": 0,
        "degraded": 0,
        "suppressed": 0,
        "unjudged": 0,
        "scan_ms": 0,
        "total_ms": duration_ms,
        "truncated": bool(plan.truncated),
        "skipped": dict(plan.skipped),
    }
    for entry in results:
        if entry.get("error"):
            summary["errors"] += 1
        item = entry.get("summary") or {}
        for key in (
            "total",
            "confirmed",
            "false_positive",
            "dropped",
            "degraded",
            "suppressed",
            "unjudged",
        ):
            summary[key] += int(item.get(key) or 0)
        summary["scan_ms"] += int(item.get("scan_ms") or 0)
    return summary


def build_analyzer(*, scanner, judge, max_findings: int):
    """绑定服务层依赖，返回 analyze_one；不检索模板、不生成模型解释，控制整批耗时。"""

    def analyze_one(code: str) -> Analysis:
        return analyze(
            code,
            scanner=scanner,
            judge=judge,
            max_findings=max_findings,
        )

    return analyze_one
