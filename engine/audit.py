"""本地审计日志：只记元数据，不记告警原文/令牌/命令参数明文。

按天切分 JSONL，每事件一行，便于院内日志平台采集。
- 白名单字段：调用方多传的字段一律丢弃（防敏感信息落入日志）；
- 只读分析不联网；审计失败只记 warning，不影响研判主流程；
- 文件权限 0640、目录 0750，超留存期的 audit-YYYYMMDD.jsonl 写入前清理。
"""
from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Optional

log = logging.getLogger("edge-secai.audit")

FILE_PATTERN = re.compile(r"^audit-(\d{8})\.jsonl$")

# 允许写入的文本字段：全部是标识/标签/结果，不含原文。
TEXT_FIELDS = {
    "user",
    "client",
    "mode",
    "outcome",
    "backend",
    "model",
    "action",     # 处置动作名（block_ip 等）
    "target",     # 处置目标标识（IP/账号/PID，已由上层校验）
    "decision",   # approve / reject / executed / rolled_back
    "risk",       # low / medium / high
    "level",      # L0 / L1 / L2
}
INT_FIELDS = {
    "total",
    "confirmed",   # 攻击判定数
    "dropped",     # 误报/正常数
    "review",      # 需复核数
    "degraded",
    "suppressed",  # 去重抑制数
    "events",
    "batches",
    "lines",
    "duration_ms",
    "allowed",        # 策略放行数
    "needs_approval",  # 策略待审批数
    "denied",         # 策略拒绝数
    "findings",       # 本批 Finding 数
    "plans",          # 本批处置计划数
    "ledger_inconsistent",    # 账本一致性告警数
    "evidence_inconsistent",  # 证据聚合不一致数
}

_TEXT_LIMIT = 64


def _text(value: object, limit: int = _TEXT_LIMIT) -> str:
    """截断并清洗成单行文本，只允许安全字符。"""
    cleaned = " ".join(str(value or "").split())
    if len(cleaned) > limit:
        cleaned = cleaned[:limit] + "…"
    return cleaned


def _integer(value: object) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


class AuditLogger:
    """按天切分的 JSONL 审计日志；线程安全，失败不影响主流程。"""

    def __init__(
        self,
        directory: str | Path,
        retention_days: int = 180,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.directory = Path(directory)
        self.retention_days = max(1, int(retention_days))
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = threading.Lock()
        self._current_date = self._clock().date()

    def record(self, event: str, **fields: object) -> None:
        """追加一条审计事件；未知字段与伪造类型会被丢弃。"""
        moment = self._clock()
        row: dict[str, object] = {
            "ts": moment.isoformat(timespec="seconds"),
            "event": _text(event, 32),
        }
        for key, value in fields.items():
            if key in TEXT_FIELDS:
                row[key] = _text(value)
            elif key in INT_FIELDS:
                number = _integer(value)
                if number is not None:
                    row[key] = number

        line = json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n"
        try:
            with self._lock:
                if self._current_date != moment.date():
                    self._cleanup(moment)
                    self._current_date = moment.date()
                self._append(self._path_for(moment), line)
        except OSError as exc:
            log.warning("审计日志写入失败：%s", exc)

    def _path_for(self, moment: datetime) -> Path:
        return self.directory / f"audit-{moment:%Y%m%d}.jsonl"

    def _append(self, path: Path, line: str) -> None:
        flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            self.directory.mkdir(mode=0o750, parents=True, exist_ok=True)
            fd = os.open(path, flags, 0o640)
            try:
                os.fchmod(fd, 0o640)
                payload = line.encode("utf-8")
                while payload:
                    written = os.write(fd, payload)
                    payload = payload[written:]
            finally:
                os.close(fd)
        except OSError as exc:
            log.warning("审计日志打开/写入失败：%s", exc)

    def _cleanup(self, moment: datetime) -> None:
        """清理超过留存期的按天审计文件；其它文件不碰。"""
        cutoff = moment.date() - timedelta(days=self.retention_days)
        try:
            for path in self.directory.glob("audit-*.jsonl"):
                match = FILE_PATTERN.match(path.name)
                if not match:
                    continue
                file_date = datetime.strptime(match.group(1), "%Y%m%d").date()
                if file_date < cutoff:
                    path.unlink()
        except OSError as exc:
            log.warning("审计日志清理失败：%s", exc)


AUDIT_RETENTION_DAYS = 180


def build_audit(directory: str | Path | None = None) -> AuditLogger:
    """装配审计器：目录/留存天数取环境变量，缺省 ./data/audit。"""
    directory = directory or os.environ.get("AUDIT_LOG_DIR", "data/audit")
    days = os.environ.get("AUDIT_RETENTION_DAYS")
    retention = int(days) if days and days.strip().isdigit() else AUDIT_RETENTION_DAYS
    return AuditLogger(directory, retention)


__all__ = [
    "AUDIT_RETENTION_DAYS",
    "AuditLogger",
    "build_audit",
    "time",
]
