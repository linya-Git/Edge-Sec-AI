"""离线通告文件统一入口：按内容自动识别内部 schema 1.0 JSONL 或 OSV JSON。

- 只读、离线；识别失败不猜测，交给对应连接器报错（错误只带位置/字段名）；
- 同一文件混用两种格式时，由对应连接器在解析阶段拒绝。
"""
from __future__ import annotations

import json
from pathlib import Path

from engine.connectors.advisories import (
    MAX_RECORDS,
    Advisory,
    AdvisoryConnector,
)
from engine.connectors.base import ConnectorError
from engine.connectors.osv import OSVConnector


def _looks_osv(obj: object) -> bool:
    if not isinstance(obj, dict):
        return False
    if "id" in obj and "affected" in obj:
        return True
    return "id" in obj and "schema_version" not in obj


def sniff_format(text: str) -> str:
    """返回 "osv" 或 "schema1"；空文件按 schema1 处理（返回空列表）。"""
    stripped = text.strip()
    if not stripped:
        return "schema1"
    try:
        data = json.loads(stripped)
    except json.JSONDecodeError:
        for line in text.splitlines():
            part = line.strip()
            if not part:
                continue
            try:
                first = json.loads(part)
            except json.JSONDecodeError:
                return "schema1"
            return "osv" if _looks_osv(first) else "schema1"
        return "schema1"
    if isinstance(data, list):
        return "osv"
    return "osv" if _looks_osv(data) else "schema1"


def load_advisories(path, *, max_records: int = MAX_RECORDS
                    ) -> list[Advisory]:
    """按文件内容自动识别格式并返回已校验 Advisory 列表。"""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ConnectorError(f"通告快照不可读：{exc}") from None
    if sniff_format(text) == "osv":
        return OSVConnector(path, max_records=max_records).records()
    return AdvisoryConnector(path, max_records=max_records).records()


__all__ = [
    "load_advisories",
    "sniff_format",
]
