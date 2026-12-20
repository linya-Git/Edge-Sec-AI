"""日志连接器：把 LogFileProvider 读到的行归一成已校验 Record。"""
from __future__ import annotations

import logging
from pathlib import Path

from engine.connectors.base import (
    Connector,
    ConnectorError,
    MAX_RECORD_CHARS,
    RECORD_SCHEMA_VERSION,
    Record,
)
from engine.ingest.ingest import parse_lines
from engine.providers.base import ProviderError
from engine.providers.logfile import LogFileProvider

log = logging.getLogger("edge-secai.connectors")


class LogConnector(Connector):
    """复用 ingest 的行解析，再按 Record schema 逐条校验。"""

    name = "logfile"

    def __init__(self, path: str | Path | None = None, *,
                 max_records: int = 100) -> None:
        if max_records <= 0:
            raise ValueError("max_records 必须为正")
        self.max_records = max_records
        provider = LogFileProvider(path, max_lines=max_records)
        super().__init__(provider, capability_id="logs.file")

    def records(self) -> list[Record]:
        try:
            lines = self.provider.read()
        except ProviderError as exc:
            raise ConnectorError(str(exc)) from exc
        alerts = parse_lines(lines, max_alerts=self.max_records)
        out: list[Record] = []
        for alert in alerts:
            data = {
                "schema_version": RECORD_SCHEMA_VERSION,
                "source": alert.source,
                "timestamp": alert.timestamp,
                "severity": alert.severity,
                "message": alert.message[:MAX_RECORD_CHARS],
                "raw": alert.raw[:MAX_RECORD_CHARS],
            }
            try:
                out.append(Record.from_dict(data, where=f"line {alert.index}"))
            except ConnectorError as exc:
                log.warning("日志记录校验失败：%s", exc)
                raise
        return out


__all__ = ["LogConnector"]
