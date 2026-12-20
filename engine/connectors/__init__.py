"""Connector SDK：只读、离线、schema 校验的采集适配。"""
from engine.connectors.base import (
    Connector,
    ConnectorError,
    MAX_RECORD_CHARS,
    RECORD_KINDS,
    RECORD_SCHEMA_VERSION,
    Record,
)
from engine.connectors.log import LogConnector

__all__ = [
    "Connector",
    "ConnectorError",
    "LogConnector",
    "MAX_RECORD_CHARS",
    "RECORD_KINDS",
    "RECORD_SCHEMA_VERSION",
    "Record",
]
