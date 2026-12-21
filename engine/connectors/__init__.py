"""Connector SDK：只读、离线、schema 校验的采集适配。"""
from engine.connectors.base import (
    Connector,
    ConnectorError,
    MAX_RECORD_CHARS,
    RECORD_KINDS,
    RECORD_SCHEMA_VERSION,
    Record,
)
from engine.connectors.inventory import (
    DeviceObservation,
    InventoryConnector,
    OBSERVATION_SCHEMA_VERSION,
)
from engine.connectors.log import LogConnector

__all__ = [
    "Connector",
    "ConnectorError",
    "DeviceObservation",
    "InventoryConnector",
    "LogConnector",
    "MAX_RECORD_CHARS",
    "OBSERVATION_SCHEMA_VERSION",
    "RECORD_KINDS",
    "RECORD_SCHEMA_VERSION",
    "Record",
]
