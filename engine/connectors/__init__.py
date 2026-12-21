"""Connector SDK：只读、离线、schema 校验的采集适配。"""
from engine.connectors.base import (
    Connector,
    ConnectorError,
    MAX_RECORD_CHARS,
    RECORD_KINDS,
    RECORD_SCHEMA_VERSION,
    Record,
)
from engine.connectors.cloud import (
    CLOUD_SCHEMA_VERSION,
    CloudConnector,
    CloudResource,
)
from engine.connectors.flows import (
    FLOW_SCHEMA_VERSION,
    FlowConnector,
    FlowRecord,
)
from engine.connectors.inventory import (
    DeviceObservation,
    InventoryConnector,
    OBSERVATION_SCHEMA_VERSION,
)
from engine.connectors.log import LogConnector

__all__ = [
    "CLOUD_SCHEMA_VERSION",
    "CloudConnector",
    "CloudResource",
    "Connector",
    "ConnectorError",
    "DeviceObservation",
    "FLOW_SCHEMA_VERSION",
    "FlowConnector",
    "FlowRecord",
    "InventoryConnector",
    "LogConnector",
    "MAX_RECORD_CHARS",
    "OBSERVATION_SCHEMA_VERSION",
    "RECORD_KINDS",
    "RECORD_SCHEMA_VERSION",
    "Record",
]
