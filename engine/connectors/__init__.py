"""Connector SDK：只读、离线、schema 校验的采集适配。"""
from engine.connectors.base import (
    Connector,
    ConnectorError,
    MAX_RECORD_CHARS,
    RECORD_KINDS,
    RECORD_SCHEMA_VERSION,
    Record,
)
from engine.connectors.advisories import (
    ADVISORY_SCHEMA_VERSION,
    Advisory,
    AdvisoryConnector,
)
from engine.connectors.advisory_loader import load_advisories, sniff_format
from engine.connectors.osv import (
    OSVConnector,
    cvss_v3_base_score,
    osv_entry_to_advisories,
    osv_severity,
)
from engine.connectors.reviews import (
    REVIEW_SCHEMA_VERSION,
    ReviewConnector,
    ReviewRecord,
)
from engine.connectors.cloud import (
    CLOUD_SCHEMA_VERSION,
    CloudConnector,
    CloudResource,
)
from engine.connectors.falco import (
    FALCO_SCHEMA_VERSION,
    FalcoAlert,
    FalcoConnector,
)
from engine.connectors.flows import (
    FLOW_SCHEMA_VERSION,
    FlowConnector,
    FlowRecord,
)
from engine.connectors.host import (
    HOST_SCHEMA_VERSION,
    HostSnapshot,
    HostSnapshotConnector,
)
from engine.connectors.identity import (
    IDENTITY_SCHEMA_VERSION,
    IdentityPolicy,
    IdentitySnapshot,
    IdentitySnapshotConnector,
    IdentityUser,
)
from engine.connectors.inventory import (
    DeviceObservation,
    InventoryConnector,
    OBSERVATION_SCHEMA_VERSION,
)
from engine.connectors.log import LogConnector
from engine.connectors.web import (
    WEB_SCHEMA_VERSION,
    WebAccessConnector,
    WebAccessRecord,
)

__all__ = [
    "ADVISORY_SCHEMA_VERSION",
    "Advisory",
    "AdvisoryConnector",
    "OSVConnector",
    "cvss_v3_base_score",
    "load_advisories",
    "osv_entry_to_advisories",
    "osv_severity",
    "sniff_format",
    "REVIEW_SCHEMA_VERSION",
    "ReviewConnector",
    "ReviewRecord",
    "CLOUD_SCHEMA_VERSION",
    "CloudConnector",
    "CloudResource",
    "Connector",
    "ConnectorError",
    "DeviceObservation",
    "FALCO_SCHEMA_VERSION",
    "FalcoAlert",
    "FalcoConnector",
    "FLOW_SCHEMA_VERSION",
    "FlowConnector",
    "FlowRecord",
    "HOST_SCHEMA_VERSION",
    "HostSnapshot",
    "HostSnapshotConnector",
    "IDENTITY_SCHEMA_VERSION",
    "IdentityPolicy",
    "IdentitySnapshot",
    "IdentitySnapshotConnector",
    "IdentityUser",
    "InventoryConnector",
    "LogConnector",
    "MAX_RECORD_CHARS",
    "OBSERVATION_SCHEMA_VERSION",
    "RECORD_KINDS",
    "RECORD_SCHEMA_VERSION",
    "Record",
    "WEB_SCHEMA_VERSION",
    "WebAccessConnector",
    "WebAccessRecord",
]
