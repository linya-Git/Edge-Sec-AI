"""Connector SDK：只读、离线、schema 校验的采集适配接口。

Provider 负责“能读到什么、副作用是什么”，Connector 负责把读到的行归一成
带 schema 版本的 `Record` 并逐条校验。平台只接受只读且离线的 provider；
写/执行、联网或主动探测能力在构造期直接拒绝。失败关闭：字段缺失、未知字段、
类型不对或超长都显式报错，错误信息只带行号/字段名，不带日志原文。
"""
from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from dataclasses import dataclass

from engine.providers.base import Provider, ProviderError

RECORD_SCHEMA_VERSION = "1.0"
RECORD_KINDS = frozenset({"alert"})
MAX_RECORD_CHARS = 4000
_REQUIRED = ("schema_version", "source", "timestamp", "severity", "message")
_OPTIONAL = ("kind", "raw", "record_id")
_ALLOWED = frozenset(_REQUIRED + _OPTIONAL)


class ConnectorError(RuntimeError):
    """连接器构造或读取失败。"""


@dataclass(frozen=True)
class Record:
    """归一化后的采集记录；`record_id` 由内容派生，可复算。"""

    schema_version: str
    record_id: str
    source: str
    timestamp: str
    severity: str
    message: str
    kind: str = "alert"
    raw: str = ""

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "record_id": self.record_id,
            "kind": self.kind,
            "source": self.source,
            "timestamp": self.timestamp,
            "severity": self.severity,
            "message": self.message,
            "raw": self.raw,
        }

    @classmethod
    def from_dict(cls, data: dict, *, where: str = "record") -> "Record":
        if not isinstance(data, dict):
            raise ConnectorError(f"{where}：记录必须是对象")
        unknown = sorted(set(data) - _ALLOWED)
        if unknown:
            raise ConnectorError(f"{where}：未知字段 {', '.join(unknown)}")
        missing = [key for key in _REQUIRED if key not in data]
        if missing:
            raise ConnectorError(f"{where}：缺少字段 {', '.join(missing)}")
        if data["schema_version"] != RECORD_SCHEMA_VERSION:
            raise ConnectorError(
                f"{where}：不支持的 schema_version {data['schema_version']!r}")
        for key in _REQUIRED:
            if not isinstance(data[key], str):
                raise ConnectorError(f"{where}：字段 {key} 必须是字符串")
        kind = data.get("kind", "alert")
        if kind not in RECORD_KINDS:
            raise ConnectorError(f"{where}：未知 kind {kind!r}")
        raw = data.get("raw", "")
        if not isinstance(raw, str):
            raise ConnectorError(f"{where}：字段 raw 必须是字符串")
        message = data["message"].strip()
        if not message:
            raise ConnectorError(f"{where}：message 不能为空")
        if len(message) > MAX_RECORD_CHARS:
            raise ConnectorError(f"{where}：message 超过 {MAX_RECORD_CHARS} 字符")
        if len(raw) > MAX_RECORD_CHARS:
            raise ConnectorError(f"{where}：raw 超过 {MAX_RECORD_CHARS} 字符")
        record_id = _record_id(data["source"], data["timestamp"],
                               data["severity"], message, kind)
        if "record_id" in data:
            if not isinstance(data["record_id"], str):
                raise ConnectorError(f"{where}：字段 record_id 必须是字符串")
            if data["record_id"] != record_id:
                raise ConnectorError(f"{where}：record_id 与内容不一致")
        return cls(
            schema_version=RECORD_SCHEMA_VERSION,
            record_id=record_id,
            source=data["source"],
            timestamp=data["timestamp"],
            severity=data["severity"],
            message=message,
            kind=kind,
            raw=raw,
        )


def _record_id(source: str, timestamp: str, severity: str,
               message: str, kind: str) -> str:
    digest = hashlib.sha256(
        f"{kind}\n{source}\n{timestamp}\n{severity}\n{message}".encode("utf-8")
    )
    return digest.hexdigest()[:16]


class Connector(ABC):
    """采集连接器基类：绑定一个只读离线 provider，产出已校验记录。"""

    name: str = ""

    def __init__(self, provider: Provider, *, capability_id: str) -> None:
        caps = {cap.id: cap for cap in provider.capabilities()}
        cap = caps.get(capability_id)
        if cap is None:
            raise ConnectorError(
                f"provider {provider.name} 缺少能力 {capability_id}")
        if cap.side_effect != "read-only":
            raise ConnectorError(
                f"连接器只接受只读能力，拒绝 {capability_id}（{cap.side_effect}）")
        if not cap.offline:
            raise ConnectorError(
                f"连接器只接受离线能力，拒绝 {capability_id}")
        self.provider = provider
        self.capability = cap

    @abstractmethod
    def records(self) -> list[Record]:
        """读取并校验记录；失败显式抛 ConnectorError。"""


__all__ = [
    "Connector",
    "ConnectorError",
    "MAX_RECORD_CHARS",
    "RECORD_KINDS",
    "RECORD_SCHEMA_VERSION",
    "Record",
]
