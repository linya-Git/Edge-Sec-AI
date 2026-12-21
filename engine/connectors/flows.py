"""网络流快照连接器：把离线流快照归一成已校验 FlowRecord。

口径：
- 只读、离线；数据来自外部被动采集导出，不抓包、不主动探测；
- 失败关闭：未知字段、缺字段、类型不对、地址/端口越界、超长一律拒绝，错误只带行号/字段名；
- `flow_id` 由内容派生，可复算。
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
from dataclasses import dataclass
from pathlib import Path

from engine.connectors.base import Connector, ConnectorError
from engine.providers.base import ProviderError
from engine.providers.flows import FlowFileProvider

log = logging.getLogger("edge-secai.connectors")

FLOW_SCHEMA_VERSION = "1.0"
MAX_TEXT_CHARS = 128

_REQUIRED = (
    "schema_version", "source", "observed_at", "src_ip", "dst_ip",
    "dst_port", "protocol",
)
_OPTIONAL = ("src_port", "bytes", "packets", "duration_ms", "flow_id")
_ALLOWED = frozenset(_REQUIRED + _OPTIONAL)


@dataclass(frozen=True)
class FlowRecord:
    """一条离线网络流记录（被动导出，不是主动探测结果）。"""

    schema_version: str
    flow_id: str
    source: str
    observed_at: str
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    src_port: int = 0
    bytes: int = 0
    packets: int = 0
    duration_ms: int = 0

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "flow_id": self.flow_id,
            "source": self.source,
            "observed_at": self.observed_at,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "bytes": self.bytes,
            "packets": self.packets,
            "duration_ms": self.duration_ms,
        }

    @classmethod
    def from_dict(cls, data: dict, *, where: str = "record") -> "FlowRecord":
        if not isinstance(data, dict):
            raise ConnectorError(f"{where}：记录必须是对象")
        unknown = sorted(set(data) - _ALLOWED)
        if unknown:
            raise ConnectorError(f"{where}：未知字段 {', '.join(unknown)}")
        missing = [key for key in _REQUIRED if key not in data]
        if missing:
            raise ConnectorError(f"{where}：缺少字段 {', '.join(missing)}")
        if data["schema_version"] != FLOW_SCHEMA_VERSION:
            raise ConnectorError(
                f"{where}：不支持的 schema_version {data['schema_version']!r}")
        for key in ("source", "observed_at", "src_ip", "dst_ip", "protocol"):
            value = data[key]
            if not isinstance(value, str) or not value.strip():
                raise ConnectorError(f"{where}：字段 {key} 必须是非空字符串")
            if len(value) > MAX_TEXT_CHARS:
                raise ConnectorError(f"{where}：字段 {key} 超过 {MAX_TEXT_CHARS} 字符")
        for key in ("src_ip", "dst_ip"):
            try:
                ipaddress.ip_address(data[key].strip())
            except ValueError as exc:
                raise ConnectorError(f"{where}：字段 {key} 不是合法地址") from exc
        dst_port = _port(data["dst_port"], where, "dst_port", allow_zero=False)
        src_port = _port(data.get("src_port", 0), where, "src_port", allow_zero=True)
        bytes_ = _counter(data.get("bytes", 0), where, "bytes")
        packets = _counter(data.get("packets", 0), where, "packets")
        duration_ms = _counter(data.get("duration_ms", 0), where, "duration_ms")
        source = data["source"].strip()
        observed_at = data["observed_at"].strip()
        src_ip = data["src_ip"].strip()
        dst_ip = data["dst_ip"].strip()
        protocol = data["protocol"].strip().lower()
        flow_id = _flow_id(
            source, observed_at, src_ip, src_port, dst_ip, dst_port,
            protocol, bytes_, packets, duration_ms)
        if "flow_id" in data:
            given = data["flow_id"]
            if not isinstance(given, str):
                raise ConnectorError(f"{where}：字段 flow_id 必须是字符串")
            if given != flow_id:
                raise ConnectorError(f"{where}：flow_id 与内容不一致")
        return cls(
            schema_version=FLOW_SCHEMA_VERSION,
            flow_id=flow_id,
            source=source,
            observed_at=observed_at,
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=dst_port,
            protocol=protocol,
            src_port=src_port,
            bytes=bytes_,
            packets=packets,
            duration_ms=duration_ms,
        )


def _port(value: object, where: str, field: str, *, allow_zero: bool) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConnectorError(f"{where}：字段 {field} 必须是整数")
    low = 0 if allow_zero else 1
    if not low <= value <= 65535:
        raise ConnectorError(f"{where}：字段 {field} 超出端口范围")
    return value


def _counter(value: object, where: str, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConnectorError(f"{where}：字段 {field} 必须是整数")
    if value < 0:
        raise ConnectorError(f"{where}：字段 {field} 不能为负")
    return value


def _flow_id(source: str, observed_at: str, src_ip: str, src_port: int,
             dst_ip: str, dst_port: int, protocol: str, bytes_: int,
             packets: int, duration_ms: int) -> str:
    body = json.dumps(
        [source, observed_at, src_ip, src_port, dst_ip, dst_port,
         protocol, bytes_, packets, duration_ms],
        ensure_ascii=False, separators=(",", ":"),
    )
    return "flow-" + hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]


class FlowConnector(Connector):
    """复用 FlowFileProvider 读行，逐行解析并校验网络流快照。"""

    name = "flow"

    def __init__(self, path: str | Path | None = None, *,
                 max_records: int = 100) -> None:
        if max_records <= 0:
            raise ValueError("max_records 必须为正")
        self.max_records = max_records
        provider = FlowFileProvider(path, max_lines=max_records)
        super().__init__(provider, capability_id="network.flow")

    def records(self) -> list[FlowRecord]:
        try:
            lines = self.provider.read()
        except ProviderError as exc:
            raise ConnectorError(str(exc)) from exc
        out: list[FlowRecord] = []
        for index, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            if len(out) >= self.max_records:
                break
            try:
                data = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ConnectorError(f"line {index}：不是合法 JSON（{exc.msg}）") from exc
            try:
                out.append(FlowRecord.from_dict(data, where=f"line {index}"))
            except ConnectorError as exc:
                log.warning("网络流记录校验失败：%s", exc)
                raise
        return out
