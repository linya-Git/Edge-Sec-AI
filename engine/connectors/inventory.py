"""被动发现设备快照连接器：把离线观测快照归一成已校验 Observation。

口径：
- 只读、离线；数据来自外部被动观测导出，不主动探测；
- 失败关闭：未知字段、缺字段、类型不对、端口越界、超长一律拒绝，错误只带行号/字段名；
- `observation_id` 由内容派生，可复算。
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
from engine.providers.inventory import InventoryFileProvider

log = logging.getLogger("edge-secai.connectors")

OBSERVATION_SCHEMA_VERSION = "1.0"
MAX_TEXT_CHARS = 128
MAX_PORTS = 256
MAX_PROTOCOLS = 64

_REQUIRED = ("schema_version", "source", "observed_at", "ip")
_OPTIONAL = (
    "mac", "vendor", "device_class", "protocols", "open_ports", "observation_id",
)
_ALLOWED = frozenset(_REQUIRED + _OPTIONAL)


@dataclass(frozen=True)
class DeviceObservation:
    """一条被动观测到的设备快照（不是主动探测结果）。"""

    schema_version: str
    observation_id: str
    source: str
    observed_at: str
    ip: str
    mac: str = ""
    vendor: str = ""
    device_class: str = ""
    protocols: tuple[str, ...] = ()
    open_ports: tuple[int, ...] = ()

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "observation_id": self.observation_id,
            "source": self.source,
            "observed_at": self.observed_at,
            "ip": self.ip,
            "mac": self.mac,
            "vendor": self.vendor,
            "device_class": self.device_class,
            "protocols": list(self.protocols),
            "open_ports": list(self.open_ports),
        }

    @classmethod
    def from_dict(cls, data: dict, *, where: str = "record") -> "DeviceObservation":
        if not isinstance(data, dict):
            raise ConnectorError(f"{where}：记录必须是对象")
        unknown = sorted(set(data) - _ALLOWED)
        if unknown:
            raise ConnectorError(f"{where}：未知字段 {', '.join(unknown)}")
        missing = [key for key in _REQUIRED if key not in data]
        if missing:
            raise ConnectorError(f"{where}：缺少字段 {', '.join(missing)}")
        if data["schema_version"] != OBSERVATION_SCHEMA_VERSION:
            raise ConnectorError(
                f"{where}：不支持的 schema_version {data['schema_version']!r}")
        for key in ("source", "observed_at", "ip"):
            value = data[key]
            if not isinstance(value, str) or not value.strip():
                raise ConnectorError(f"{where}：字段 {key} 必须是非空字符串")
            if len(value) > MAX_TEXT_CHARS:
                raise ConnectorError(f"{where}：字段 {key} 超过 {MAX_TEXT_CHARS} 字符")
        try:
            ipaddress.ip_address(data["ip"].strip())
        except ValueError as exc:
            raise ConnectorError(f"{where}：字段 ip 不是合法地址") from exc
        for key in ("mac", "vendor", "device_class"):
            value = data.get(key, "")
            if not isinstance(value, str):
                raise ConnectorError(f"{where}：字段 {key} 必须是字符串")
            if len(value) > MAX_TEXT_CHARS:
                raise ConnectorError(f"{where}：字段 {key} 超过 {MAX_TEXT_CHARS} 字符")
        protocols = _protocols(data.get("protocols", []), where)
        ports = _ports(data.get("open_ports", []), where)
        source = data["source"].strip()
        observed_at = data["observed_at"].strip()
        ip = data["ip"].strip()
        mac = data.get("mac", "").strip()
        vendor = data.get("vendor", "").strip()
        device_class = data.get("device_class", "").strip()
        observation_id = _observation_id(
            source, observed_at, ip, mac, vendor, device_class, protocols, ports)
        if "observation_id" in data:
            given = data["observation_id"]
            if not isinstance(given, str):
                raise ConnectorError(f"{where}：字段 observation_id 必须是字符串")
            if given != observation_id:
                raise ConnectorError(f"{where}：observation_id 与内容不一致")
        return cls(
            schema_version=OBSERVATION_SCHEMA_VERSION,
            observation_id=observation_id,
            source=source,
            observed_at=observed_at,
            ip=ip,
            mac=mac,
            vendor=vendor,
            device_class=device_class,
            protocols=protocols,
            open_ports=ports,
        )


def _protocols(value: object, where: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ConnectorError(f"{where}：字段 protocols 必须是数组")
    if len(value) > MAX_PROTOCOLS:
        raise ConnectorError(f"{where}：字段 protocols 超过 {MAX_PROTOCOLS} 项")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ConnectorError(f"{where}：字段 protocols 只能包含非空字符串")
        item = item.strip()
        if len(item) > MAX_TEXT_CHARS:
            raise ConnectorError(f"{where}：字段 protocols 项超过 {MAX_TEXT_CHARS} 字符")
        if item not in out:
            out.append(item)
    return tuple(out)


def _ports(value: object, where: str) -> tuple[int, ...]:
    if not isinstance(value, list):
        raise ConnectorError(f"{where}：字段 open_ports 必须是数组")
    if len(value) > MAX_PORTS:
        raise ConnectorError(f"{where}：字段 open_ports 超过 {MAX_PORTS} 项")
    ports: set[int] = set()
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int):
            raise ConnectorError(f"{where}：字段 open_ports 只能包含整数")
        if not 1 <= item <= 65535:
            raise ConnectorError(f"{where}：字段 open_ports 超出端口范围")
        ports.add(item)
    return tuple(sorted(ports))


def _observation_id(source: str, observed_at: str, ip: str, mac: str,
                    vendor: str, device_class: str,
                    protocols: tuple[str, ...],
                    ports: tuple[int, ...]) -> str:
    body = json.dumps(
        [source, observed_at, ip, mac, vendor, device_class,
         list(protocols), list(ports)],
        ensure_ascii=False, separators=(",", ":"),
    )
    return hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]


class InventoryConnector(Connector):
    """复用 InventoryFileProvider 读行，逐行解析并校验设备观测。"""

    name = "inventory"

    def __init__(self, path: str | Path | None = None, *,
                 max_records: int = 100) -> None:
        if max_records <= 0:
            raise ValueError("max_records 必须为正")
        self.max_records = max_records
        provider = InventoryFileProvider(path, max_lines=max_records)
        super().__init__(provider, capability_id="inventory.passive")

    def records(self) -> list[DeviceObservation]:
        try:
            lines = self.provider.read()
        except ProviderError as exc:
            raise ConnectorError(str(exc)) from exc
        out: list[DeviceObservation] = []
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
                out.append(DeviceObservation.from_dict(data, where=f"line {index}"))
            except ConnectorError as exc:
                log.warning("被动观测记录校验失败：%s", exc)
                raise
        return out


__all__ = [
    "DeviceObservation",
    "InventoryConnector",
    "MAX_PORTS",
    "MAX_PROTOCOLS",
    "MAX_TEXT_CHARS",
    "OBSERVATION_SCHEMA_VERSION",
]
