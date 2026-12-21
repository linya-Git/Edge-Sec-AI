"""主机/端点快照连接器：把离线导出快照归一成已校验 HostSnapshot。

口径：
- 只读、离线；数据来自外部采集或导出，不连主机、不执行命令、不主动探测；
- 失败关闭：未知字段、缺字段、类型不对、取值越界、超长一律拒绝，错误只带行号/字段名；
- `host_key` 由 hostname 内容派生，可复算；列表字段归一排序去重。
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path

from engine.connectors.base import Connector, ConnectorError
from engine.providers.base import ProviderError
from engine.providers.host import HostSnapshotProvider

log = logging.getLogger("edge-secai.connectors")

HOST_SCHEMA_VERSION = "1.0"
MAX_TEXT_CHARS = 128
MAX_HOST_CHARS = 256
MAX_BIND_CHARS = 64
MAX_ITEMS = 512
PROTOCOLS = ("tcp", "udp")
SERVICE_STATES = ("running", "stopped")

_REQUIRED = ("schema_version", "source", "observed_at", "hostname")
_OPTIONAL = (
    "host_key", "os", "kernel", "arch", "packages", "listening", "services",
)
_ALLOWED = frozenset(_REQUIRED + _OPTIONAL)
_TOKEN = re.compile(r"^\S+$")


def _text(value: object, key: str, where: str, *, limit: int = MAX_TEXT_CHARS,
          required: bool = False) -> str:
    if not isinstance(value, str):
        raise ConnectorError(f"{where}：字段 {key} 必须是字符串")
    if required and not value.strip():
        raise ConnectorError(f"{where}：字段 {key} 必须是非空字符串")
    if len(value) > limit:
        raise ConnectorError(f"{where}：字段 {key} 超过 {limit} 字符")
    return value.strip()


def _items(value: object, key: str, where: str) -> list:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConnectorError(f"{where}：字段 {key} 必须是数组")
    if len(value) > MAX_ITEMS:
        raise ConnectorError(f"{where}：字段 {key} 超过 {MAX_ITEMS} 项")
    return value


def _object(item: object, key: str, where: str, allowed: set[str],
            required: tuple[str, ...]) -> dict:
    if not isinstance(item, dict):
        raise ConnectorError(f"{where}：字段 {key} 只能包含对象")
    unknown = sorted(set(item) - allowed)
    if unknown:
        raise ConnectorError(f"{where}：字段 {key} 含未知字段 {', '.join(unknown)}")
    missing = [name for name in required if name not in item]
    if missing:
        raise ConnectorError(
            f"{where}：字段 {key} 缺少字段 {', '.join(missing)}")
    return item


def _packages(value: object, where: str) -> tuple[tuple[str, str], ...]:
    out: set[tuple[str, str]] = set()
    for item in _items(value, "packages", where):
        entry = _object(item, "packages", where,
                        {"name", "version"}, ("name", "version"))
        name = _text(entry["name"], "packages.name", where, required=True)
        version = _text(entry["version"], "packages.version", where)
        out.add((name, version))
    return tuple(sorted(out))


def _listening(value: object, where: str) -> tuple[tuple[int, str, str], ...]:
    out: set[tuple[int, str, str]] = set()
    for item in _items(value, "listening", where):
        entry = _object(item, "listening", where,
                        {"port", "proto", "bind"}, ("port", "proto", "bind"))
        port = entry["port"]
        if isinstance(port, bool) or not isinstance(port, int):
            raise ConnectorError(f"{where}：字段 listening.port 必须是整数")
        if not 1 <= port <= 65535:
            raise ConnectorError(f"{where}：字段 listening.port 超出端口范围")
        proto = _text(entry["proto"], "listening.proto", where, required=True).lower()
        if proto not in PROTOCOLS:
            raise ConnectorError(f"{where}：字段 listening.proto 取值不支持")
        bind = _text(entry["bind"], "listening.bind", where,
                     limit=MAX_BIND_CHARS, required=True)
        if not _TOKEN.match(bind):
            raise ConnectorError(f"{where}：字段 listening.bind 含空白或控制字符")
        out.add((port, proto, bind))
    return tuple(sorted(out))


def _services(value: object, where: str) -> tuple[tuple[str, str], ...]:
    out: set[tuple[str, str]] = set()
    for item in _items(value, "services", where):
        entry = _object(item, "services", where,
                        {"name", "state"}, ("name", "state"))
        name = _text(entry["name"], "services.name", where, required=True).lower()
        state = _text(entry["state"], "services.state", where, required=True).lower()
        if state not in SERVICE_STATES:
            raise ConnectorError(f"{where}：字段 services.state 取值不支持")
        out.add((name, state))
    return tuple(sorted(out))


def _host_key(hostname: str) -> str:
    body = json.dumps([hostname], ensure_ascii=False, separators=(",", ":"))
    return "host-" + hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class HostSnapshot:
    """一台主机的离线快照（不是实时查询或主动扫描结果）。"""

    schema_version: str
    host_key: str
    source: str
    observed_at: str
    hostname: str
    os: str = ""
    kernel: str = ""
    arch: str = ""
    packages: tuple[tuple[str, str], ...] = ()
    listening: tuple[tuple[int, str, str], ...] = ()
    services: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "host_key": self.host_key,
            "source": self.source,
            "observed_at": self.observed_at,
            "hostname": self.hostname,
            "os": self.os,
            "kernel": self.kernel,
            "arch": self.arch,
            "packages": [
                {"name": name, "version": version}
                for name, version in self.packages
            ],
            "listening": [
                {"port": port, "proto": proto, "bind": bind}
                for port, proto, bind in self.listening
            ],
            "services": [
                {"name": name, "state": state}
                for name, state in self.services
            ],
        }

    @classmethod
    def from_dict(cls, data: dict, *, where: str = "record") -> "HostSnapshot":
        if not isinstance(data, dict):
            raise ConnectorError(f"{where}：记录必须是对象")
        unknown = sorted(set(data) - _ALLOWED)
        if unknown:
            raise ConnectorError(f"{where}：未知字段 {', '.join(unknown)}")
        missing = [key for key in _REQUIRED if key not in data]
        if missing:
            raise ConnectorError(f"{where}：缺少字段 {', '.join(missing)}")
        if data["schema_version"] != HOST_SCHEMA_VERSION:
            raise ConnectorError(
                f"{where}：不支持的 schema_version {data['schema_version']!r}")
        source = _text(data["source"], "source", where, required=True)
        observed_at = _text(data["observed_at"], "observed_at", where, required=True)
        hostname = _text(data["hostname"], "hostname", where,
                         limit=MAX_HOST_CHARS, required=True)
        os_name = _text(data.get("os", ""), "os", where)
        kernel = _text(data.get("kernel", ""), "kernel", where)
        arch = _text(data.get("arch", ""), "arch", where)
        packages = _packages(data.get("packages"), where)
        listening = _listening(data.get("listening"), where)
        services = _services(data.get("services"), where)
        host_key = _host_key(hostname)
        if "host_key" in data:
            given = data["host_key"]
            if not isinstance(given, str):
                raise ConnectorError(f"{where}：字段 host_key 必须是字符串")
            if given != host_key:
                raise ConnectorError(f"{where}：host_key 与内容不一致")
        return cls(
            schema_version=HOST_SCHEMA_VERSION,
            host_key=host_key,
            source=source,
            observed_at=observed_at,
            hostname=hostname,
            os=os_name,
            kernel=kernel,
            arch=arch,
            packages=packages,
            listening=listening,
            services=services,
        )


class HostSnapshotConnector(Connector):
    """复用 HostSnapshotProvider 读行，逐行解析并校验主机快照。"""

    name = "host"

    def __init__(self, path: str | Path | None = None, *,
                 max_records: int = 100) -> None:
        if max_records <= 0:
            raise ValueError("max_records 必须为正")
        self.max_records = max_records
        provider = HostSnapshotProvider(path, max_lines=max_records)
        super().__init__(provider, capability_id="host.snapshot")

    def records(self) -> list[HostSnapshot]:
        try:
            lines = self.provider.read()
        except ProviderError as exc:
            raise ConnectorError(str(exc)) from exc
        out: list[HostSnapshot] = []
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
                out.append(HostSnapshot.from_dict(data, where=f"line {index}"))
            except ConnectorError as exc:
                log.warning("主机快照记录校验失败：%s", exc)
                raise
        return out


__all__ = [
    "HOST_SCHEMA_VERSION",
    "HostSnapshot",
    "HostSnapshotConnector",
]
