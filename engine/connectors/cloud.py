"""云资源配置快照连接器：把离线导出快照归一成已校验 CloudResource。

口径：
- 只读、离线；数据来自外部导出，不调用云 API、不联网、不修改配置；
- 失败关闭：未知字段、缺字段、类型不对、端口越界、超长一律拒绝，错误只带行号/字段名；
- `resource_key` 由 provider/account_id/resource_id 内容派生，可复算。
"""
from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass
from pathlib import Path

from engine.connectors.base import Connector, ConnectorError
from engine.providers.base import ProviderError
from engine.providers.cloud import CloudConfigProvider

log = logging.getLogger("edge-secai.connectors")

CLOUD_SCHEMA_VERSION = "1.0"
MAX_TEXT_CHARS = 128
MAX_ID_CHARS = 256
MAX_PORTS = 256

_REQUIRED = (
    "schema_version", "source", "observed_at", "provider", "resource_id",
    "resource_type",
)
_OPTIONAL = (
    "resource_key", "account_id", "region", "name", "public", "encryption",
    "open_ports",
)
_ALLOWED = frozenset(_REQUIRED + _OPTIONAL)


@dataclass(frozen=True)
class CloudResource:
    """一条离线导出的云资源配置记录（不是实时云 API 查询结果）。"""

    schema_version: str
    resource_key: str
    source: str
    observed_at: str
    provider: str
    resource_id: str
    resource_type: str
    account_id: str = ""
    region: str = ""
    name: str = ""
    public: bool = False
    encryption: str = ""
    open_ports: tuple[int, ...] = ()

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "resource_key": self.resource_key,
            "source": self.source,
            "observed_at": self.observed_at,
            "provider": self.provider,
            "account_id": self.account_id,
            "resource_id": self.resource_id,
            "resource_type": self.resource_type,
            "region": self.region,
            "name": self.name,
            "public": self.public,
            "encryption": self.encryption,
            "open_ports": list(self.open_ports),
        }

    @classmethod
    def from_dict(cls, data: dict, *, where: str = "record") -> "CloudResource":
        if not isinstance(data, dict):
            raise ConnectorError(f"{where}：记录必须是对象")
        unknown = sorted(set(data) - _ALLOWED)
        if unknown:
            raise ConnectorError(f"{where}：未知字段 {', '.join(unknown)}")
        missing = [key for key in _REQUIRED if key not in data]
        if missing:
            raise ConnectorError(f"{where}：缺少字段 {', '.join(missing)}")
        if data["schema_version"] != CLOUD_SCHEMA_VERSION:
            raise ConnectorError(
                f"{where}：不支持的 schema_version {data['schema_version']!r}")
        for key in ("source", "observed_at", "provider", "resource_type"):
            value = data[key]
            if not isinstance(value, str) or not value.strip():
                raise ConnectorError(f"{where}：字段 {key} 必须是非空字符串")
            if len(value) > MAX_TEXT_CHARS:
                raise ConnectorError(f"{where}：字段 {key} 超过 {MAX_TEXT_CHARS} 字符")
        resource_id = data["resource_id"]
        if not isinstance(resource_id, str) or not resource_id.strip():
            raise ConnectorError(f"{where}：字段 resource_id 必须是非空字符串")
        if len(resource_id) > MAX_ID_CHARS:
            raise ConnectorError(f"{where}：字段 resource_id 超过 {MAX_ID_CHARS} 字符")
        for key in ("account_id", "region", "name", "encryption"):
            value = data.get(key, "")
            if not isinstance(value, str):
                raise ConnectorError(f"{where}：字段 {key} 必须是字符串")
            if len(value) > MAX_TEXT_CHARS:
                raise ConnectorError(f"{where}：字段 {key} 超过 {MAX_TEXT_CHARS} 字符")
        public = data.get("public", False)
        if not isinstance(public, bool):
            raise ConnectorError(f"{where}：字段 public 必须是布尔值")
        ports = _ports(data.get("open_ports", []), where)
        source = data["source"].strip()
        observed_at = data["observed_at"].strip()
        provider = data["provider"].strip().lower()
        resource_id = resource_id.strip()
        resource_type = data["resource_type"].strip().lower()
        account_id = data.get("account_id", "").strip()
        region = data.get("region", "").strip()
        name = data.get("name", "").strip()
        encryption = data.get("encryption", "").strip().lower()
        resource_key = _resource_key(provider, account_id, resource_id)
        if "resource_key" in data:
            given = data["resource_key"]
            if not isinstance(given, str):
                raise ConnectorError(f"{where}：字段 resource_key 必须是字符串")
            if given != resource_key:
                raise ConnectorError(f"{where}：resource_key 与内容不一致")
        return cls(
            schema_version=CLOUD_SCHEMA_VERSION,
            resource_key=resource_key,
            source=source,
            observed_at=observed_at,
            provider=provider,
            resource_id=resource_id,
            resource_type=resource_type,
            account_id=account_id,
            region=region,
            name=name,
            public=public,
            encryption=encryption,
            open_ports=ports,
        )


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


def _resource_key(provider: str, account_id: str, resource_id: str) -> str:
    body = json.dumps(
        [provider, account_id, resource_id],
        ensure_ascii=False, separators=(",", ":"),
    )
    return "res-" + hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]


class CloudConnector(Connector):
    """复用 CloudConfigProvider 读行，逐行解析并校验云资源配置快照。"""

    name = "cloud"

    def __init__(self, path: str | Path | None = None, *,
                 max_records: int = 100) -> None:
        if max_records <= 0:
            raise ValueError("max_records 必须为正")
        self.max_records = max_records
        provider = CloudConfigProvider(path, max_lines=max_records)
        super().__init__(provider, capability_id="cloud.config")

    def records(self) -> list[CloudResource]:
        try:
            lines = self.provider.read()
        except ProviderError as exc:
            raise ConnectorError(str(exc)) from exc
        out: list[CloudResource] = []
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
                out.append(CloudResource.from_dict(data, where=f"line {index}"))
            except ConnectorError as exc:
                log.warning("云配置记录校验失败：%s", exc)
                raise
        return out
