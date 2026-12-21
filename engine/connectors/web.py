"""Web 访问日志快照连接器：把离线访问日志归一成已校验 WebAccessRecord。

口径：
- 只读、离线；数据来自外部导出（反向代理/Web 服务器访问日志快照），不抓包、不主动探测；
- 失败关闭：未知字段、缺字段、类型不对、方法/状态越界、路径含控制字符或超长一律拒绝，
  错误只带行号/字段名，不带原文；
- `access_id` 由内容派生，可复算。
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
from engine.providers.web import WebLogProvider

log = logging.getLogger("edge-secai.connectors")

WEB_SCHEMA_VERSION = "1.0"
MAX_TEXT_CHARS = 128
MAX_PATH_CHARS = 2048
MAX_UA_CHARS = 256
HTTP_METHODS = frozenset((
    "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT",
))

_REQUIRED = (
    "schema_version", "source", "observed_at", "src_ip", "method", "path", "status",
)
_OPTIONAL = ("host", "user_agent", "resp_bytes", "access_id")
_ALLOWED = frozenset(_REQUIRED + _OPTIONAL)


@dataclass(frozen=True)
class WebAccessRecord:
    """一条离线 Web 访问记录（被动导出，不是主动探测结果）。"""

    schema_version: str
    access_id: str
    source: str
    observed_at: str
    src_ip: str
    method: str
    path: str
    status: int
    host: str = ""
    user_agent: str = ""
    resp_bytes: int = 0

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "access_id": self.access_id,
            "source": self.source,
            "observed_at": self.observed_at,
            "src_ip": self.src_ip,
            "method": self.method,
            "host": self.host,
            "path": self.path,
            "status": self.status,
            "user_agent": self.user_agent,
            "resp_bytes": self.resp_bytes,
        }

    @classmethod
    def from_dict(cls, data: dict, *, where: str = "record") -> "WebAccessRecord":
        if not isinstance(data, dict):
            raise ConnectorError(f"{where}：记录必须是对象")
        unknown = sorted(set(data) - _ALLOWED)
        if unknown:
            raise ConnectorError(f"{where}：未知字段 {', '.join(unknown)}")
        missing = [key for key in _REQUIRED if key not in data]
        if missing:
            raise ConnectorError(f"{where}：缺少字段 {', '.join(missing)}")
        if data["schema_version"] != WEB_SCHEMA_VERSION:
            raise ConnectorError(
                f"{where}：不支持的 schema_version {data['schema_version']!r}")
        for key in ("source", "observed_at", "src_ip", "method", "path"):
            value = data[key]
            if not isinstance(value, str) or not value.strip():
                raise ConnectorError(f"{where}：字段 {key} 必须是非空字符串")
        for key in ("source", "observed_at", "src_ip"):
            if len(data[key]) > MAX_TEXT_CHARS:
                raise ConnectorError(f"{where}：字段 {key} 超过 {MAX_TEXT_CHARS} 字符")
        try:
            ipaddress.ip_address(data["src_ip"].strip())
        except ValueError as exc:
            raise ConnectorError(f"{where}：字段 src_ip 不是合法地址") from exc
        method = data["method"].strip().upper()
        if method not in HTTP_METHODS:
            raise ConnectorError(f"{where}：字段 method 不是已知 HTTP 方法")
        path = data["path"].strip()
        if len(path) > MAX_PATH_CHARS:
            raise ConnectorError(f"{where}：字段 path 超过 {MAX_PATH_CHARS} 字符")
        if not path.startswith("/"):
            raise ConnectorError(f"{where}：字段 path 必须以 / 开头")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in path):
            raise ConnectorError(f"{where}：字段 path 含空白或控制字符")
        status = data["status"]
        if isinstance(status, bool) or not isinstance(status, int):
            raise ConnectorError(f"{where}：字段 status 必须是整数")
        if not 100 <= status <= 599:
            raise ConnectorError(f"{where}：字段 status 超出状态码范围")
        host = _optional_text(data.get("host", ""), where, "host", MAX_TEXT_CHARS)
        user_agent = _optional_text(
            data.get("user_agent", ""), where, "user_agent", MAX_UA_CHARS)
        resp_bytes = data.get("resp_bytes", 0)
        if isinstance(resp_bytes, bool) or not isinstance(resp_bytes, int):
            raise ConnectorError(f"{where}：字段 resp_bytes 必须是整数")
        if resp_bytes < 0:
            raise ConnectorError(f"{where}：字段 resp_bytes 不能为负")
        source = data["source"].strip()
        observed_at = data["observed_at"].strip()
        src_ip = data["src_ip"].strip()
        access_id = _access_id(
            source, observed_at, src_ip, method, host, path, status,
            user_agent, resp_bytes)
        if "access_id" in data:
            given = data["access_id"]
            if not isinstance(given, str):
                raise ConnectorError(f"{where}：字段 access_id 必须是字符串")
            if given != access_id:
                raise ConnectorError(f"{where}：access_id 与内容不一致")
        return cls(
            schema_version=WEB_SCHEMA_VERSION,
            access_id=access_id,
            source=source,
            observed_at=observed_at,
            src_ip=src_ip,
            method=method,
            path=path,
            status=status,
            host=host,
            user_agent=user_agent,
            resp_bytes=resp_bytes,
        )


def _optional_text(value: object, where: str, field: str, limit: int) -> str:
    if not isinstance(value, str):
        raise ConnectorError(f"{where}：字段 {field} 必须是字符串")
    text = value.strip()
    if len(text) > limit:
        raise ConnectorError(f"{where}：字段 {field} 超过 {limit} 字符")
    return text


def _access_id(source: str, observed_at: str, src_ip: str, method: str,
               host: str, path: str, status: int, user_agent: str,
               resp_bytes: int) -> str:
    body = json.dumps(
        [source, observed_at, src_ip, method, host, path, status,
         user_agent, resp_bytes],
        ensure_ascii=False, separators=(",", ":"),
    )
    return "web-" + hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]


class WebAccessConnector(Connector):
    """复用 WebLogProvider 读行，逐行解析并校验 Web 访问日志快照。"""

    name = "web"

    def __init__(self, path: str | Path | None = None, *,
                 max_records: int = 100) -> None:
        if max_records <= 0:
            raise ValueError("max_records 必须为正")
        self.max_records = max_records
        provider = WebLogProvider(path, max_lines=max_records)
        super().__init__(provider, capability_id="web.log")

    def records(self) -> list[WebAccessRecord]:
        try:
            lines = self.provider.read()
        except ProviderError as exc:
            raise ConnectorError(str(exc)) from exc
        out: list[WebAccessRecord] = []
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
                out.append(WebAccessRecord.from_dict(data, where=f"line {index}"))
            except ConnectorError as exc:
                log.warning("Web 访问记录校验失败：%s", exc)
                raise
        return out
