"""Falco 离线告警连接器：把 Falco JSONL 导出归一成已校验的 FalcoAlert。

口径：
- 只读、离线；输入是外部 Falco 导出的告警 JSONL，不运行 Falco、不连接主机、
  不执行命令、不主动探测；
- 只保留元数据（Falco 规则名、priority、时间、主机、事件源、进程名、容器名、
  tags 与 output 内容哈希）；**不保留 output 原文**（命令/文件路径等原始告警文本
  不进报告、证据或审计），错误信息只带行号/字段名，不回显原文；
- 失败关闭：未知顶层字段、缺必填字段、类型不对、取值越界、超长一律拒绝；
- `alert_id` 由元数据与 output 内容哈希派生，可复算；同输入同 ID。
"""
from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass
from pathlib import Path

from engine.connectors.base import Connector, ConnectorError
from engine.providers.base import ProviderError
from engine.providers.falco import FalcoFileProvider

log = logging.getLogger("edge-secai.connectors")

FALCO_SCHEMA_VERSION = "1.0"
MAX_RULE_CHARS = 256
MAX_TIME_CHARS = 64
MAX_HOST_CHARS = 256
MAX_SOURCE_CHARS = 64
MAX_UUID_CHARS = 128
MAX_TAGS = 64
MAX_TAG_CHARS = 64
MAX_OUTPUT_CHARS = 4000
MAX_FIELDS = 256
MAX_FIELD_KEY_CHARS = 128
MAX_META_CHARS = 128

# Falco priority → 平台级别（只做固定映射，不重新判断告警是否成立）。
PRIORITY_SEVERITY = {
    "emergency": "high",
    "alert": "high",
    "critical": "high",
    "error": "high",
    "warning": "medium",
    "notice": "low",
    "informational": "low",
    "debug": "low",
}
_REQUIRED = ("rule", "priority", "time")
_ALLOWED = frozenset((
    "uuid", "output", "priority", "rule", "time", "output_fields",
    "source", "tags", "hostname",
))


def _text(value: object, field: str, where: str, *, limit: int,
          required: bool = False) -> str:
    if not isinstance(value, str):
        raise ConnectorError(f"{where}：字段 {field} 必须是字符串")
    if required and not value.strip():
        raise ConnectorError(f"{where}：字段 {field} 必须是非空字符串")
    if len(value) > limit:
        raise ConnectorError(f"{where}：字段 {field} 超过 {limit} 字符")
    return value.strip()


def _tags(value: object, where: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ConnectorError(f"{where}：字段 tags 必须是数组")
    if len(value) > MAX_TAGS:
        raise ConnectorError(f"{where}：字段 tags 超过 {MAX_TAGS} 项")
    out: set[str] = set()
    for item in value:
        if not isinstance(item, str):
            raise ConnectorError(f"{where}：字段 tags 元素必须是字符串")
        tag = item.strip().lower()
        if not tag or len(tag) > MAX_TAG_CHARS:
            raise ConnectorError(f"{where}：字段 tags 元素非法")
        out.add(tag)
    return tuple(sorted(out))


def _field_str(fields: dict, key: str, where: str) -> str:
    if key not in fields:
        return ""
    value = fields[key]
    if not isinstance(value, str):
        raise ConnectorError(
            f"{where}：字段 output_fields.{key} 必须是字符串")
    if len(value) > MAX_META_CHARS:
        raise ConnectorError(
            f"{where}：字段 output_fields.{key} 超过 {MAX_META_CHARS} 字符")
    text = value.strip()
    if any(ord(ch) < 32 for ch in text):
        raise ConnectorError(
            f"{where}：字段 output_fields.{key} 含控制字符")
    return text


def _alert_id(rule: str, priority: str, time: str, hostname: str,
              source: str, process: str, container: str,
              tags: tuple[str, ...], output_sha256: str) -> str:
    body = json.dumps(
        [rule, priority, time, hostname, source, process, container,
         list(tags), output_sha256],
        ensure_ascii=False, separators=(",", ":"),
    )
    return "falco-" + hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class FalcoAlert:
    """一条离线 Falco 运行时告警（只保留元数据，不保存 output 原文）。"""

    schema_version: str
    alert_id: str
    rule: str
    priority: str
    severity: str
    time: str
    hostname: str = ""
    source: str = ""
    process: str = ""
    container: str = ""
    tags: tuple[str, ...] = ()
    output_sha256: str = ""

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "alert_id": self.alert_id,
            "rule": self.rule,
            "priority": self.priority,
            "severity": self.severity,
            "time": self.time,
            "hostname": self.hostname,
            "source": self.source,
            "process": self.process,
            "container": self.container,
            "tags": list(self.tags),
            "output_sha256": self.output_sha256,
        }

    @classmethod
    def from_falco(cls, data: dict, *, where: str = "record") -> "FalcoAlert":
        """解析 Falco JSON 对象；结构非法失败关闭，错误不回显原文。"""
        if not isinstance(data, dict):
            raise ConnectorError(f"{where}：记录必须是对象")
        unknown = sorted(set(data) - _ALLOWED)
        if unknown:
            raise ConnectorError(
                f"{where}：未知字段 {', '.join(unknown)}")
        missing = [key for key in _REQUIRED if key not in data]
        if missing:
            raise ConnectorError(
                f"{where}：缺少字段 {', '.join(missing)}")
        rule = _text(data["rule"], "rule", where,
                     limit=MAX_RULE_CHARS, required=True)
        raw_priority = _text(data["priority"], "priority", where,
                             limit=32, required=True).lower()
        if raw_priority not in PRIORITY_SEVERITY:
            raise ConnectorError(f"{where}：字段 priority 取值不支持")
        time_value = _text(data["time"], "time", where,
                           limit=MAX_TIME_CHARS, required=True)
        if "uuid" in data and data["uuid"] is not None:
            _text(data["uuid"], "uuid", where, limit=MAX_UUID_CHARS)
        output_sha256 = ""
        if "output" in data and data["output"] is not None:
            output = data["output"]
            if not isinstance(output, str):
                raise ConnectorError(f"{where}：字段 output 必须是字符串")
            if len(output) > MAX_OUTPUT_CHARS:
                raise ConnectorError(
                    f"{where}：字段 output 超过 {MAX_OUTPUT_CHARS} 字符")
            output_sha256 = hashlib.sha256(
                output.encode("utf-8", "replace")).hexdigest()
        source = ""
        if "source" in data and data["source"] is not None:
            source = _text(data["source"], "source", where,
                           limit=MAX_SOURCE_CHARS).lower()
        hostname = ""
        if "hostname" in data and data["hostname"] is not None:
            hostname = _text(data["hostname"], "hostname", where,
                             limit=MAX_HOST_CHARS)
        process = ""
        container = ""
        fields = data.get("output_fields")
        if fields is not None:
            if not isinstance(fields, dict):
                raise ConnectorError(
                    f"{where}：字段 output_fields 必须是对象")
            if len(fields) > MAX_FIELDS:
                raise ConnectorError(
                    f"{where}：字段 output_fields 超过 {MAX_FIELDS} 项")
            for key in fields:
                if not isinstance(key, str) or len(key) > MAX_FIELD_KEY_CHARS:
                    raise ConnectorError(
                        f"{where}：字段 output_fields 键非法")
            process = _field_str(fields, "proc.name", where)
            container = _field_str(fields, "container.name", where)
            if not hostname:
                hostname = _field_str(fields, "hostname", where)
        tags = _tags(data.get("tags"), where)
        severity = PRIORITY_SEVERITY[raw_priority]
        alert_id = _alert_id(
            rule, raw_priority, time_value, hostname, source, process,
            container, tags, output_sha256)
        return cls(
            schema_version=FALCO_SCHEMA_VERSION,
            alert_id=alert_id,
            rule=rule,
            priority=raw_priority,
            severity=severity,
            time=time_value,
            hostname=hostname,
            source=source,
            process=process,
            container=container,
            tags=tags,
            output_sha256=output_sha256,
        )


class FalcoConnector(Connector):
    """复用 FalcoFileProvider 读行，逐行解析并校验 Falco 告警。"""

    name = "falco"

    def __init__(self, path: str | Path | None = None, *,
                 max_records: int = 1000) -> None:
        if max_records <= 0:
            raise ValueError("max_records 必须为正")
        self.max_records = max_records
        provider = FalcoFileProvider(path, max_lines=max_records)
        super().__init__(provider, capability_id="runtime.falco")

    def records(self) -> list[FalcoAlert]:
        try:
            lines = self.provider.read()
        except ProviderError as exc:
            raise ConnectorError(str(exc)) from exc
        out: list[FalcoAlert] = []
        for index, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            if len(out) >= self.max_records:
                break
            try:
                data = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ConnectorError(
                    f"line {index}：不是合法 JSON（{exc.msg}）") from None
            try:
                out.append(FalcoAlert.from_falco(
                    data, where=f"line {index}"))
            except ConnectorError as exc:
                log.warning("Falco 告警记录校验失败：%s", exc)
                raise
        return out


__all__ = [
    "FALCO_SCHEMA_VERSION",
    "FalcoAlert",
    "FalcoConnector",
    "PRIORITY_SEVERITY",
]
