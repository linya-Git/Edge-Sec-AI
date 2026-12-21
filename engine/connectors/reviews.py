"""离线人工评审记录连接器：把评审 JSONL 归一成已校验 ReviewRecord。

口径：
- 只读、离线；记录只含元数据（评审人标识/角色、时间、决定、对象 ID、短备注），
  不保存告警/日志/清单原文，明确拒绝未知字段；
- 失败关闭：缺字段、非法决定、非法控制项/发现 ID、超长、重复记录一律拒绝，
  错误只带行号与字段名；
- 评审记录只做状态登记，不改变检测结论的 `verification_status`，也不触发处置。
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from engine.connectors.base import Connector, ConnectorError

REVIEW_SCHEMA_VERSION = "1.0"
MAX_RECORDS = 5000
MAX_NOTE_CHARS = 256
MAX_TEXT_CHARS = 64
KINDS = ("mapping_review", "finding_review")
MAPPING_DECISIONS = ("approved", "changes_requested", "rejected")
FINDING_DECISIONS = ("confirmed", "false_positive", "needs_info", "accepted_risk")
_CONTROL_RE = re.compile(r"^\d+(?:\.\d+){1,7}$")
_FINDING_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
_TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T ][0-9:.+Z-]{1,24})?$")

_COMMON_REQUIRED = ("schema_version", "kind", "reviewer", "reviewed_at", "decision")
_ALLOWED = frozenset(_COMMON_REQUIRED + (
    "note", "control_id", "finding_id", "standard",
))


def _text(raw: dict, key: str, where: str, *, limit: int = MAX_TEXT_CHARS,
          required: bool = True) -> str:
    value = raw.get(key)
    if not isinstance(value, str):
        raise ConnectorError(f"{where}：字段 {key} 必须是字符串")
    if required and not value.strip():
        raise ConnectorError(f"{where}：字段 {key} 必须是非空字符串")
    if len(value) > limit:
        raise ConnectorError(f"{where}：字段 {key} 超过 {limit} 字符")
    return value.strip()


@dataclass(frozen=True)
class ReviewRecord:
    schema_version: str
    kind: str
    reviewer: str
    reviewed_at: str
    decision: str
    control_id: str = ""
    finding_id: str = ""
    standard: str = ""
    note: str = ""

    @property
    def key(self) -> tuple[str, str]:
        target = self.control_id if self.kind == "mapping_review" else self.finding_id
        return (self.kind, target)

    def to_dict(self) -> dict:
        data = {
            "schema_version": self.schema_version,
            "kind": self.kind,
            "reviewer": self.reviewer,
            "reviewed_at": self.reviewed_at,
            "decision": self.decision,
        }
        if self.kind == "mapping_review":
            data["control_id"] = self.control_id
            if self.standard:
                data["standard"] = self.standard
        else:
            data["finding_id"] = self.finding_id
        if self.note:
            data["note"] = self.note
        return data

    @classmethod
    def from_dict(cls, raw: dict, *, where: str = "record") -> "ReviewRecord":
        if not isinstance(raw, dict):
            raise ConnectorError(f"{where}：记录必须是对象")
        unknown = sorted(set(raw) - _ALLOWED)
        if unknown:
            raise ConnectorError(f"{where}：含未知字段 {', '.join(unknown)}")
        missing = [key for key in _COMMON_REQUIRED if key not in raw]
        if missing:
            raise ConnectorError(f"{where}：缺少字段 {', '.join(missing)}")
        version = _text(raw, "schema_version", where, limit=16)
        if version != REVIEW_SCHEMA_VERSION:
            raise ConnectorError(f"{where}：不支持的 schema_version")
        kind = _text(raw, "kind", where, limit=32)
        if kind not in KINDS:
            raise ConnectorError(f"{where}：字段 kind 取值不支持")
        reviewer = _text(raw, "reviewer", where)
        reviewed_at = _text(raw, "reviewed_at", where, limit=32)
        if not _TIME_RE.match(reviewed_at):
            raise ConnectorError(f"{where}：字段 reviewed_at 时间格式不支持")
        decision = _text(raw, "decision", where, limit=32)
        note = ""
        if "note" in raw:
            note = _text(raw, "note", where, limit=MAX_NOTE_CHARS,
                         required=False)
        if kind == "mapping_review":
            if "finding_id" in raw:
                raise ConnectorError(f"{where}：映射评审不接受字段 finding_id")
            if "control_id" not in raw:
                raise ConnectorError(f"{where}：缺少字段 control_id")
            control_id = _text(raw, "control_id", where, limit=32)
            if not _CONTROL_RE.match(control_id):
                raise ConnectorError(f"{where}：字段 control_id 格式不支持")
            if decision not in MAPPING_DECISIONS:
                raise ConnectorError(f"{where}：字段 decision 取值不支持")
            standard = ""
            if "standard" in raw:
                standard = _text(raw, "standard", where, limit=64,
                                 required=False)
            return cls(
                schema_version=version, kind=kind, reviewer=reviewer,
                reviewed_at=reviewed_at, decision=decision,
                control_id=control_id, standard=standard, note=note,
            )
        if "control_id" in raw or "standard" in raw:
            raise ConnectorError(f"{where}：发现评审不接受 control_id/standard")
        if "finding_id" not in raw:
            raise ConnectorError(f"{where}：缺少字段 finding_id")
        finding_id = _text(raw, "finding_id", where, limit=64)
        if not _FINDING_ID_RE.match(finding_id):
            raise ConnectorError(f"{where}：字段 finding_id 格式不支持")
        if decision not in FINDING_DECISIONS:
            raise ConnectorError(f"{where}：字段 decision 取值不支持")
        return cls(
            schema_version=version, kind=kind, reviewer=reviewer,
            reviewed_at=reviewed_at, decision=decision,
            finding_id=finding_id, note=note,
        )


class ReviewConnector(Connector):
    """读取离线人工评审记录 JSONL（不联网）；每行经 ReviewRecord 校验。"""

    def __init__(self, path: str | Path | None = None, *,
                 max_records: int = MAX_RECORDS) -> None:
        if max_records <= 0:
            raise ValueError("max_records 必须为正")
        self.path = None if path is None else Path(path)
        self.max_records = max_records

    def records(self) -> list[ReviewRecord]:
        if self.path is None:
            raise ConnectorError("未指定评审记录文件")
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise ConnectorError(f"评审记录不可读：{exc}") from None
        records: list[ReviewRecord] = []
        seen: set[tuple[str, str]] = set()
        for line_no, line in enumerate(lines, 1):
            text = line.strip()
            if not text:
                continue
            where = f"line {line_no}"
            try:
                raw = json.loads(text)
            except json.JSONDecodeError:
                raise ConnectorError(f"{where}：不是合法 JSON") from None
            record = ReviewRecord.from_dict(raw, where=where)
            if record.key in seen:
                raise ConnectorError(f"{where}：评审对象重复")
            seen.add(record.key)
            records.append(record)
            if len(records) > self.max_records:
                raise ConnectorError(f"评审记录条数超过上限 {self.max_records}")
        return records


__all__ = [
    "FINDING_DECISIONS",
    "KINDS",
    "MAPPING_DECISIONS",
    "REVIEW_SCHEMA_VERSION",
    "ReviewConnector",
    "ReviewRecord",
]
