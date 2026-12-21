"""离线漏洞通告快照连接器：把外部导出的通告 JSONL 归一成已校验 Advisory。

口径：
- 只读、离线；通告来自外部导出，不联网拉取、不调用漏洞库 API；
- 生态支持 `pypi` / `npm` / `golang` / `cargo`；包名统一小写（PyPI 再把
  `_`/`.` 归一为 `-`）；版本匹配只比较数字段，不猜测伪版本/范围语义；
- 失败关闭：未知/缺字段、类型不对、取值越界、超长、重复通告一律拒绝，
  错误只带行号/字段名；
- `affected` 只接受简单比较器组合（逗号分隔，AND 语义），解析失败即拒绝，
  保证后续匹配不猜测版本语义。
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from engine.connectors.base import Connector, ConnectorError

ADVISORY_SCHEMA_VERSION = "1.0"
MAX_TEXT_CHARS = 128
MAX_SUMMARY_CHARS = 512
MAX_RECORDS = 1000
ECOSYSTEMS = ("pypi", "npm", "golang", "cargo")
SEVERITIES = ("low", "medium", "high", "critical")
_VERSION_RE = re.compile(
    r"^(\d+(?:\.\d+){0,5})(?:[-+]?[A-Za-z][A-Za-z0-9.-]*)?$")
_CLAUSE_RE = re.compile(r"^(<=|>=|==|=|<|>)\s*(\d+(?:\.\d+){0,5})$")

_REQUIRED = (
    "schema_version", "source", "observed_at", "advisory_id",
    "ecosystem", "package", "affected", "severity",
)
_OPTIONAL = ("fixed_version", "summary")
_ALLOWED = frozenset(_REQUIRED + _OPTIONAL)


def parse_affected(affected: str) -> tuple[tuple[str, tuple[int, ...]], ...]:
    """解析受影响区间（逗号分隔的 AND 比较器）；非法即抛 ValueError。"""
    clauses: list[tuple[str, tuple[int, ...]]] = []
    for raw in affected.split(","):
        text = raw.strip()
        if not text:
            continue
        match = _CLAUSE_RE.match(text)
        if not match:
            raise ValueError("affected")
        op = "==" if match.group(1) == "=" else match.group(1)
        clauses.append((op, _version_tuple(match.group(2)) or ()))
    if not clauses:
        raise ValueError("affected")
    return tuple(clauses)


def _version_tuple(version: str) -> tuple[int, ...] | None:
    text = version.strip()
    if text[:1] in ("v", "V"):
        text = text[1:]
    match = _VERSION_RE.match(text)
    if not match:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def version_matches(version: str, affected: str) -> bool:
    """版本是否落在受影响区间；无法解析的版本一律返回 False（不猜测）。"""
    current = _version_tuple(version)
    if current is None:
        return False
    try:
        clauses = parse_affected(affected)
    except ValueError:
        return False

    def compare(a: tuple[int, ...], b: tuple[int, ...]) -> int:
        width = max(len(a), len(b))
        left = a + (0,) * (width - len(a))
        right = b + (0,) * (width - len(b))
        return (left > right) - (left < right)

    for op, bound in clauses:
        result = compare(current, bound)
        if op == "==" and result != 0:
            return False
        if op == "<" and result >= 0:
            return False
        if op == "<=" and result > 0:
            return False
        if op == ">" and result <= 0:
            return False
        if op == ">=" and result < 0:
            return False
    return True


def _text(value: object, key: str, where: str, *, limit: int = MAX_TEXT_CHARS,
          required: bool = False) -> str:
    if not isinstance(value, str):
        raise ConnectorError(f"{where}：字段 {key} 必须是字符串")
    if required and not value.strip():
        raise ConnectorError(f"{where}：字段 {key} 必须是非空字符串")
    if len(value) > limit:
        raise ConnectorError(f"{where}：字段 {key} 超过 {limit} 字符")
    return value.strip()


@dataclass(frozen=True)
class Advisory:
    schema_version: str
    source: str
    observed_at: str
    advisory_id: str
    ecosystem: str
    package: str
    affected: str
    severity: str
    fixed_version: str = ""
    summary: str = ""

    def to_dict(self) -> dict:
        data = {
            "schema_version": self.schema_version,
            "source": self.source,
            "observed_at": self.observed_at,
            "advisory_id": self.advisory_id,
            "ecosystem": self.ecosystem,
            "package": self.package,
            "affected": self.affected,
            "severity": self.severity,
        }
        if self.fixed_version:
            data["fixed_version"] = self.fixed_version
        if self.summary:
            data["summary"] = self.summary
        return data

    @classmethod
    def from_dict(cls, data: dict, *, where: str = "record") -> "Advisory":
        if not isinstance(data, dict):
            raise ConnectorError(f"{where}：通告必须是对象")
        unknown = sorted(set(data) - _ALLOWED)
        if unknown:
            raise ConnectorError(
                f"{where}：含未知字段 {', '.join(unknown)}")
        missing = [key for key in _REQUIRED if key not in data]
        if missing:
            raise ConnectorError(
                f"{where}：缺少字段 {', '.join(missing)}")
        version = _text(data["schema_version"], "schema_version", where,
                        required=True)
        if version != ADVISORY_SCHEMA_VERSION:
            raise ConnectorError(f"{where}：不支持的 schema_version")
        source = _text(data["source"], "source", where, required=True)
        observed_at = _text(data["observed_at"], "observed_at", where,
                            required=True)
        advisory_id = _text(data["advisory_id"], "advisory_id", where,
                            required=True)
        ecosystem = _text(data["ecosystem"], "ecosystem", where,
                          required=True).lower()
        if ecosystem not in ECOSYSTEMS:
            raise ConnectorError(f"{where}：字段 ecosystem 取值不支持")
        package = _text(data["package"], "package", where, required=True).lower()
        if ecosystem == "pypi":
            package = re.sub(r"[-_.]+", "-", package)
        affected = _text(data["affected"], "affected", where, required=True)
        try:
            parse_affected(affected)
        except ValueError:
            raise ConnectorError(
                f"{where}：字段 affected 区间表达式不支持") from None
        severity = _text(data["severity"], "severity", where,
                         required=True).lower()
        if severity not in SEVERITIES:
            raise ConnectorError(f"{where}：字段 severity 取值不支持")
        fixed_version = ""
        if "fixed_version" in data:
            fixed_version = _text(
                data["fixed_version"], "fixed_version", where)
            if fixed_version and _version_tuple(fixed_version) is None:
                raise ConnectorError(
                    f"{where}：字段 fixed_version 版本格式不支持")
        summary = ""
        if "summary" in data:
            summary = _text(data["summary"], "summary", where,
                            limit=MAX_SUMMARY_CHARS)
        return cls(
            schema_version=version, source=source, observed_at=observed_at,
            advisory_id=advisory_id, ecosystem=ecosystem, package=package,
            affected=affected, severity=severity,
            fixed_version=fixed_version, summary=summary,
        )


class AdvisoryConnector(Connector):
    """读取离线通告 JSONL（不联网）；每条经 Advisory 校验，空白行跳过。"""

    def __init__(self, path: str | Path | None = None, *,
                 max_records: int = MAX_RECORDS) -> None:
        if max_records <= 0:
            raise ValueError("max_records 必须为正")
        self.path = None if path is None else Path(path)
        self.max_records = max_records

    def records(self) -> list[Advisory]:
        if self.path is None:
            raise ConnectorError("未指定离线通告快照文件")
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise ConnectorError(f"通告快照不可读：{exc}") from None
        advisories: list[Advisory] = []
        seen: set[tuple[str, str, str]] = set()
        for line_no, line in enumerate(lines, 1):
            text = line.strip()
            if not text:
                continue
            where = f"line {line_no}"
            try:
                raw = json.loads(text)
            except json.JSONDecodeError:
                raise ConnectorError(f"{where}：不是合法 JSON") from None
            advisory = Advisory.from_dict(raw, where=where)
            key = (advisory.advisory_id, advisory.ecosystem, advisory.package)
            if key in seen:
                raise ConnectorError(f"{where}：通告重复")
            seen.add(key)
            advisories.append(advisory)
            if len(advisories) > self.max_records:
                raise ConnectorError(
                    f"通告条数超过上限 {self.max_records}")
        return advisories


__all__ = [
    "ADVISORY_SCHEMA_VERSION",
    "Advisory",
    "AdvisoryConnector",
    "ECOSYSTEMS",
    "SEVERITIES",
    "parse_affected",
    "version_matches",
]
