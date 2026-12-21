"""OSV 离线通告导入：把 OSV JSON（单对象/数组/JSONL）归一成内部 Advisory。

口径：
- 只读、离线；OSV 条目来自外部导出，不联网拉取、不调用 API；
- 生态只映射已支持的 `PyPI`/`npm`/`Go`/`crates.io`；其他生态跳过并计数，不猜测；
- 区间只接受可数值比较的 `ECOSYSTEM`/`SEMVER` 事件（`introduced`/`fixed`/
  `last_affected`/`limit`），无法转成数字比较器的区间或版本跳过并计数；
- 严重度优先 `database_specific.severity`，否则按 CVSS v3 向量基础分或数字分
  映射；都无法解析时跳过并计数，不默认成某一级别；
- 结构错误（非对象、缺 `id`、`affected` 不是数组、字段类型不对）失败关闭，
  错误只带位置/字段名，不回显原文；
- 一条 OSV 通告展开出多条记录（多区间/多组件）时，内部通告 ID 用
  `<原 id>#<序号>` 区分，证据仍可追溯原通告 ID；
- 转换产物仍走现有 `match_advisories`：只做版本区间匹配，命中为 UNCONFIRMED 候选。
"""
from __future__ import annotations

import json
import math
import re
from pathlib import Path

from engine.connectors.advisories import (
    ADVISORY_SCHEMA_VERSION,
    MAX_RECORDS,
    MAX_SUMMARY_CHARS,
    Advisory,
)
from engine.connectors.base import Connector, ConnectorError

OSV_SCHEMA_HINT = "OSV"
SOURCE = "osv"
MAX_OSV_ID_CHARS = 110
MAX_EXPANDED_RECORDS = 64
_MAX_NAME_CHARS = 214
_MAX_TIME_CHARS = 64

_ECOSYSTEM_MAP = {
    "pypi": "pypi",
    "npm": "npm",
    "go": "golang",
    "crates.io": "cargo",
}
_SEVERITY_WORDS = {
    "low": "low",
    "moderate": "medium",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}
_BOUND_RE = re.compile(r"^\d+(?:\.\d+){0,5}$")
_NUM_SCORE_RE = re.compile(r"^\d+(?:\.\d+)?$")

# CVSS v3.x 基础分系数（公开规范）
_CVSS_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_CVSS_AC = {"L": 0.77, "H": 0.44}
_CVSS_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_CVSS_UI = {"N": 0.85, "R": 0.62}
_CVSS_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(value: float) -> float:
    scaled = round(value * 100000)
    if scaled % 10000 == 0:
        return scaled / 100000
    return (math.floor(scaled / 10000) + 1) / 10.0


def cvss_v3_base_score(vector: str) -> float | None:
    """按 CVSS v3.x 公开公式计算基础分；向量不完整/不合法返回 None。"""
    parts = vector.strip().split("/")
    if not parts or not parts[0].startswith("CVSS:3."):
        return None
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        if ":" not in part:
            return None
        key, value = part.split(":", 1)
        if key in metrics:
            return None
        metrics[key] = value
    try:
        av = _CVSS_AV[metrics["AV"]]
        ac = _CVSS_AC[metrics["AC"]]
        ui = _CVSS_UI[metrics["UI"]]
        scope = metrics["S"]
        if scope not in ("U", "C"):
            return None
        pr = (_CVSS_PR_UNCHANGED if scope == "U" else _CVSS_PR_CHANGED)[
            metrics["PR"]]
        c = _CVSS_CIA[metrics["C"]]
        i = _CVSS_CIA[metrics["I"]]
        a = _CVSS_CIA[metrics["A"]]
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    if scope == "U":
        return _roundup(min(impact + exploitability, 10.0))
    return _roundup(min(1.08 * (impact + exploitability), 10.0))


def _score_to_severity(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def osv_severity(raw: dict) -> str | None:
    """OSV 条目严重度归一；无法可靠解析返回 None（由调用方跳过，不猜测）。"""
    database_specific = raw.get("database_specific")
    if isinstance(database_specific, dict):
        word = database_specific.get("severity")
        if isinstance(word, str):
            mapped = _SEVERITY_WORDS.get(word.strip().lower())
            if mapped:
                return mapped
    items = raw.get("severity")
    if isinstance(items, list):
        for item in items:
            if not isinstance(item, dict):
                continue
            score = item.get("score")
            if not isinstance(score, str):
                continue
            text = score.strip()
            if _NUM_SCORE_RE.match(text):
                value = float(text)
                if 0.0 <= value <= 10.0:
                    return _score_to_severity(value)
                continue
            value = cvss_v3_base_score(text)
            if value is not None:
                return _score_to_severity(value)
    return None


def _osv_bound(value, where: str, field: str) -> str | None:
    if not isinstance(value, str):
        raise ConnectorError(f"{where}：字段 {field} 必须是字符串")
    text = value.strip()
    if text == "0":
        return "0.0.0"
    if len(text) > 64:
        raise ConnectorError(f"{where}：字段 {field} 过长")
    if _BOUND_RE.match(text):
        return text
    return None


def _range_intervals(events, where: str) -> list[tuple[str, str]] | None:
    """把一条 range 的 events 转成 (affected 表达式, fixed_version) 列表。

    返回 None 表示该 range 含无法数值比较的边界（整体跳过，不猜测）。
    """
    if not isinstance(events, list):
        raise ConnectorError(f"{where}：字段 ranges.events 必须是数组")
    parsed: list[tuple[str, str]] = []
    for event in events:
        if not isinstance(event, dict):
            raise ConnectorError(f"{where}：字段 ranges.events 元素必须是对象")
        keys = [key for key in
                ("introduced", "fixed", "last_affected", "limit")
                if key in event]
        if len(keys) != 1:
            raise ConnectorError(f"{where}：字段 ranges.events 事件格式不支持")
        key = keys[0]
        bound = _osv_bound(event[key], where, f"ranges.events.{key}")
        if bound is None:
            return None
        parsed.append((key, bound))
    intervals: list[tuple[str, str]] = []
    introduced: str | None = None
    for key, bound in parsed:
        if key == "introduced":
            if introduced is not None:
                raise ConnectorError(
                    f"{where}：字段 ranges.events 缺少区间结束事件")
            introduced = bound
            continue
        if introduced is None:
            raise ConnectorError(
                f"{where}：字段 ranges.events 缺少 introduced")
        if key == "fixed":
            intervals.append((f">={introduced},<{bound}", bound))
        elif key == "limit":
            intervals.append((f">={introduced},<{bound}", ""))
        else:  # last_affected
            intervals.append((f">={introduced},<={bound}", ""))
        introduced = None
    if introduced is not None:
        intervals.append((f">={introduced}", ""))
    return intervals


def _normalize_package(name: str, ecosystem: str) -> str:
    lowered = name.strip().lower()
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", lowered)
    return lowered


def _convert_entry(raw: dict, where: str
                   ) -> tuple[tuple[Advisory, ...], str]:
    """单条 OSV 条目 → (Advisory 列表, 跳过原因)；跳过原因为空表示成功。"""
    if not isinstance(raw, dict):
        raise ConnectorError(f"{where}：通告必须是对象")
    osv_id = raw.get("id")
    if not isinstance(osv_id, str) or not osv_id.strip():
        raise ConnectorError(f"{where}：字段 id 缺失或非法")
    osv_id = osv_id.strip()
    if len(osv_id) > MAX_OSV_ID_CHARS:
        raise ConnectorError(f"{where}：字段 id 过长")
    affected = raw.get("affected")
    if not isinstance(affected, list):
        raise ConnectorError(f"{where}：字段 affected 必须是数组")
    observed_at = raw.get("modified")
    if not isinstance(observed_at, str) or not observed_at.strip():
        observed_at = raw.get("published")
    if not isinstance(observed_at, str) or not observed_at.strip():
        raise ConnectorError(f"{where}：字段 modified/published 缺失或非法")
    observed_at = observed_at.strip()
    if len(observed_at) > _MAX_TIME_CHARS:
        raise ConnectorError(f"{where}：字段 modified/published 过长")
    summary = raw.get("summary", "")
    if summary is None:
        summary = ""
    if not isinstance(summary, str):
        raise ConnectorError(f"{where}：字段 summary 必须是字符串")
    summary = " ".join(summary.split())[:MAX_SUMMARY_CHARS]
    severity = osv_severity(raw)
    if severity is None:
        return (), "unsupported_severity"

    drafts: list[tuple[str, str, str, str]] = []
    saw_unsupported_ecosystem = False
    saw_unsupported_range = False
    for index, item in enumerate(affected):
        if not isinstance(item, dict):
            raise ConnectorError(f"{where}：字段 affected 元素必须是对象")
        package = item.get("package")
        if not isinstance(package, dict):
            raise ConnectorError(f"{where}：字段 affected.package 必须是对象")
        raw_eco = package.get("ecosystem")
        raw_name = package.get("name")
        if not isinstance(raw_eco, str) or not raw_eco.strip():
            raise ConnectorError(
                f"{where}：字段 affected.package.ecosystem 必须是字符串")
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise ConnectorError(
                f"{where}：字段 affected.package.name 必须是字符串")
        ecosystem = _ECOSYSTEM_MAP.get(raw_eco.strip().lower())
        if ecosystem is None:
            saw_unsupported_ecosystem = True
            continue
        name = _normalize_package(raw_name, ecosystem)
        if not name or len(name) > _MAX_NAME_CHARS:
            raise ConnectorError(
                f"{where}：字段 affected.package.name 依赖名非法")
        entry_drafts: list[tuple[str, str]] = []
        ranges = item.get("ranges")
        if ranges is not None:
            if not isinstance(ranges, list):
                raise ConnectorError(f"{where}：字段 affected.ranges 必须是数组")
            for rng in ranges:
                if not isinstance(rng, dict):
                    raise ConnectorError(
                        f"{where}：字段 affected.ranges 元素必须是对象")
                rng_type = rng.get("type")
                if rng_type not in ("ECOSYSTEM", "SEMVER"):
                    saw_unsupported_range = True
                    continue
                intervals = _range_intervals(rng.get("events"), where)
                if intervals is None:
                    saw_unsupported_range = True
                    continue
                entry_drafts.extend(intervals)
        if not entry_drafts:
            versions = item.get("versions")
            if isinstance(versions, list) and versions:
                if len(versions) > MAX_EXPANDED_RECORDS:
                    saw_unsupported_range = True
                else:
                    exact: list[tuple[str, str]] = []
                    usable = True
                    for version in versions:
                        if not isinstance(version, str):
                            raise ConnectorError(
                                f"{where}：字段 affected.versions 元素必须是字符串")
                        bound = _osv_bound(
                            version, where, "affected.versions")
                        if bound is None:
                            usable = False
                            break
                        exact.append((f"=={bound}", ""))
                    if usable:
                        entry_drafts.extend(exact)
                    else:
                        saw_unsupported_range = True
            elif versions is not None and not isinstance(versions, list):
                raise ConnectorError(
                    f"{where}：字段 affected.versions 必须是数组")
        if not entry_drafts:
            saw_unsupported_range = True
            continue
        for affected_text, fixed_version in entry_drafts:
            drafts.append((ecosystem, name, affected_text, fixed_version))
    if not drafts:
        if saw_unsupported_ecosystem and not saw_unsupported_range:
            return (), "unsupported_ecosystem"
        return (), "unsupported_range"
    if len(drafts) > MAX_EXPANDED_RECORDS:
        return (), "too_many_ranges"

    advisories: list[Advisory] = []
    for seq, (ecosystem, name, affected_text, fixed_version) in enumerate(
            drafts, 1):
        advisory_id = osv_id if len(drafts) == 1 else f"{osv_id}#{seq}"
        advisories.append(Advisory(
            schema_version=ADVISORY_SCHEMA_VERSION,
            source=SOURCE,
            observed_at=observed_at,
            advisory_id=advisory_id,
            ecosystem=ecosystem,
            package=name,
            affected=affected_text,
            severity=severity,
            fixed_version=fixed_version,
            summary=summary,
        ))
    return tuple(advisories), ""


def osv_entry_to_advisories(raw: dict, *, where: str = "record"
                            ) -> tuple[Advisory, ...]:
    """单条 OSV 条目 → 内部 Advisory（可能多条；不支持的条目返回空元组）。"""
    advisories, _ = _convert_entry(raw, where)
    return advisories


def _parse_entries(text: str) -> list[tuple[str, object]]:
    """解析 OSV 文本：JSON 数组/单对象，或 JSONL；返回 (位置, 原始对象)。"""
    stripped = text.strip()
    if not stripped:
        return []
    try:
        data = json.loads(stripped)
    except json.JSONDecodeError:
        entries: list[tuple[str, object]] = []
        for line_no, line in enumerate(text.splitlines(), 1):
            part = line.strip()
            if not part:
                continue
            try:
                raw = json.loads(part)
            except json.JSONDecodeError:
                raise ConnectorError(
                    f"line {line_no}：不是合法 JSON") from None
            entries.append((f"line {line_no}", raw))
        return entries
    if isinstance(data, list):
        return [(f"entry {index}", raw)
                for index, raw in enumerate(data, 1)]
    return [("entry 1", data)]


class OSVConnector(Connector):
    """读取离线 OSV 通告（JSON 数组/单对象/JSONL，不联网）。"""

    def __init__(self, path: str | Path | None = None, *,
                 max_records: int = MAX_RECORDS) -> None:
        if max_records <= 0:
            raise ValueError("max_records 必须为正")
        self.path = None if path is None else Path(path)
        self.max_records = max_records
        self.skipped: dict[str, int] = {}

    def records(self) -> list[Advisory]:
        if self.path is None:
            raise ConnectorError("未指定离线通告文件")
        try:
            text = self.path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ConnectorError(f"通告快照不可读：{exc}") from None
        advisories: list[Advisory] = []
        skipped: dict[str, int] = {}
        seen: set[tuple[str, str, str]] = set()
        seen_osv_ids: set[str] = set()
        for where, raw in _parse_entries(text):
            if isinstance(raw, dict):
                osv_id = raw.get("id")
                if isinstance(osv_id, str) and osv_id.strip():
                    if osv_id.strip() in seen_osv_ids:
                        raise ConnectorError(f"{where}：通告重复")
                    seen_osv_ids.add(osv_id.strip())
            converted, reason = _convert_entry(raw, where)
            if reason:
                skipped[reason] = skipped.get(reason, 0) + 1
                continue
            for advisory in converted:
                key = (advisory.advisory_id, advisory.ecosystem,
                       advisory.package)
                if key in seen:
                    raise ConnectorError(f"{where}：通告重复")
                seen.add(key)
                advisories.append(advisory)
                if len(advisories) > self.max_records:
                    raise ConnectorError(
                        f"通告条数超过上限 {self.max_records}")
        self.skipped = skipped
        return advisories


__all__ = [
    "OSVConnector",
    "SOURCE",
    "cvss_v3_base_score",
    "osv_entry_to_advisories",
    "osv_severity",
]
