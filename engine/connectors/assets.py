"""资产采集连接器：从本地 JSON / NDJSON 读资产清单，映射成 Asset 契约。

只读本地文件，不联网、不主动探测；字段严格校验，未知字段直接报错，
避免把不认识的字段悄悄丢掉。相同 asset_id 内容一致时去重，冲突则报错。
"""
from __future__ import annotations

import json
from pathlib import Path

from engine.contracts import Asset

ASSET_FIELDS = {
    "asset_id",
    "kind",
    "name",
    "identifiers",
    "criticality",
    "schema_version",
}


def parse_assets(records) -> tuple[Asset, ...]:
    index: dict[str, Asset] = {}
    for raw in records:
        if not isinstance(raw, dict):
            raise ValueError("资产记录必须是 JSON 对象")
        unknown = set(raw) - ASSET_FIELDS
        if unknown:
            raise ValueError(f"资产记录含未知字段：{', '.join(sorted(unknown))}")
        for required in ("asset_id", "kind"):
            if required not in raw:
                raise ValueError(f"资产记录缺少字段：{required}")
        data = dict(raw)
        identifiers = data.get("identifiers", ())
        if isinstance(identifiers, list):
            data["identifiers"] = tuple(identifiers)
        elif not isinstance(identifiers, tuple):
            raise ValueError("Asset.identifiers 必须是字符串数组")
        asset = Asset(**data)
        existing = index.get(asset.asset_id)
        if existing is not None:
            if existing != asset:
                raise ValueError(f"资产 ID 冲突：{asset.asset_id} 对应多个不同对象")
            continue
        index[asset.asset_id] = asset
    return tuple(index.values())


def _records_from_text(text: str, source: str) -> tuple:
    stripped = text.strip()
    if not stripped:
        return ()
    try:
        data = json.loads(stripped)
    except json.JSONDecodeError:
        records = []
        for lineno, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"{source}:{lineno} JSON 解析失败：{exc}") from exc
        return tuple(records)
    if isinstance(data, list):
        return tuple(data)
    if isinstance(data, dict):
        return (data,)
    raise ValueError(f"{source} 根必须是对象或数组")


def load_assets(path) -> tuple[Asset, ...]:
    """读取资产清单文件（JSON 数组或 NDJSON），返回去重后的 Asset 元组。"""
    source = str(path)
    text = Path(path).read_text(encoding="utf-8")
    return parse_assets(_records_from_text(text, source))
