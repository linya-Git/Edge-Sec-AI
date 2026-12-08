"""契约序列化：tuple 转 list（JSON 友好），反序列化按类型注解还原。

只依赖标准库。版本号不匹配直接拒绝；缺必填字段由 dataclass 构造报错。
"""
from __future__ import annotations

from dataclasses import fields, is_dataclass
from typing import get_args, get_origin, get_type_hints

from engine.contracts.schema import SCHEMA_VERSION


def to_dict(contract) -> dict:
    out = {}
    for field in fields(contract):
        value = getattr(contract, field.name)
        if isinstance(value, tuple):
            out[field.name] = [
                to_dict(item) if is_dataclass(item) else item for item in value
            ]
        elif is_dataclass(value):
            out[field.name] = to_dict(value)
        else:
            out[field.name] = value
    return out


def from_dict(cls, data: dict):
    names = {field.name for field in fields(cls)}
    if "schema_version" not in names:
        raise ValueError(f"{cls.__name__} 不是带版本号的契约结构")
    version = data.get("schema_version")
    if version != SCHEMA_VERSION:
        raise ValueError(f"契约版本不匹配：{version}，期望 {SCHEMA_VERSION}")

    hints = get_type_hints(cls)
    kwargs = {}
    for field in fields(cls):
        if field.name not in data:
            continue
        value = data[field.name]
        hint = hints.get(field.name)
        if get_origin(hint) is tuple:
            args = get_args(hint)
            item_type = args[0] if args else None
            if item_type is not None and is_dataclass(item_type):
                value = tuple(from_dict(item_type, item) for item in value)
            else:
                value = tuple(value)
        kwargs[field.name] = value
    return cls(**kwargs)