"""契约序列化：tuple 转 list（JSON 友好），反序列化按类型注解还原。

只依赖标准库。所有异常统一为 ValueError（缺字段、类型不对、版本不匹配、
未知字段），让调用方只需要处理一种错误。版本号不匹配直接拒绝。
"""
from __future__ import annotations

from dataclasses import MISSING, fields, is_dataclass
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


def _restore(value, hint):
    """按类型注解还原：tuple 还原成 tuple，嵌套 dataclass 递归构造。"""
    if get_origin(hint) is tuple:
        if not isinstance(value, (list, tuple)):
            raise ValueError(f"期望 list/tuple，得到 {type(value).__name__}")
        args = get_args(hint)
        item_type = args[0] if args else None
        if item_type is not None and is_dataclass(item_type):
            return tuple(_restore(item, item_type) for item in value)
        return tuple(value)
    if is_dataclass(hint) and isinstance(value, dict):
        return _build(hint, value)
    return value


def _build(cls, data: dict):
    if not isinstance(data, dict):
        raise ValueError(f"{cls.__name__} 需要 dict 输入，得到 {type(data).__name__}")
    field_map = {field.name: field for field in fields(cls)}
    if "schema_version" not in field_map:
        raise ValueError(f"{cls.__name__} 不是带版本号的契约结构")
    version = data.get("schema_version")
    if version != SCHEMA_VERSION:
        raise ValueError(f"契约版本不匹配：{version}，期望 {SCHEMA_VERSION}")

    hints = get_type_hints(cls)
    unknown = set(data) - set(field_map)
    if unknown:
        raise ValueError(f"{cls.__name__} 存在未知字段：{sorted(unknown)}")
    missing = [
        field.name
        for field in fields(cls)
        if field.name not in data
        and field.default is MISSING
        and field.default_factory is MISSING
    ]
    if missing:
        raise ValueError(f"{cls.__name__} 缺少必填字段：{sorted(missing)}")
    kwargs = {}
    for name, field in field_map.items():
        if name not in data:
            continue
        try:
            kwargs[name] = _restore(data[name], hints.get(name))
        except ValueError as exc:
            raise ValueError(f"{cls.__name__}.{name}: {exc}") from None
    try:
        return cls(**kwargs)
    except TypeError as exc:
        raise ValueError(f"{cls.__name__} 字段与定义不符：{exc}") from None


def from_dict(cls, data: dict):
    """dict → 契约实例；缺字段/类型不对/未知字段/版本不匹配都抛 ValueError。"""
    return _build(cls, data)
