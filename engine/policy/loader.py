"""书面授权范围文件加载：把结构化授权记录读进 `AuthorizationRegistry`。

口径：
- 只读本地 JSON 文件，不联网、不执行；格式失败关闭（未知字段/缺字段/类型不对一律拒绝）；
- 授权范围仍走 `AuthorizationScope` 校验：显式列资产、不允许 write、起止时间必填；
- 通配资产（含 `*`）在加载层直接拒绝，防止“走了流程就默认全授权”。
"""
from __future__ import annotations

import json
from pathlib import Path

from engine.policy.registry import AuthorizationRegistry
from engine.policy.scope import AuthorizationScope, ScopeError

AUTH_SCHEMA_VERSION = "1.0"
_REQUIRED_TOP = ("schema_version", "scopes")
_REQUIRED_SCOPE = (
    "scope_id", "asset_ids", "side_effects",
    "granted_by", "valid_from", "valid_until",
)
_OPTIONAL_SCOPE = ("note",)
_ALLOWED_SCOPE = frozenset(_REQUIRED_SCOPE + _OPTIONAL_SCOPE)


class AuthorizationLoadError(ValueError):
    """授权范围文件读取或校验失败。"""


def _str_field(raw: dict, key: str, where: str, *, required: bool = True) -> str:
    value = raw.get(key)
    if value is None and not required:
        return ""
    if not isinstance(value, str) or not value.strip():
        raise AuthorizationLoadError(f"{where}：字段 {key} 必须是非空字符串")
    return value.strip()


def _str_list(raw: dict, key: str, where: str, *,
              no_wildcard: bool = False) -> tuple[str, ...]:
    value = raw.get(key)
    if not isinstance(value, list) or not value:
        raise AuthorizationLoadError(f"{where}：字段 {key} 必须是非空字符串数组")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise AuthorizationLoadError(f"{where}：字段 {key} 只能包含非空字符串")
        item = item.strip()
        if no_wildcard and "*" in item:
            raise AuthorizationLoadError(
                f"{where}：字段 {key} 不支持通配资产：{item!r}")
        out.append(item)
    return tuple(out)


def _build_scope(raw: object, index: int) -> AuthorizationScope:
    where = f"scopes[{index}]"
    if not isinstance(raw, dict):
        raise AuthorizationLoadError(f"{where}：授权范围必须是对象")
    unknown = sorted(set(raw) - _ALLOWED_SCOPE)
    if unknown:
        raise AuthorizationLoadError(f"{where}：未知字段 {', '.join(unknown)}")
    missing = [key for key in _REQUIRED_SCOPE if key not in raw]
    if missing:
        raise AuthorizationLoadError(f"{where}：缺少字段 {', '.join(missing)}")
    try:
        return AuthorizationScope(
            scope_id=_str_field(raw, "scope_id", where),
            asset_ids=_str_list(raw, "asset_ids", where, no_wildcard=True),
            side_effects=_str_list(raw, "side_effects", where),
            granted_by=_str_field(raw, "granted_by", where),
            valid_from=_str_field(raw, "valid_from", where),
            valid_until=_str_field(raw, "valid_until", where),
            note=_str_field(raw, "note", where, required=False),
        )
    except ScopeError as exc:
        raise AuthorizationLoadError(f"{where}：{exc}") from exc


def load_authorizations(path: str | Path) -> AuthorizationRegistry:
    """读取授权范围 JSON 文件并登记到新的注册表；任何问题都显式抛出。"""
    file_path = Path(path)
    try:
        text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise AuthorizationLoadError(f"授权文件读取失败：{exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AuthorizationLoadError(f"授权文件不是合法 JSON：{exc.msg}") from exc
    if not isinstance(data, dict):
        raise AuthorizationLoadError("授权文件顶层必须是 JSON 对象")
    unknown = sorted(set(data) - set(_REQUIRED_TOP))
    if unknown:
        raise AuthorizationLoadError(f"授权文件未知字段：{', '.join(unknown)}")
    if data.get("schema_version") != AUTH_SCHEMA_VERSION:
        raise AuthorizationLoadError(
            f"不支持的 schema_version：{data.get('schema_version')!r}")
    scopes = data.get("scopes")
    if not isinstance(scopes, list):
        raise AuthorizationLoadError("字段 scopes 必须是数组")
    registry = AuthorizationRegistry()
    for index, raw in enumerate(scopes):
        scope = _build_scope(raw, index)
        try:
            registry.register(scope)
        except ValueError as exc:
            raise AuthorizationLoadError(str(exc)) from exc
    return registry


__all__ = [
    "AUTH_SCHEMA_VERSION",
    "AuthorizationLoadError",
    "load_authorizations",
]
