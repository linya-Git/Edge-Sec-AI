"""身份/账号快照连接器：把离线导出快照归一成已校验 IdentitySnapshot。

口径：
- 只读、离线；数据来自外部导出，不连 IdP、不查目录服务、不修改账号；
- 失败关闭：未知字段、缺字段、类型不对、取值越界、超长、重复账号一律拒绝，
  错误只带行号/字段名；
- `identity_key` 由 domain 内容派生，可复算；账号列表按 name 排序。
"""
from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass
from pathlib import Path

from engine.connectors.base import Connector, ConnectorError
from engine.providers.base import ProviderError
from engine.providers.identity import IdentitySnapshotProvider

log = logging.getLogger("edge-secai.connectors")

IDENTITY_SCHEMA_VERSION = "1.0"
MAX_TEXT_CHARS = 128
MAX_DOMAIN_CHARS = 256
MAX_USERS = 1024
USER_ROLES = ("admin", "user", "guest")

_REQUIRED = ("schema_version", "source", "observed_at", "domain")
_OPTIONAL = ("identity_key", "idp", "users", "policy")
_ALLOWED = frozenset(_REQUIRED + _OPTIONAL)
_USER_REQUIRED = ("name", "role", "enabled", "mfa")
_USER_ALLOWED = frozenset(_USER_REQUIRED + ("password_age_days", "last_login_days"))
_POLICY_ALLOWED = frozenset((
    "min_password_length", "lockout_threshold", "mfa_required",
    "password_max_age_days",
))


def _text(value: object, key: str, where: str, *, limit: int = MAX_TEXT_CHARS,
          required: bool = False) -> str:
    if not isinstance(value, str):
        raise ConnectorError(f"{where}：字段 {key} 必须是字符串")
    if required and not value.strip():
        raise ConnectorError(f"{where}：字段 {key} 必须是非空字符串")
    if len(value) > limit:
        raise ConnectorError(f"{where}：字段 {key} 超过 {limit} 字符")
    return value.strip()


def _int(value: object, key: str, where: str, *, upper: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConnectorError(f"{where}：字段 {key} 必须是整数")
    if not 0 <= value <= upper:
        raise ConnectorError(f"{where}：字段 {key} 超出取值范围")
    return value


@dataclass(frozen=True)
class IdentityUser:
    name: str
    role: str
    enabled: bool
    mfa: bool
    password_age_days: int | None = None
    last_login_days: int | None = None

    def to_dict(self) -> dict:
        data = {
            "name": self.name,
            "role": self.role,
            "enabled": self.enabled,
            "mfa": self.mfa,
        }
        if self.password_age_days is not None:
            data["password_age_days"] = self.password_age_days
        if self.last_login_days is not None:
            data["last_login_days"] = self.last_login_days
        return data


@dataclass(frozen=True)
class IdentityPolicy:
    min_password_length: int = 0
    lockout_threshold: int = 0
    mfa_required: bool = False
    password_max_age_days: int = 0

    def to_dict(self) -> dict:
        return {
            "min_password_length": self.min_password_length,
            "lockout_threshold": self.lockout_threshold,
            "mfa_required": self.mfa_required,
            "password_max_age_days": self.password_max_age_days,
        }


def _user(item: object, where: str) -> IdentityUser:
    if not isinstance(item, dict):
        raise ConnectorError(f"{where}：字段 users 只能包含对象")
    unknown = sorted(set(item) - _USER_ALLOWED)
    if unknown:
        raise ConnectorError(
            f"{where}：字段 users 含未知字段 {', '.join(unknown)}")
    missing = [key for key in _USER_REQUIRED if key not in item]
    if missing:
        raise ConnectorError(
            f"{where}：字段 users 缺少字段 {', '.join(missing)}")
    name = _text(item["name"], "users.name", where, required=True)
    role = _text(item["role"], "users.role", where, required=True).lower()
    if role not in USER_ROLES:
        raise ConnectorError(f"{where}：字段 users.role 取值不支持")
    enabled = item["enabled"]
    if not isinstance(enabled, bool):
        raise ConnectorError(f"{where}：字段 users.enabled 必须是布尔值")
    mfa = item["mfa"]
    if not isinstance(mfa, bool):
        raise ConnectorError(f"{where}：字段 users.mfa 必须是布尔值")
    age = None
    if "password_age_days" in item:
        age = _int(item["password_age_days"], "users.password_age_days", where,
                   upper=3650)
    last_login = None
    if "last_login_days" in item:
        last_login = _int(item["last_login_days"], "users.last_login_days", where,
                          upper=3650)
    return IdentityUser(
        name=name, role=role, enabled=enabled, mfa=mfa,
        password_age_days=age, last_login_days=last_login,
    )


def _users(value: object, where: str) -> tuple[IdentityUser, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ConnectorError(f"{where}：字段 users 必须是数组")
    if len(value) > MAX_USERS:
        raise ConnectorError(f"{where}：字段 users 超过 {MAX_USERS} 项")
    users = [_user(item, where) for item in value]
    names = [user.name for user in users]
    if len(set(names)) != len(names):
        raise ConnectorError(f"{where}：字段 users 含重复账号")
    return tuple(sorted(users, key=lambda user: user.name))


def _policy(value: object, where: str) -> IdentityPolicy:
    if value is None:
        return IdentityPolicy()
    if not isinstance(value, dict):
        raise ConnectorError(f"{where}：字段 policy 必须是对象")
    unknown = sorted(set(value) - _POLICY_ALLOWED)
    if unknown:
        raise ConnectorError(
            f"{where}：字段 policy 含未知字段 {', '.join(unknown)}")
    min_len = _int(value.get("min_password_length", 0),
                   "policy.min_password_length", where, upper=128)
    lockout = _int(value.get("lockout_threshold", 0),
                   "policy.lockout_threshold", where, upper=100)
    max_age = _int(value.get("password_max_age_days", 0),
                   "policy.password_max_age_days", where, upper=3650)
    mfa_required = value.get("mfa_required", False)
    if not isinstance(mfa_required, bool):
        raise ConnectorError(f"{where}：字段 policy.mfa_required 必须是布尔值")
    return IdentityPolicy(
        min_password_length=min_len,
        lockout_threshold=lockout,
        mfa_required=mfa_required,
        password_max_age_days=max_age,
    )


def _identity_key(domain: str) -> str:
    body = json.dumps([domain], ensure_ascii=False, separators=(",", ":"))
    return "idn-" + hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class IdentitySnapshot:
    """一个身份域/租户的离线快照（不是实时目录查询或主动枚举结果）。"""

    schema_version: str
    identity_key: str
    source: str
    observed_at: str
    domain: str
    idp: str = ""
    users: tuple[IdentityUser, ...] = ()
    policy: IdentityPolicy = IdentityPolicy()

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "identity_key": self.identity_key,
            "source": self.source,
            "observed_at": self.observed_at,
            "domain": self.domain,
            "idp": self.idp,
            "users": [user.to_dict() for user in self.users],
            "policy": self.policy.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict, *, where: str = "record") -> "IdentitySnapshot":
        if not isinstance(data, dict):
            raise ConnectorError(f"{where}：记录必须是对象")
        unknown = sorted(set(data) - _ALLOWED)
        if unknown:
            raise ConnectorError(f"{where}：未知字段 {', '.join(unknown)}")
        missing = [key for key in _REQUIRED if key not in data]
        if missing:
            raise ConnectorError(f"{where}：缺少字段 {', '.join(missing)}")
        if data["schema_version"] != IDENTITY_SCHEMA_VERSION:
            raise ConnectorError(
                f"{where}：不支持的 schema_version {data['schema_version']!r}")
        source = _text(data["source"], "source", where, required=True)
        observed_at = _text(data["observed_at"], "observed_at", where, required=True)
        domain = _text(data["domain"], "domain", where,
                       limit=MAX_DOMAIN_CHARS, required=True)
        idp = _text(data.get("idp", ""), "idp", where)
        users = _users(data.get("users"), where)
        policy = _policy(data.get("policy"), where)
        identity_key = _identity_key(domain)
        if "identity_key" in data:
            given = data["identity_key"]
            if not isinstance(given, str):
                raise ConnectorError(f"{where}：字段 identity_key 必须是字符串")
            if given != identity_key:
                raise ConnectorError(f"{where}：identity_key 与内容不一致")
        return cls(
            schema_version=IDENTITY_SCHEMA_VERSION,
            identity_key=identity_key,
            source=source,
            observed_at=observed_at,
            domain=domain,
            idp=idp,
            users=users,
            policy=policy,
        )


class IdentitySnapshotConnector(Connector):
    """复用 IdentitySnapshotProvider 读行，逐行解析并校验身份/账号快照。"""

    name = "identity"

    def __init__(self, path: str | Path | None = None, *,
                 max_records: int = 100) -> None:
        if max_records <= 0:
            raise ValueError("max_records 必须为正")
        self.max_records = max_records
        provider = IdentitySnapshotProvider(path, max_lines=max_records)
        super().__init__(provider, capability_id="identity.snapshot")

    def records(self) -> list[IdentitySnapshot]:
        try:
            lines = self.provider.read()
        except ProviderError as exc:
            raise ConnectorError(str(exc)) from exc
        out: list[IdentitySnapshot] = []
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
                out.append(IdentitySnapshot.from_dict(data, where=f"line {index}"))
            except ConnectorError as exc:
                log.warning("身份/账号快照记录校验失败：%s", exc)
                raise
        return out


__all__ = [
    "IDENTITY_SCHEMA_VERSION",
    "IdentityPolicy",
    "IdentitySnapshot",
    "IdentitySnapshotConnector",
    "IdentityUser",
]
