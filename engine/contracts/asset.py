"""资产契约：Finding 与 Evidence 的挂靠对象。"""
from __future__ import annotations

from dataclasses import dataclass

from engine.contracts.schema import SCHEMA_VERSION
from engine.contracts.serde import from_dict, to_dict
from engine.contracts.verdict import (
    validate_criticality,
    validate_schema_version,
)


@dataclass(frozen=True)
class Asset:
    asset_id: str
    kind: str
    name: str = ""
    identifiers: tuple[str, ...] = ()
    criticality: str = "unknown"
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.asset_id:
            raise ValueError("Asset.asset_id 不能为空")
        if not self.kind:
            raise ValueError("Asset.kind 不能为空")
        if not isinstance(self.identifiers, tuple):
            raise ValueError("Asset.identifiers 必须是 tuple")
        if any(not isinstance(item, str) or not item for item in self.identifiers):
            raise ValueError("Asset.identifiers 只能包含非空字符串")
        if self.criticality:
            validate_criticality(self.criticality)
        validate_schema_version(self.schema_version)

    def to_dict(self) -> dict:
        return to_dict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Asset":
        return from_dict(cls, data)