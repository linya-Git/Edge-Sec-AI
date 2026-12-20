"""授权范围注册表：登记、查询、吊销书面授权记录。

只做登记与查询；审批流程本身（谁来签字、走什么合同手续）是客户/合同层面的事，
这里不模拟，只接住已经拍板的授权范围，并在调用时给出"是否覆盖"的判断。
"""
from __future__ import annotations

from datetime import datetime, timezone

from engine.policy.scope import AuthorizationScope


class AuthorizationRegistry:
    def __init__(self) -> None:
        self._scopes: dict[str, AuthorizationScope] = {}
        self._revoked: set[str] = set()

    def register(self, scope: AuthorizationScope) -> None:
        if scope.scope_id in self._scopes:
            raise ValueError(f"授权范围重复登记：{scope.scope_id}")
        self._scopes[scope.scope_id] = scope

    def revoke(self, scope_id: str) -> None:
        if scope_id not in self._scopes:
            raise ValueError(f"未知授权范围：{scope_id}")
        self._revoked.add(scope_id)

    def is_authorized(
        self, *, asset_id: str, side_effect: str, at: datetime | None = None
    ) -> bool:
        moment = at or datetime.now(timezone.utc)
        for scope_id, scope in self._scopes.items():
            if scope_id in self._revoked:
                continue
            if scope.covers(asset_id=asset_id, side_effect=side_effect, at=moment):
                return True
        return False

    def list(self) -> tuple[AuthorizationScope, ...]:
        return tuple(
            scope
            for scope_id, scope in sorted(self._scopes.items())
            if scope_id not in self._revoked
        )

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(sid for sid in self._scopes if sid not in self._revoked))


__all__ = ["AuthorizationRegistry"]
