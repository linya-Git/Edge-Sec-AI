"""授权范围契约：把"书面授权"转成结构化、可校验的作用域，不是一句话文本。

红线映射：
- side_effects 只能是 read-only/active；write 不允许出现在授权范围里——
  write 能力本身已经被 Capability 和 PolicyGate 各自独立拒绝，授权范围不该有
  机会覆盖它；
- 不支持通配资产：asset_ids 必须显式列出，防止"走了流程就默认全授权"；
- 有效期必须同时给起止时间，过期或未生效的范围不覆盖任何请求。
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

ALLOWED_SCOPE_EFFECTS = ("read-only", "active")


class ScopeError(ValueError):
    """授权范围定义不合法。"""


def _parse(ts: str) -> datetime:
    text = (ts or "").strip()
    if not text:
        raise ScopeError("时间不能为空")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ScopeError(f"非法时间格式：{ts!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _normalize(at: datetime) -> datetime:
    return at if at.tzinfo is not None else at.replace(tzinfo=timezone.utc)


@dataclass(frozen=True)
class AuthorizationScope:
    scope_id: str
    asset_ids: tuple[str, ...]
    side_effects: tuple[str, ...]
    granted_by: str
    valid_from: str
    valid_until: str
    note: str = ""

    def __post_init__(self) -> None:
        if not self.scope_id:
            raise ScopeError("scope_id 不能为空")
        if not isinstance(self.asset_ids, tuple) or not self.asset_ids:
            raise ScopeError("授权范围必须显式列出至少一个资产（tuple），不支持通配")
        if any(not a for a in self.asset_ids):
            raise ScopeError("asset_ids 不能包含空值")
        if not isinstance(self.side_effects, tuple) or not self.side_effects:
            raise ScopeError("授权范围必须显式列出允许的能力类型（tuple）")
        for effect in self.side_effects:
            if effect not in ALLOWED_SCOPE_EFFECTS:
                raise ScopeError(
                    f"授权范围不能包含 {effect!r}：只允许 {ALLOWED_SCOPE_EFFECTS}"
                )
        if not self.granted_by:
            raise ScopeError("授权范围必须记录授权人/授权方")
        start = _parse(self.valid_from)
        end = _parse(self.valid_until)
        if end <= start:
            raise ScopeError("valid_until 必须晚于 valid_from")

    def covers(self, *, asset_id: str, side_effect: str, at: datetime) -> bool:
        if asset_id not in self.asset_ids:
            return False
        if side_effect not in self.side_effects:
            return False
        start = _parse(self.valid_from)
        end = _parse(self.valid_until)
        moment = _normalize(at)
        return start <= moment <= end


__all__ = ["ALLOWED_SCOPE_EFFECTS", "AuthorizationScope", "ScopeError"]
