"""授权范围：工具白名单、授权资产、时间窗与是否允许利用类动作。

只有标准库依赖；不做任何扫描或执行，只是把书面授权参数固化成可校验对象。
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from engine.contracts.verdict import validate_timestamp


def _parse_ts(value: str, field: str) -> datetime | None:
    """校验为带时区 ISO-8601 并解析；空串表示不限时间。"""
    validate_timestamp(value, field=field)
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _nonempty_str_tuple(value, field: str) -> tuple[str, ...]:
    if not isinstance(value, tuple) or not all(
        isinstance(item, str) and item for item in value
    ):
        raise ValueError(f"{field} 必须是非空字符串元组")
    return value


@dataclass(frozen=True)
class Authorization:
    """一次授权范围内的资产 / 工具 / 时间窗。

    assets 或 tools 为空表示什么都不授权（默认拒绝），而不是“全部授权”。
    """

    assets: tuple[str, ...]
    tools: tuple[str, ...]
    window_start: str = ""
    window_end: str = ""
    allow_exploit: bool = False

    def __post_init__(self) -> None:
        _nonempty_str_tuple(self.assets, "Authorization.assets")
        _nonempty_str_tuple(self.tools, "Authorization.tools")
        if not isinstance(self.allow_exploit, bool):
            raise ValueError("Authorization.allow_exploit 必须是布尔值")
        start = _parse_ts(self.window_start, "Authorization.window_start")
        end = _parse_ts(self.window_end, "Authorization.window_end")
        if (start is None) != (end is None):
            raise ValueError("时间窗必须同时给出起点与终点，或都留空")
        if start is not None and end is not None and start > end:
            raise ValueError("授权时间窗起点晚于终点")

    def authorizes_tool(self, tool: str) -> bool:
        return tool in self.tools

    def authorizes_asset(self, asset_id: str) -> bool:
        return asset_id in self.assets

    def covers(self, now: datetime) -> bool:
        """now 是否在授权时间窗内；未设时间窗视为不限。"""
        start = _parse_ts(self.window_start, "Authorization.window_start")
        end = _parse_ts(self.window_end, "Authorization.window_end")
        if start is None or end is None:
            return True
        return start <= now <= end
