"""工具白名单：按场景声明允许调用的工具集合，未列出的一律拒绝。

与 `engine/casework/tools.py` 现有的 `TOOL_NAMES`（显式列出 + 成员校验）是同一种
纪律，这里把它抽成通用原语，供后续新增的工具集合（尤其是带 active/exploitation
副作用的）复用；不强制迁移 casework 现有代码。
"""
from __future__ import annotations

from dataclasses import dataclass


class WhitelistError(ValueError):
    """白名单定义不合法。"""


@dataclass(frozen=True)
class ToolWhitelist:
    name: str
    allowed_tools: tuple[str, ...]

    def __post_init__(self) -> None:
        if not self.name:
            raise WhitelistError("白名单必须有 name")
        if not isinstance(self.allowed_tools, tuple) or not self.allowed_tools:
            raise WhitelistError("白名单不能为空：没有列出的工具一律拒绝")
        if len(set(self.allowed_tools)) != len(self.allowed_tools):
            raise WhitelistError("白名单内工具重复声明")

    def check(self, tool_name: str) -> bool:
        return tool_name in self.allowed_tools


__all__ = ["ToolWhitelist", "WhitelistError"]
