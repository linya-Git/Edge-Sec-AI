"""凭证值掩码：报告落盘与基线指纹共用，避免引号嵌套或截断时漏掩。

Bandit 的凭证消息形如 `Possible hardcoded password: 'pa'ss'`，值里可能含
另一种引号；只按同种引号配对会漏掉后半段。这里先按「同种引号 + 转义」配对，
仍有未闭合引号（例如消息被截断）时，从第一个引号一直掩到行尾。
"""
from __future__ import annotations

import re

_QUOTED = re.compile(r"""(["'])(?:\\.|(?!\1)[^\\\n])*\1""")


def _has_unclosed_quote(line: str) -> bool:
    quote = ""
    escaped = False
    for char in line:
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
    return bool(quote)


def redact_quoted(text: str) -> str:
    """把引号内的值掩码成 `***`；没有闭合引号时掩到行尾。"""
    out = []
    for line in str(text).split("\n"):
        masked = _QUOTED.sub(
            lambda match: f"{match.group(1)}***{match.group(1)}", line
        )
        if _has_unclosed_quote(line):
            position = min(
                (index for index in (masked.find('"'), masked.find("'")) if index >= 0),
                default=-1,
            )
            if position >= 0:
                masked = masked[:position] + '"***"'
        out.append(masked)
    return "\n".join(out)
