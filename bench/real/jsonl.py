"""评测脚本共用的 NDJSON 读取：一行一个 JSON 对象，空行忽略。

`annotations.jsonl`、复核结果、逐次运行记录都是这个格式；各脚本此前各写一份，
解析口径不一致时会静默吞掉空行或不同编码。这里只做最小读取，不做 schema 校验。
"""
from __future__ import annotations

import json
from pathlib import Path


def load_rows(path: str | Path) -> list[dict]:
    return [
        json.loads(line)
        for line in Path(path).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]