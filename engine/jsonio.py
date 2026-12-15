"""读取 JSON 对象的共用入口（策略/授权/计划/任务的 CLI 都走这里）。

统一三件事：从文件或 `-`（stdin）读、解析失败给出带路径的错误、根必须是对象。
异常一律 `ValueError`，让 CLI 只需要处理一种错误并映射为退出码 2。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


def read_json_object(path: str) -> dict:
    raw = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON 解析失败（{path}）：{exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"JSON 根必须是对象（{path}）")
    return data