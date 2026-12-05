"""部署形态：full / lite。

- full：扫描 + 判定 + 修复模板检索（ChromaDB + sentence-transformers）；
- lite：不加载 RAG/向量库，扫描与判定不变，适合边端设备或未装 torch 的环境。

环境变量（后者可单独覆盖前者）：
- `SECAI_PROFILE=full|lite`，默认 `full`；
- `SECAI_RAG=1|0`，默认 lite 关闭、full 开启；
- `SECAI_WEB=1|0`，默认开启；lite 下仍可保留 Web 页面。
"""
from __future__ import annotations

import logging
import os

log = logging.getLogger("secai.profile")

VALID_PROFILES = ("full", "lite")
_FALSE_VALUES = {"0", "false", "off", "no", ""}
_warned: set[str] = set()


def current_profile() -> str:
    raw = os.getenv("SECAI_PROFILE", "full").strip().lower()
    if raw in VALID_PROFILES:
        return raw
    if raw not in _warned:
        _warned.add(raw)
        log.warning("SECAI_PROFILE=%r 无效，按 full 处理", raw)
    return "full"


def _flag(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() not in _FALSE_VALUES


def rag_enabled() -> bool:
    return _flag("SECAI_RAG", current_profile() != "lite")


def web_enabled() -> bool:
    return _flag("SECAI_WEB", True)
