"""兼容层：可移植 GBDT 的实现已上移到 engine/adjudicate/gbdt_runtime.py。

保留本模块只为旧的 `from bench.spike.gbdt.portable import ...` 路径不失效。
边缘/引擎请直接用 `engine.adjudicate.gbdt_runtime`。
"""
from __future__ import annotations

from engine.adjudicate.gbdt_runtime import PortableGBDT, export_gbdt  # noqa: F401

__all__ = ["export_gbdt", "PortableGBDT"]
