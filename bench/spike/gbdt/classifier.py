"""GBDT 打底分类器（训练侧，spike 依赖 sklearn）。

实现已迁到 `engine/adjudicate/gbdt_sklearn.py`（2026-12-15 架构重构：生产研判后端
不应反向依赖 bench 实验目录）。本模块只保留旧 import 路径的兼容转发；特征符号仍从
`engine/adjudicate/gbdt_features.py` 重新导出。

⚠️ 训练用 sklearn（spike 依赖，不进 requirements.txt）；**推理**走
engine/adjudicate/gbdt_runtime.py 的纯 numpy 版本，不需要 sklearn。
数据是合成的（见 synth_alerts.py），准确率不能当选型依据。
"""
from __future__ import annotations

from engine.adjudicate.gbdt_features import (  # noqa: F401  (re-export)
    ATTACK_KEYWORDS,
    BENIGN_KEYWORDS,
    FEATURE_NAMES,
    Features,
    INJECTION_MARKERS,
    SEVERITIES,
    SOURCES,
    extract_features,
)
from engine.adjudicate.gbdt_sklearn import GBDTAdjudicator  # noqa: F401  (兼容转发)

__all__ = [
    "ATTACK_KEYWORDS",
    "BENIGN_KEYWORDS",
    "FEATURE_NAMES",
    "Features",
    "GBDTAdjudicator",
    "INJECTION_MARKERS",
    "SEVERITIES",
    "SOURCES",
    "extract_features",
]