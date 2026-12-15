"""研判层的共享类型：判定结果、后端接口与判定词表。

单独成模块是为了断开 `adjudicator`（后端实现）与 `gbdt_*`（分类器/运行时）之间的
循环导入：分类器只需要 `Adjudication`，不需要整个后端实现。既有 import 路径
（`engine.adjudicate.adjudicator.Adjudication`）仍由 adjudicator 重新导出。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Protocol

from engine.ingest.ingest import Alert

VERDICTS = ("attack", "benign", "unknown")


@dataclass
class Adjudication:
    verdict: str
    confidence: str  # high / medium / low
    category: str
    summary: str
    backend: str
    latency_ms: int
    degraded: bool = False
    note: str = ""
    score: Optional[float] = None  # 结构化置信分（如 P(attack)）；无则 None，供路由层按置信带分流

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "confidence": self.confidence,
            "category": self.category,
            "summary": self.summary,
            "backend": self.backend,
            "latency_ms": self.latency_ms,
            "degraded": self.degraded,
            "note": self.note,
            "score": self.score,
        }


class Backend(Protocol):
    """研判后端接口：实现 adjudicate(alert) -> Adjudication。"""

    name: str

    def adjudicate(self, alert: Alert) -> Adjudication: ...