"""管线编排器：采集 → 检测 → 研判 → 处置（干跑）→ 事件。

按秒级预算拆阶段计时；研判超预算标降级但不中断；处置只生成计划不执行。
事件是纯数据 dict，供 CLI/NDJSON/未来 API 消费。
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Iterable, Optional

from engine.adjudicate.adjudicator import RuleFirstAdjudicator
from engine.config import Config, in_budget
from engine.detect.detector import Detector
from engine.ingest.ingest import Alert, Deduper, parse_payload
from engine.respond.response import plan_for_alert


@dataclass
class Event:
    alert: Alert
    detection: Optional[dict]
    adjudication: dict
    plan: dict
    budgets: dict[str, dict]  # stage -> {"elapsed_ms": int, "in_budget": bool}

    def to_dict(self) -> dict:
        return {
            "alert": {
                "index": self.alert.index,
                "source": self.alert.source,
                "severity": self.alert.severity,
                "timestamp": self.alert.timestamp,
                "message": self.alert.message,
            },
            "detection": self.detection,
            "adjudication": self.adjudication,
            "plan": self.plan,
            "budgets": self.budgets,
            "disclaimer": "研判仅供参考，需人工复核；处置计划为干跑，不执行。",
        }


class Pipeline:
    """一条告警的研判管线；去重由调用方用 Deduper 控制。"""

    def __init__(
        self,
        *,
        detector: Detector,
        adjudicator: RuleFirstAdjudicator,
        config: Config,
    ) -> None:
        self.detector = detector
        self.adjudicator = adjudicator
        self.config = config

    def process(self, alert: Alert) -> Event:
        budgets: dict[str, dict] = {}

        t0 = time.monotonic()
        detection = self.detector.detect(alert)
        budgets["detect"] = self._budget("detect", t0)

        t1 = time.monotonic()
        adjudication = self.adjudicator.adjudicate(alert)
        budgets["adjudicate"] = self._budget("adjudicate", t1)

        plan = plan_for_alert(
            alert, detection, protected=self.config.protected_nets,
            verdict=adjudication.verdict,
        )
        return Event(
            alert=alert,
            detection=detection.to_dict() if detection else None,
            adjudication=adjudication.to_dict(),
            plan=plan.to_dict(),
            budgets=budgets,
        )

    def process_payload(self, payload: str) -> list[Event]:
        alerts = parse_payload(payload, max_alerts=self.config.batch_lines)
        return [self.process(alert) for alert in alerts]

    def process_deduped(self, payload: str, deduper: Deduper) -> tuple[list[Event], int]:
        """处理一批并做窗口去重；返回事件与被抑制条数。"""
        alerts = parse_payload(payload, max_alerts=self.config.batch_lines)
        events: list[Event] = []
        suppressed = 0
        for alert in alerts:
            keep, count = deduper.should_emit(alert)
            if not keep:
                suppressed += 1
                continue
            events.append(self.process(alert))
        return events, suppressed

    @staticmethod
    def _budget(stage: str, start: float) -> dict:
        elapsed = int((time.monotonic() - start) * 1000)
        return {"elapsed_ms": elapsed, "in_budget": in_budget(stage, elapsed)}


__all__ = ["Event", "Pipeline"]
