"""管线编排器：采集 → 检测 → 研判 → 处置（干跑）→ 事件。

按秒级预算拆阶段计时；研判超预算标降级但不中断；处置只生成计划不执行。
事件是纯数据 dict，供 CLI/NDJSON/未来 API 消费。
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional

from engine.adjudicate.adjudicator import RuleFirstAdjudicator
from engine.config import Config, in_budget
from engine.contracts.asset import Asset
from engine.contracts.evidence import Evidence
from engine.contracts.finding import Finding
from engine.contracts.plan import Plan
from engine.contracts.verdict import Verdict
from engine.detect.detector import Detector
from engine.ingest.ingest import Alert, Deduper, mask_secrets, parse_payload
from engine.respond.response import plan_for_alert


@dataclass(frozen=True)
class ContractBundle:
    """一条事件对应的 V1.0 契约对象集合。

    finding 与 plan 在非攻击/无证据时为 None：没有确认的结论就没有 Plan 对象
    （Plan 契约要求挂 finding_id）。
    """

    asset: Asset
    evidence: tuple[Evidence, ...]
    verdict: Verdict
    finding: Optional[Finding]
    plan: Optional[Plan]

    def to_dict(self) -> dict:
        """序列化为纯数据 dict；finding/plan 无结论时为 None。"""
        return {
            "asset": self.asset.to_dict(),
            "evidence": [ev.to_dict() for ev in self.evidence],
            "verdict": self.verdict.to_dict(),
            "finding": self.finding.to_dict() if self.finding else None,
            "plan": self.plan.to_dict() if self.plan else None,
        }


@dataclass
class Event:
    alert: Alert
    detection: Optional[dict]
    adjudication: dict
    plan: dict
    budgets: dict[str, dict]  # stage -> {"elapsed_ms": int, "in_budget": bool}

    def to_dict(self, *, include_contracts: bool = False) -> dict:
        data = {
            "alert": {
                "index": self.alert.index,
                "source": self.alert.source,
                "severity": self.alert.severity,
                "timestamp": self.alert.timestamp,
                "message": mask_secrets(self.alert.message),
            },
            "detection": self.detection,
            "adjudication": self.adjudication,
            "plan": self.plan,
            "budgets": self.budgets,
            "disclaimer": "研判仅供参考，需人工复核；处置计划为干跑，不执行。",
        }
        if include_contracts:
            data["contracts"] = self.contracts().to_dict()
        return data

    def contracts(self) -> "ContractBundle":
        """把本事件映射为 V1.0 契约对象（Asset/Evidence/Verdict/Finding/Plan）。

        惰性调用，不影响 to_dict() 的 NDJSON 输出；映射本身是纯函数。
        alert 侧 message 在映射内做脱敏（与 to_dict 同口径）。
        """
        from engine.contracts.mapping import (
            alert_asset,
            alert_evidence,
            detection_evidence,
            finding_from,
            plan_evidence,
            plan_from,
            verdict_from,
        )

        alert_dict = {
            "index": self.alert.index,
            "source": self.alert.source,
            "severity": self.alert.severity,
            "timestamp": self.alert.timestamp,
            "message": mask_secrets(self.alert.message),
        }
        asset = alert_asset(alert_dict["source"], alert_dict["message"])
        evidences = (
            alert_evidence(alert_dict),
            detection_evidence(self.detection),
            plan_evidence(self.plan),
        )
        adjudication = self.adjudication
        verdict = verdict_from(adjudication)
        finding = finding_from(
            asset=asset,
            adjudication=adjudication,
            evidence_ids=tuple(ev.evidence_id for ev in evidences),
        )
        plan = plan_from(self.plan, finding.finding_id if finding else "")
        return ContractBundle(
            asset=asset,
            evidence=evidences,
            verdict=verdict,
            finding=finding,
            plan=plan,
        )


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
        return self._process(alert, self.detector.rules_snapshot)

    def _process(self, alert: Alert, rules) -> Event:
        budgets: dict[str, dict] = {}

        t0 = time.monotonic()
        detection = self.detector.detect(alert, rules=rules)
        budgets["detect"] = self._budget("detect", t0)

        t1 = time.monotonic()
        adjudication = self.adjudicator.adjudicate_detected(alert, detection)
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

    def prepare_payload(self, payload: str, deduper: Deduper) -> tuple[list[Alert], int]:
        """解析并串行去重；调用方可单独计入 ingest 阶段预算。"""
        alerts = parse_payload(payload, max_alerts=self.config.batch_lines)
        return self._dedupe(alerts, deduper)

    def process_alerts(self, alerts: list[Alert]) -> list[Event]:
        """按批次串行处理告警；保留在独立方法便于未来按后端分策略。"""
        if not alerts:
            return []
        rules = self.detector.rules_snapshot
        return [self._process(alert, rules) for alert in alerts]

    def process_payload(self, payload: str) -> list[Event]:
        alerts = parse_payload(payload, max_alerts=self.config.batch_lines)
        return self.process_alerts(alerts)

    def process_deduped(self, payload: str, deduper: Deduper) -> tuple[list[Event], int]:
        """处理一批并做窗口去重；返回事件与被抑制条数。"""
        alerts = parse_payload(payload, max_alerts=self.config.batch_lines)
        kept, suppressed = self._dedupe(alerts, deduper)
        return self.process_alerts(kept), suppressed

    @staticmethod
    def _dedupe(alerts: list[Alert], deduper: Deduper) -> tuple[list[Alert], int]:
        """共享去重循环：返回保留的告警与被抑制条数。"""
        kept: list[Alert] = []
        suppressed = 0
        for alert in alerts:
            keep, _ = deduper.should_emit(alert)
            if keep:
                kept.append(alert)
            else:
                suppressed += 1
        return kept, suppressed

    @staticmethod
    def _budget(stage: str, start: float) -> dict:
        elapsed = int((time.monotonic() - start) * 1000)
        return {"elapsed_ms": elapsed, "in_budget": in_budget(stage, elapsed)}


__all__ = ["ContractBundle", "Event", "Pipeline"]
