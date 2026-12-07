"""统一路由层：规则优先 + 可选的置信带升级（默认关闭）。

这是研判子系统的唯一"分流入口"。定稿的路由规则（2026-12-07）：

1. 规则命中（`hit is not None`）→ 直接用规则结论，不调任何模型；
   其中「正常公钥登录」判 benign，其余命中判 attack。
2. 规则未命中 → 交主后端（`backend`）。默认 `cpu` 后端返回 unknown，
   不猜 benign；没有检测证据就不能放行。
3. `gbdt` 只在显式 `--backend gbdt` 时成为主后端；它的 `score` 是未校准的
   P(attack)，不进默认路径，也不允许覆盖规则命中。
4. `ollama`/`rknn` 同理，只在显式选择时作为主后端；LLM 不做默认兜底。
5. 置信带升级默认关闭（`enable_escalation=False`）：只有显式开启、主后端
   `score ∈ [low, high]`、未降级且配置了第二后端时才复核；复核只改给人工看的
   verdict 建议，**不改 L1 审批链、不自动关闭告警**。
6. 后端失败或超预算 → 保留 unknown/degraded，绝不自动判 benign。
"""
from __future__ import annotations

from typing import Optional

from engine.adjudicate.adjudicator import Adjudication, Backend
from engine.ingest.ingest import Alert


class RoutingAdjudicator:
    """规则优先 + 可选置信带升级的统一研判器。"""

    def __init__(
        self,
        detector,
        backend: Backend,
        *,
        escalation: Optional[Backend] = None,
        enable_escalation: bool = False,
        low: float = 0.35,
        high: float = 0.65,
        timeout_ms: int = 600,
    ) -> None:
        self.detector = detector
        self.backend = backend
        self.escalation = escalation
        self.enable_escalation = enable_escalation
        self.low = low
        self.high = high
        self.timeout_ms = timeout_ms

    def adjudicate(self, alert: Alert) -> Adjudication:
        return self.adjudicate_detected(alert, self.detector.detect(alert))

    def _rule_verdict(self, hit) -> Adjudication:
        verdict = "benign" if hit.category == "正常公钥登录" else "attack"
        return Adjudication(
            verdict=verdict,
            confidence="medium",
            category=hit.category,
            summary=f"规则命中：{hit.reason}",
            backend="rule",
            latency_ms=0,
            note="确定性规则命中，仅供参考，需人工复核",
        )

    def _in_band(self, result: Adjudication) -> bool:
        return result.score is not None and self.low <= result.score <= self.high

    def adjudicate_detected(self, alert: Alert, hit) -> Adjudication:
        """复用管线已完成的检测结果，避免重复跑规则并保持批次规则快照。"""
        if hit is not None:
            return self._rule_verdict(hit)

        result = self.backend.adjudicate(alert)
        if result.latency_ms > self.timeout_ms:
            result.degraded = True
            result.note = (result.note + "；超预算").strip()

        # 可选：主后端"没把握"时交第二后端复核（默认关闭）。
        if (
            self.enable_escalation
            and self.escalation is not None
            and not result.degraded
            and self._in_band(result)
        ):
            reviewed = self.escalation.adjudicate(alert)
            if not reviewed.degraded and reviewed.verdict in ("attack", "benign"):
                reviewed.note = (
                    f"置信带升级复核（主 {result.backend} score={result.score:.3f} → "
                    f"{reviewed.backend}）；仅供参考，需人工复核"
                )
                reviewed.category = reviewed.category or result.category
                return reviewed
        return result


# 兼容旧名：RuleFirstAdjudicator 就是"默认不升级"的路由器。
RuleFirstAdjudicator = RoutingAdjudicator


__all__ = ["RoutingAdjudicator", "RuleFirstAdjudicator"]
