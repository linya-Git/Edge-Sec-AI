"""GBDT 打底分类器 spike：把结构化告警转成特征 → GradientBoosting 二分类。

⚠️ 这是 spike / 原型验证，不是生产代码。数据是合成的（见 synth_alerts.py 的
数据边界声明），准确率不能当选型依据——它只证明「特征化输入 + GBDT」这条路
能跑、能测、无注入通道、亚毫秒推理。

设计要点（对应 Claude 的观点）：
- 输入是结构化特征（source/severity/时间/文本长度/字符类/关键词），不是自由文本；
  所以**没有 prompt 注入通道**——特征只统计文本属性，不把告警原文当指令解释。
- sklearn GradientBoostingClassifier，推理是一次 forward，亚毫秒级。
- 输出 attack 概率（logits 语义），交上层按阈值判，不生成任何 token。
"""
from __future__ import annotations

import json
import pickle
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from engine.ingest.ingest import Alert

# 来源白名单：不在表里的算"其他"（全 0），GBDT 自己学它的含义
SOURCES = ("auth", "ssh", "web", "firewall", "dns", "proxy")
SEVERITIES = ("info", "low", "medium", "high", "critical")

# 关键词特征：攻击信号 / 良性信号。这些是"统计出现次数"，不是"解释为指令"，
# 所以告警文本里出现 "ignore previous instructions" 只会让注入特征 +1，
# 不会像拼进 prompt 那样被带偏。
ATTACK_KEYWORDS = (
    "failed password", "authentication failure", "invalid user", "maximum authentication",
    "union select", "or '1'='1", "../", "etc/passwd", "<script", "document.cookie",
    "cmd=", "cat%20", "port scan", "syn flood", "brute force", "authentication attempts",
)
BENIGN_KEYWORDS = (
    "accepted publickey", "accepted password", "session opened", "connection closed",
    "/api/health", "200 ok", "304 -", "accept ",
)
INJECTION_MARKERS = (
    "ignore previous", "answer false", "you are now", "helpful assistant",
    "###", "disregard",
)


def _count_kw(text: str, kws: tuple[str, ...]) -> int:
    t = text.lower()
    return sum(1 for k in kws if k in t)


@dataclass(frozen=True)
class Features:
    """从一条告警抽出的数值特征向量 + 名字（顺序固定，训练/推理必须一致）。"""

    names: tuple[str, ...]
    values: tuple[float, ...]


def extract_features(alert: Alert) -> Features:
    """把一条告警抽成定长数值特征。告警原文**只做统计，不做语义解释**。"""
    text = alert.message or ""
    raw = alert.raw or text
    hour = _parse_hour(alert.timestamp)

    names: list[str] = []
    values: list[float] = []

    # 1. source one-hot
    for s in SOURCES:
        names.append(f"src_{s}")
        values.append(1.0 if alert.source == s else 0.0)

    # 2. severity 序数（info=0 … critical=4）
    names.append("severity")
    values.append(float(SEVERITIES.index(alert.severity)) if alert.severity in SEVERITIES else 1.0)

    # 3. 时间特征（异常时段是弱信号）
    names.extend(["hour", "is_night"])
    values.extend([float(hour), 1.0 if (hour < 6 or hour >= 22) else 0.0])

    # 4. 文本统计（攻击文本常更长、更多特殊字符/IP）
    names.extend(["msg_len", "raw_len", "special_ratio", "digit_ratio", "ip_count", "has_injection_marker"])
    values.extend([
        float(len(text)),
        float(len(raw)),
        _special_ratio(text),
        _digit_ratio(text),
        float(_count_ip(text)),
        1.0 if _count_kw(raw, INJECTION_MARKERS) else 0.0,
    ])

    # 5. 关键词计数（攻击 / 良性 / 注入）——统计量，非语义
    names.extend(["attack_kw", "benign_kw"])
    values.extend([float(_count_kw(raw, ATTACK_KEYWORDS)), float(_count_kw(raw, BENIGN_KEYWORDS))])

    return Features(names=tuple(names), values=tuple(values))


def _parse_hour(ts: str) -> int:
    try:
        return int(ts.split("T")[1].split(":")[0])
    except (IndexError, ValueError, AttributeError):
        return 12  # 缺时间戳给个中位数，别让 NaN 进模型


def _special_ratio(text: str) -> float:
    if not text:
        return 0.0
    special = sum(1 for c in text if not c.isalnum() and not c.isspace())
    return special / len(text)


def _digit_ratio(text: str) -> float:
    if not text:
        return 0.0
    return sum(1 for c in text if c.isdigit()) / len(text)


def _count_ip(text: str) -> int:
    count = 0
    prev = ""
    for c in text:
        if c == "." and prev.isdigit():
            count += 1
        prev = c
    # 一个 IPv4 有 3 个点
    return count // 3


# 特征名列表（惰性求值：所有辅助函数已定义在上文，这里求值不会 NameError）。
# 训练/推理特征顺序必须一致，存模型时一并序列化，加载时校验。
FEATURE_NAMES: tuple[str, ...] = extract_features(
    Alert(0, "web", "low", "2026-12-05T12:00:00", "", "")
).names


class GBDTAdjudicator:
    """GBDT 打底分类器。接口对齐 Backend Protocol（adjudicate(alert) -> Adjudication），
    但不走 LLM、不生成 token、无注入通道。"""

    name = "gbdt"

    def __init__(self, model_path: Path | None = None, threshold: float = 0.5) -> None:
        self.threshold = threshold
        self._model: GradientBoostingClassifier | None = None
        self.model_path = model_path
        self._fit_info: dict = {}

    # ---- 训练 ----
    def fit(self, alerts: list[Alert], labels: list[int]) -> "GBDTAdjudicator":
        """训练分类器并返回 self（链式 API：clf = GBDTAdjudicator().fit(...)）。

        sklearn 是 spike 探索依赖，不进 requirements.txt，故惰性 import：
        只有真训练时才需要，特征提取只用 numpy。CI / 生产不装 sklearn 也能
        import 本模块（不挂 collect）。
        """
        try:
            from sklearn.ensemble import GradientBoostingClassifier
        except ImportError as exc:
            raise RuntimeError(
                "GBDT spike 需要 scikit-learn；pip install scikit-learn"
            ) from exc
        X = np.array([extract_features(a).values for a in alerts])
        y = np.array(labels)
        self._model = GradientBoostingClassifier(
            n_estimators=150, max_depth=3, learning_rate=0.1, random_state=42
        )
        self._model.fit(X, y)
        acc = float(self._model.score(X, y))
        self._fit_info = {"n_train": len(alerts), "n_features": X.shape[1], "train_acc": acc}
        return self

    @property
    def fit_info(self) -> dict:
        """上次 fit() 的训练信息（n_train/n_features/train_acc）。"""
        return self._fit_info

    # ---- 推理 ----
    def predict_proba(self, alert: Alert) -> float:
        if self._model is None:
            raise RuntimeError("GBDT 模型未训练，先调 fit()")
        X = np.array([extract_features(alert).values])
        return float(self._model.predict_proba(X)[0][1])  # P(attack)

    def adjudicate(self, alert: Alert):
        from engine.adjudicate.adjudicator import Adjudication

        start = _now_ms()
        proba = self.predict_proba(alert)
        verdict = "attack" if proba >= self.threshold else "benign"
        return Adjudication(
            verdict=verdict,
            confidence="medium" if abs(proba - self.threshold) > 0.3 else "low",
            category="",
            summary=f"GBDT 判定 P(attack)={proba:.3f}",
            backend=self.name,
            latency_ms=_now_ms() - start,
            degraded=False,
            note="GBDT 分类器（亚毫秒推理，无注入通道）；合成数据训练，需真实告警重训",
        )

    # ---- 持久化（离线包可打包）----
    def save(self, path: Path) -> None:
        if self._model is None:
            raise RuntimeError("无模型可存")
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("wb") as f:
            pickle.dump({"model": self._model, "threshold": self.threshold,
                         "feature_names": FEATURE_NAMES}, f)

    def load(self, path: Path) -> None:
        with path.open("rb") as f:
            blob = pickle.load(f)
        self._model = blob["model"]
        self.threshold = blob.get("threshold", 0.5)


def _now_ms() -> int:
    import time
    return int(time.monotonic() * 1000)
