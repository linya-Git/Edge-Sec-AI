"""GBDT 打底分类器（训练侧，spike 依赖 sklearn）。

特征抽取已上移到 engine/adjudicate/gbdt_features.py（纯 Python），本模块只剩
训练/持久化；特征相关符号在这里重新导出，保持 `from engine.adjudicate.gbdt_sklearn
import extract_features, FEATURE_NAMES` 的旧路径可用。

⚠️ 训练用 sklearn（spike 依赖，不进 requirements.txt）；**推理**走
engine/adjudicate/gbdt_runtime.py 的纯 numpy 版本，不需要 sklearn。
数据是合成的（见 synth_alerts.py），准确率不能当选型依据。
"""
from __future__ import annotations

import pickle
from pathlib import Path

import numpy as np

from engine.ingest.ingest import Alert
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


class GBDTAdjudicator:
    """GBDT 打底分类器。接口对齐 Backend Protocol（adjudicate(alert) -> Adjudication），
    但不走 LLM、不生成 token、无注入通道。"""

    name = "gbdt"

    def __init__(self, model_path: Path | None = None, threshold: float = 0.5) -> None:
        self.threshold = threshold
        self._model = None
        self.model_path = model_path
        self._fit_info: dict = {}

    # ---- 训练 ----
    def fit(self, alerts: list[Alert], labels: list[int]) -> "GBDTAdjudicator":
        try:
            from sklearn.ensemble import GradientBoostingClassifier
        except ImportError as exc:
            raise RuntimeError(
                "GBDT 训练需要 scikit-learn；pip install scikit-learn"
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
        return self._fit_info

    # ---- 推理（sklearn；边缘请用 engine 的 PortableGBDT）----
    def predict_proba(self, alert: Alert) -> float:
        if self._model is None:
            raise RuntimeError("GBDT 模型未训练，先调 fit()")
        X = np.array([extract_features(alert).values])
        return float(self._model.predict_proba(X)[0][1])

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
            score=float(proba),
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
        # 模型文件是内部产物（离线包/训练机生成），pickle 仅还原 sklearn 估计器；
        # 这里在加载侧做形态校验，拒绝非估计器载荷，防止误把任意对象当模型执行。
        with path.open("rb") as f:
            blob = pickle.load(f)
        if not isinstance(blob, dict):
            raise ValueError(f"模型文件格式不对：{path}")
        model = blob.get("model")
        if model is None or not hasattr(model, "predict_proba"):
            raise ValueError("模型文件缺少可推理的 sklearn 估计器（predict_proba）")
        self._model = model
        threshold = blob.get("threshold", 0.5)
        if not isinstance(threshold, (int, float)) or isinstance(threshold, bool) \
                or not 0.0 < float(threshold) < 1.0:
            raise ValueError(f"模型阈值非法：{threshold!r}")
        self.threshold = float(threshold)


def _now_ms() -> int:
    import time
    return int(time.monotonic() * 1000)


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
