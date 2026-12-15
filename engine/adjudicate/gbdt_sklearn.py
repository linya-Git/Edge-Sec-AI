"""sklearn 版 GBDT 分类器：训练、pkl 持久化与开发机推理。

**边缘/生产推理不用本模块**：部署走 `engine/adjudicate/gbdt_runtime.py` 的纯 numpy
`.npz`（不依赖 sklearn）。本模块只服务于开发机训练与既有 `.pkl` 模型，sklearn 在
`fit()` 内延迟导入，所以导入本模块不会把 sklearn 拉进运行时。

2026-12-15 从 `bench/spike/gbdt/classifier.py` 迁移：生产研判后端原先反向依赖
bench 的实验目录；迁移后 engine 不再 import bench，旧路径保留为兼容转发。
"""
from __future__ import annotations

import pickle
import time
from pathlib import Path

import numpy as np

from engine.adjudicate.gbdt_features import FEATURE_NAMES, extract_features
from engine.adjudicate.types import Adjudication
from engine.ingest.ingest import Alert


def _now_ms() -> int:
    return int(time.monotonic() * 1000)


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
        with path.open("rb") as f:
            blob = pickle.load(f)
        self._model = blob["model"]
        self.threshold = blob.get("threshold", 0.5)