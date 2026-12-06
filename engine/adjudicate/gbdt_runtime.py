"""GBDT 的可移植推理运行时（纯 numpy），供引擎在无 sklearn 的边缘环境使用。

- 训练仍在开发机用 sklearn（spike 依赖）；本模块只负责把训练好的树导出成 `.npz`
  并用纯 numpy 遍历做前向，**不 import sklearn**。
- 特征抽取来自 engine/adjudicate/gbdt_features.py（纯 Python）。
- 只支持二分类 GradientBoostingClassifier（本项目研判即 attack/benign）。
- init_raw（先验 log-odds）在导出时用 decision_function 反解，避免依赖私有 init_ API。
"""
from __future__ import annotations

import json
import time
from pathlib import Path

import numpy as np

from engine.adjudicate.gbdt_features import FEATURE_NAMES, extract_features


def export_gbdt(clf, path: Path) -> dict:
    """把 GBDTAdjudicator（内部 sklearn 模型）导出为 .npz 树数组 + meta。"""
    model = clf._model
    if model is None:
        raise RuntimeError("没有可导出的模型，先 fit()")
    n_classes = getattr(model, "n_classes_", 2)
    if int(n_classes) != 2:
        raise RuntimeError(f"只支持二分类，当前 n_classes_={n_classes}")

    lr = float(model.learning_rate)
    n_features = len(FEATURE_NAMES)
    probe = np.zeros((1, n_features), dtype=np.float64)
    raw_probe = float(model.decision_function(probe)[0])
    contrib_probe = sum(float(stage[0].predict(probe)[0]) for stage in model.estimators_)
    init_raw = raw_probe - lr * contrib_probe

    arrays: dict[str, np.ndarray] = {
        "meta": np.array(json.dumps({
            "n_features": n_features,
            "feature_names": list(FEATURE_NAMES),
            "learning_rate": lr,
            "init_raw": init_raw,
            "n_trees": len(model.estimators_),
            "format": "secai-gbdt-portable-1",
        }, ensure_ascii=False)),
        "n_trees": np.array(len(model.estimators_), dtype=np.int64),
        "lr": np.array(lr, dtype=np.float64),
        "init_raw": np.array(init_raw, dtype=np.float64),
    }
    for i, stage in enumerate(model.estimators_):
        tree = stage[0].tree_
        arrays[f"cl{i}"] = tree.children_left.astype(np.int64)
        arrays[f"cr{i}"] = tree.children_right.astype(np.int64)
        arrays[f"ft{i}"] = tree.feature.astype(np.int64)
        arrays[f"th{i}"] = tree.threshold.astype(np.float64)
        arrays[f"va{i}"] = tree.value[:, 0, 0].astype(np.float64)

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(path, **arrays)
    return {
        "path": str(path),
        "n_trees": len(model.estimators_),
        "n_features": n_features,
        "bytes": path.stat().st_size,
        "init_raw": init_raw,
    }


class PortableGBDT:
    """纯 numpy 推理的 GBDT（读 .npz，不需要 sklearn）。"""

    name = "gbdt"

    def __init__(self, path: str | Path, threshold: float = 0.5) -> None:
        blob = np.load(Path(path), allow_pickle=False)
        meta = json.loads(str(blob["meta"]))
        if meta.get("format") != "secai-gbdt-portable-1":
            raise RuntimeError(f"未知导出格式：{meta.get('format')}")
        self.meta = meta
        self.threshold = threshold
        self.lr = float(blob["lr"])
        self.init_raw = float(blob["init_raw"])
        self.n_trees = int(blob["n_trees"])
        self._trees = [
            {
                "cl": blob[f"cl{i}"],
                "cr": blob[f"cr{i}"],
                "ft": blob[f"ft{i}"],
                "th": blob[f"th{i}"],
                "va": blob[f"va{i}"],
            }
            for i in range(self.n_trees)
        ]
        if meta["n_features"] != len(FEATURE_NAMES):
            raise RuntimeError(
                f"特征数不匹配：模型 {meta['n_features']} vs 代码 {len(FEATURE_NAMES)}"
            )

    @staticmethod
    def _tree_value(tree: dict, X: np.ndarray) -> np.ndarray:
        n = X.shape[0]
        node = np.zeros(n, dtype=np.int64)
        for _ in range(256):
            left = tree["cl"][node]
            is_leaf = left == -1
            if is_leaf.all():
                break
            feat = np.clip(tree["ft"][node], 0, X.shape[1] - 1)
            go_left = X[np.arange(n), feat] <= tree["th"][node]
            nxt = np.where(is_leaf, node, np.where(go_left, tree["cl"][node], tree["cr"][node]))
            if np.array_equal(nxt, node):
                break
            node = nxt
        return tree["va"][node]

    def predict_proba_rows(self, X: np.ndarray) -> np.ndarray:
        raw = np.full(X.shape[0], self.init_raw, dtype=np.float64)
        for tree in self._trees:
            raw += self.lr * self._tree_value(tree, X)
        return 1.0 / (1.0 + np.exp(-raw))

    def predict_proba(self, alert) -> float:
        feats = extract_features(alert).values
        return float(self.predict_proba_rows(np.array([feats], dtype=np.float64))[0])

    def adjudicate(self, alert):
        from engine.adjudicate.adjudicator import Adjudication

        start = time.monotonic()
        proba = self.predict_proba(alert)
        verdict = "attack" if proba >= self.threshold else "benign"
        latency = int((time.monotonic() - start) * 1000)
        return Adjudication(
            verdict=verdict,
            confidence="medium" if abs(proba - self.threshold) > 0.3 else "low",
            category="",
            summary=f"GBDT(portable) 判定 P(attack)={proba:.3f}",
            backend=self.name,
            latency_ms=latency,
            degraded=False,
            note="纯 numpy 推理（无 sklearn），需真实告警重训",
            score=float(proba),
        )


__all__ = ["export_gbdt", "PortableGBDT"]
