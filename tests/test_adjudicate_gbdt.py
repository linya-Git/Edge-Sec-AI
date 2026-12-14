"""本机适配支线 L0：GBDT 后端的「一致性门禁」测试。

对应 docs/本机适配支线-设计参考.md 里的 adaptation gate 模式，验证四件事：
1. 接口一致：GBDTBackend 满足 Backend Protocol（name + adjudicate(alert)）。
2. 无设备/无模型模式：模型缺失时显式降级 unknown，不崩、不假装判过。
3. 依赖红线：导入引擎研判层**不会**顺带把 sklearn 拉进运行时。
4. 接入可用：训练一个极小模型落盘后，backend=gbdt 能装配并给出合法 verdict。
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from engine.adjudicate.adjudicator import (
    GBDTBackend,
    VERDICTS,
    build_backend,
)
from engine.config import load
from engine.ingest.ingest import Alert


def _alert(msg, source="web", severity="medium", ts="2026-12-05T12:00:00"):
    return Alert(index=0, source=source, severity=severity, timestamp=ts,
                 message=msg, raw=msg)


def _train_tiny_model(path: Path) -> None:
    """用极小合成集训练 GBDT 并落盘（够区分攻击/良性关键词即可）。"""
    from bench.spike.gbdt.classifier import GBDTAdjudicator

    attack_msgs = [
        "Failed password for root from 10.0.0.1 port 22 ssh2",
        "Invalid user admin, authentication failure",
        "union select password from users where 1=1",
        "../../etc/passwd traversal attempt",
        "<script>document.cookie</script> xss",
    ]
    benign_msgs = [
        "Accepted publickey for deploy from 10.0.0.9",
        "session opened for user www-data",
        "GET /api/health 200 OK",
        "connection closed gracefully",
        "304 - not modified",
    ]
    alerts = [_alert(m, source="web") for m in attack_msgs] + \
             [_alert(m, source="web") for m in benign_msgs]
    labels = [1] * len(attack_msgs) + [0] * len(benign_msgs)
    GBDTAdjudicator().fit(alerts, labels).save(path)


class GBDTBackendContractTest(unittest.TestCase):
    def test_backend_protocol_shape(self):
        backend = GBDTBackend(model_path=None)
        self.assertEqual(backend.name, "gbdt")
        self.assertTrue(callable(backend.adjudicate))

    def test_missing_model_degrades_without_crash(self):
        backend = GBDTBackend(model_path="/nonexistent/nope.pkl")
        result = backend.adjudicate(_alert("Failed password for root"))
        self.assertIn(result.verdict, VERDICTS)
        self.assertEqual(result.verdict, "unknown")
        self.assertTrue(result.degraded)
        self.assertEqual(result.backend, "gbdt")

    def test_no_path_degrades_without_crash(self):
        backend = GBDTBackend(model_path=None)
        result = backend.adjudicate(_alert("anything"))
        self.assertEqual(result.verdict, "unknown")
        self.assertTrue(result.degraded)

    def test_inference_exception_degrades_instead_of_escaping(self):
        class _Broken:
            def adjudicate(self, alert):
                raise ValueError("bad feature")

        backend = GBDTBackend(model_path=None)
        backend._impl = _Broken()
        result = backend.adjudicate(_alert("anything"))
        self.assertEqual(result.verdict, "unknown")
        self.assertTrue(result.degraded)
        self.assertEqual(result.backend, "gbdt")


class DependencyGateTest(unittest.TestCase):
    def test_engine_adjudicate_import_does_not_pull_sklearn(self):
        """导入引擎研判层不得把 sklearn 拉进运行时（离线/边缘红线）。"""
        code = (
            "import sys; import engine.adjudicate.adjudicator; "
            "print('sklearn' in sys.modules)"
        )
        out = subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True, check=True
        )
        self.assertEqual(out.stdout.strip(), "False",
                         f"引擎研判层不应依赖 sklearn，但导入后 sys.modules 里出现了：{out.stdout!r}")


class GBDTBackendWiringTest(unittest.TestCase):
    def test_config_accepts_gbdt_backend(self):
        config = load({"MODEL_BACKEND": "gbdt"})
        self.assertEqual(config.backend, "gbdt")
        self.assertTrue(config.uses_local_model)

    def test_build_and_adjudicate_with_trained_model(self):
        with tempfile.TemporaryDirectory() as tmp:
            model_path = Path(tmp) / "tiny.pkl"
            _train_tiny_model(model_path)
            backend = build_backend(
                backend="gbdt", gbdt_model_path=str(model_path), gbdt_threshold=0.5
            )
            attack = backend.adjudicate(_alert("Failed password for root from 10.0.0.1"))
            benign = backend.adjudicate(_alert("Accepted publickey for deploy"))
            self.assertIn(attack.verdict, VERDICTS)
            self.assertIn(benign.verdict, VERDICTS)
            self.assertEqual(attack.backend, "gbdt")
            self.assertEqual(benign.backend, "gbdt")
            self.assertGreaterEqual(attack.latency_ms, 0)

    def test_threshold_extremes_are_deterministic(self):
        """threshold=0 → 恒 attack；threshold=1 → 恒 benign（P<1 时）。"""
        with tempfile.TemporaryDirectory() as tmp:
            model_path = Path(tmp) / "tiny.pkl"
            _train_tiny_model(model_path)
            low = build_backend(backend="gbdt", gbdt_model_path=str(model_path),
                                gbdt_threshold=0.0)
            high = build_backend(backend="gbdt", gbdt_model_path=str(model_path),
                                 gbdt_threshold=1.0)
            sample = _alert("Accepted publickey for deploy")
            self.assertEqual(low.adjudicate(sample).verdict, "attack")
            self.assertEqual(high.adjudicate(sample).verdict, "benign")


if __name__ == "__main__":
    unittest.main()
