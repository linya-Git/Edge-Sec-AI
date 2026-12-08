"""L1：GBDT 可移植格式（.npz）纯 numpy 推理的验收测试。

- 数值对拍：纯 numpy 推理与 sklearn predict_proba 必须一致（<1e-6）。
- 依赖红线：加载并推理 .npz 的过程中**不得** import sklearn。
- 体积：记录模型字节数，给 L1 报告一个可核实的数字。
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import numpy as np

from engine.ingest.ingest import Alert
from engine.adjudicate.gbdt_sklearn import GBDTAdjudicator, extract_features
from engine.adjudicate.gbdt_runtime import PortableGBDT, export_gbdt


def _alert(msg, source="web", severity="medium", ts="2026-12-05T12:00:00"):
    return Alert(0, source, severity, ts, msg, msg)


def _train(path: Path) -> GBDTAdjudicator:
    attack = [
        "Failed password for root from 10.0.0.1 port 22 ssh2",
        "Invalid user admin, authentication failure",
        "union select password from users where 1=1",
        "../../etc/passwd traversal",
        "<script>document.cookie</script>",
        "syn flood from 10.0.0.5",
    ]
    benign = [
        "Accepted publickey for deploy from 10.0.0.9",
        "session opened for user www-data",
        "GET /api/health 200 OK",
        "connection closed gracefully",
        "304 - not modified",
        "Accepted password for ops",
    ]
    alerts = [_alert(m) for m in attack] + [_alert(m) for m in benign]
    labels = [1] * len(attack) + [0] * len(benign)
    clf = GBDTAdjudicator().fit(alerts, labels)
    clf.save(path)
    return clf


class PortableParityTest(unittest.TestCase):
    def test_parity_with_sklearn(self):
        with tempfile.TemporaryDirectory() as tmp:
            model_pkl = Path(tmp) / "m.pkl"
            clf = _train(model_pkl)
            npz = Path(tmp) / "m.npz"
            export_gbdt(clf, npz)
            portable = PortableGBDT(npz, threshold=0.5)

            probes = [
                "Failed password for root",
                "union select password from users",
                "<script>alert(1)</script>",
                "Accepted publickey for deploy",
                "GET /api/health 200 OK",
                "connection closed",
                "random harmless text 123",
                "Invalid user test maximum authentication attempts",
            ]
            X = np.array([extract_features(_alert(m)).values for m in probes], dtype=np.float64)
            sk = clf._model.predict_proba(X)[:, 1]
            ours = portable.predict_proba_rows(X)
            self.assertEqual(len(sk), len(ours))
            max_diff = float(np.max(np.abs(sk - ours)))
            self.assertLess(max_diff, 1e-6, f"纯 numpy 与 sklearn 不一致，max_diff={max_diff}")

    def test_export_reports_sizes(self):
        with tempfile.TemporaryDirectory() as tmp:
            model_pkl = Path(tmp) / "m.pkl"
            clf = _train(model_pkl)
            npz = Path(tmp) / "m.npz"
            info = export_gbdt(clf, npz)
            self.assertGreater(info["n_trees"], 0)
            self.assertEqual(info["n_features"], len(extract_features(_alert("x")).values))
            self.assertGreater(info["bytes"], 0)
            # 记录可视化数字（断言上限很宽松，只防爆量）
            self.assertLess(info["bytes"], 20 * 1024 * 1024)


class PortableNoSklearnTest(unittest.TestCase):
    def test_load_and_predict_without_sklearn(self):
        """在子进程里只加载 .npz 推理，确认 sys.modules 不含 sklearn。"""
        with tempfile.TemporaryDirectory() as tmp:
            model_pkl = Path(tmp) / "m.pkl"
            clf = _train(model_pkl)
            npz = Path(tmp) / "m.npz"
            export_gbdt(clf, npz)

            code = (
                "import sys\n"
                "from engine.adjudicate.gbdt_runtime import PortableGBDT\n"
                "from engine.ingest.ingest import Alert\n"
                f"m = PortableGBDT({str(npz)!r})\n"
                "a = Alert(0,'web','medium','2026-12-05T12:00:00','GET /api/health 200 OK','GET /api/health 200 OK')\n"
                "p = m.predict_proba(a)\n"
                "assert 0.0 <= p <= 1.0, p\n"
                "print('sklearn' in sys.modules)\n"
            )
            out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual(out.stdout.strip().splitlines()[-1], "False",
                             f"纯 numpy 推理不应 import sklearn：{out.stdout!r}")


class EngineRuntimeIndependenceTest(unittest.TestCase):
    def test_engine_runtime_no_sklearn_no_bench(self):
        """L1b：引擎推理运行时 (.npz) 不依赖 sklearn，也不依赖 bench 包。"""
        with tempfile.TemporaryDirectory() as tmp:
            model_pkl = Path(tmp) / "m.pkl"
            clf = _train(model_pkl)
            npz = Path(tmp) / "m.npz"
            export_gbdt(clf, npz)
            code = (
                "import sys\n"
                "from engine.adjudicate.gbdt_runtime import PortableGBDT\n"
                "from engine.ingest.ingest import Alert\n"
                f"m = PortableGBDT({str(npz)!r})\n"
                "a = Alert(0,'web','medium','2026-12-05T12:00:00','x','x')\n"
                "p = m.predict_proba(a)\n"
                "assert 0.0 <= p <= 1.0\n"
                "print(('sklearn' in sys.modules), ('bench' in sys.modules))\n"
            )
            out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual(out.stdout.strip().splitlines()[-1], "False False",
                             f"引擎推理运行时不应依赖 sklearn/bench：{out.stdout!r}")


class LatencySmokeTest(unittest.TestCase):
    def test_portable_inference_latency_smoke(self):
        """L2 冒烟：纯 numpy 单条推理延迟远低于预算（宽松上限，防明显回退）。"""
        import statistics
        import time as _t

        with tempfile.TemporaryDirectory() as tmp:
            clf = _train(Path(tmp) / "m.pkl")
            npz = Path(tmp) / "m.npz"
            export_gbdt(clf, npz)
            portable = PortableGBDT(npz, threshold=0.5)
            msgs = [
                "Failed password for root from 10.0.0.1",
                "Accepted publickey for deploy",
                "union select password from users",
                "GET /api/health 200 OK",
                "<script>document.cookie</script>",
                "session opened for user www-data",
            ]
            per_ms = []
            for i in range(300):
                a = _alert(msgs[i % len(msgs)])
                t0 = _t.perf_counter()
                portable.predict_proba(a)
                per_ms.append((_t.perf_counter() - t0) * 1000.0)
            p50 = statistics.median(per_ms)
            per_ms.sort()
            p95 = per_ms[int(len(per_ms) * 0.95)]
            # 预算 600ms；单条纯 numpy 推理应远低。这里给宽松上限只为捕捉数量级回退。
            self.assertLess(p95, 200.0, f"P95={p95:.3f}ms 异常偏高")
            # 记录到断言消息便于观察
            self.assertGreaterEqual(p50, 0.0)


if __name__ == "__main__":
    unittest.main()
