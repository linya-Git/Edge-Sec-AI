"""训练/导出 CLI 的测试：--demo 与 --input 两条路径都能产出可用的 .pkl + .npz。"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from bench.spike.gbdt.train_cli import run
from engine.adjudicate.gbdt_runtime import PortableGBDT
from engine.ingest.ingest import Alert


class TrainCliTest(unittest.TestCase):
    def test_demo_creates_usable_npz(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "m"
            info = run(None, str(base), demo=True)
            self.assertTrue(Path(info["pkl"]).exists())
            self.assertTrue(Path(info["npz"]).exists())
            self.assertGreater(info["n_trees"], 0)
            portable = PortableGBDT(info["npz"])
            p = portable.predict_proba(
                Alert(0, "web", "medium", "2026-12-05T12:00:00",
                      "GET /api/health 200 OK", "GET /api/health 200 OK"))
            self.assertTrue(0.0 <= p <= 1.0)

    def test_jsonl_input_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "labeled.jsonl"
            rows = [
                {"source": "web", "severity": "high", "message": "union select password from users", "label": 1},
                {"source": "web", "severity": "low", "message": "GET /api/health 200 OK", "label": 0},
                {"source": "auth", "severity": "high", "message": "Failed password for root", "label": 1},
                {"source": "ssh", "severity": "low", "message": "session opened for user www-data", "label": 0},
            ]
            data.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows), encoding="utf-8")
            base = Path(tmp) / "m2"
            info = run(str(data), str(base), demo=False)
            self.assertEqual(info["n_samples"], 4)
            self.assertTrue(Path(info["npz"]).exists())

    def test_single_class_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "one.jsonl"
            data.write_text(json.dumps({"message": "x", "label": 1}), encoding="utf-8")
            with self.assertRaises(SystemExit):
                run(str(data), str(Path(tmp) / "m3"), demo=False)


if __name__ == "__main__":
    unittest.main()
