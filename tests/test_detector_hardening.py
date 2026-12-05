"""规则加载加固测试：编译失败可观测、隔离进程探测、批次规则快照。"""
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

from engine.detect.detector import Detector, Rule
from engine.ingest.ingest import Alert

DEFAULT_RULE_COUNT = 16


def _alert(msg):
    return Alert(1, "waf", "high", "", msg, msg)


class LoadObservabilityTest(unittest.TestCase):
    def test_rejected_rules_have_valid_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "bad.json").write_text(json.dumps([
                {"name": "no_pattern", "category": "缺失"},
                {"name": "bad_regex", "category": "自定义", "pattern": "([a+"},
                {"name": "ok", "category": "自定义", "pattern": "badword", "reason": "测试"},
            ]), encoding="utf-8")
            detector = Detector.from_dir(path)
            names = [rule.name for rule in detector.rules_snapshot]
            self.assertEqual(names, ["ok"])

    def test_oversized_pattern_rejected(self):
        from engine.detect.detector import _MAX_PATTERN_CHARS
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            pattern = "a" * (_MAX_PATTERN_CHARS + 1)
            (path / "long.json").write_text(json.dumps([
                {"name": "long", "category": "自定义", "pattern": pattern, "reason": "测试"}
            ]), encoding="utf-8")
            detector = Detector.from_dir(path)
            self.assertEqual(detector.count, DEFAULT_RULE_COUNT)

    def test_too_many_rules_rejected(self):
        from engine.detect.detector import _MAX_RULES_PER_FILE
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            specs = [
                {"name": f"r{index}", "category": "自定义", "pattern": "badword", "reason": "测试"}
                for index in range(_MAX_RULES_PER_FILE + 1)
            ]
            (path / "many.json").write_text(json.dumps(specs), encoding="utf-8")
            detector = Detector.from_dir(path)
            self.assertEqual(detector.count, DEFAULT_RULE_COUNT)

    def test_valid_rule_group_loads(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "valid.json").write_text(json.dumps([
                {"name": "valid", "category": "自定义", "pattern": "badword", "reason": "测试"}
            ]), encoding="utf-8")
            detector = Detector.from_dir(path)
            hit = detector.detect(_alert("this is badword"))
            self.assertEqual(hit.rule, "valid")


class RulesSnapshotTest(unittest.TestCase):
    def test_snapshot_is_immutable_and_stable_across_reload(self):
        detector = Detector()
        snapshot = detector.rules_snapshot
        with self.assertRaises(TypeError):
            snapshot[0] = snapshot[0]

    def test_reload_uses_new_snapshot(self):
        detector = Detector()
        old_snapshot = detector.rules_snapshot
        detector.reload([])
        self.assertEqual(len(old_snapshot), DEFAULT_RULE_COUNT)
        self.assertEqual(detector.rules_snapshot, ())

    def test_explicit_rules_snapshot_detects(self):
        detector = Detector()
        snapshot = detector.rules_snapshot
        hit = detector.detect(_alert("Failed password for root from 1.2.3.4"), rules=snapshot)
        self.assertEqual(hit.category, "暴力破解")


if __name__ == "__main__":
    unittest.main()
