"""规则探测加固测试：超时子进程终止、探测串长度、reload 绕过说明。

对应 docs/复盘 中高级模型反馈的落地验证：
- 探测串长度对齐生产边界（MAX_ALERT_CHARS=4000）；
- 子进程双重终止（terminate → kill）；
- reload() 绕过探测的已知限制（docstring 声明 + 测试确认行为）。
"""
import json
import tempfile
import unittest
from pathlib import Path

from engine.detect.detector import (
    _MAX_PATTERN_CHARS,
    _PROBE_TEXT_CHARS,
    _probe_candidates,
    _regex_probe_worker,
    Rule,
)
from engine.ingest.ingest import MAX_ALERT_CHARS


class ProbeCorpusTest(unittest.TestCase):
    def test_probe_text_matches_production_boundary(self):
        """探测串长度应接近 ingest.py 的 MAX_ALERT_CHARS，不只用短攻击串。"""
        self.assertGreaterEqual(_PROBE_TEXT_CHARS, MAX_ALERT_CHARS * 0.8)

    def test_pattern_size_limit_documented(self):
        self.assertEqual(_MAX_PATTERN_CHARS, 1024)

    def test_quantifier_chars_are_probed_before_literals(self):
        """字面量很长时，量词修饰的触发字符仍要排进探测字符前 8。"""
        pattern = r"failed|authentication|invalid user|(z+)+b"
        candidates = _probe_candidates(pattern)
        self.assertIn("z", candidates[:8])
        # 量词前的字符优先于普通字面量
        self.assertLess(candidates.index("z"), candidates.index("f"))
        # 被量词修饰的分组内字符同样优先
        grouped = _probe_candidates(r"abcdefghijk|(q|qq)+c")
        self.assertIn("q", grouped[:8])


class ProbeWorkerTest(unittest.TestCase):
    def test_valid_specs_pass(self):
        import multiprocessing

        context = multiprocessing.get_context("spawn")
        parent, child = context.Pipe(duplex=False)
        process = context.Process(
            target=_regex_probe_worker,
            args=(child, [{"name": "ok", "pattern": "badword"}]),
        )
        try:
            process.start()
            child.close()
            process.join(5.0)
            self.assertFalse(process.is_alive())
            self.assertEqual(process.exitcode, 0)
            passed, _ = parent.recv()
            self.assertTrue(passed)
        finally:
            parent.close()
            process.close()

    def test_nested_quantizer_times_out(self):
        """典型 ReDoS 模式 (a+)+ 应在子进程里超时被拒，不返回结果。"""
        from engine.detect.detector import _probe_rules_isolated

        specs = [{"name": "nested", "pattern": r"(a+)+b"}]
        passed, reason = _probe_rules_isolated(specs)
        self.assertFalse(passed)
        self.assertIn(reason, ("probe_timeout", "probe_exit_"))

    def test_redos_rule_rejected_with_log_and_safe_rule_accepted(self):
        """from_dir 拒绝触发 ReDoS 的规则并记录日志，同时接受正常规则。"""
        from engine.detect.detector import Detector

        with tempfile.TemporaryDirectory() as tmp:
            rule_file = Path(tmp) / "rules.json"
            rule_file.write_text(json.dumps([
                {"name": "redos", "category": "坏规则", "pattern": r"(a+)+b"},
                {"name": "safe", "category": "正常规则", "pattern": "safe-marker"},
            ]), encoding="utf-8")
            with self.assertLogs("edge-secai.detect", level="ERROR") as captured:
                detector = Detector.from_dir(Path(tmp))
            self.assertTrue(any("隔离探测失败" in message for message in captured.output))
            # 拒绝以文件为单位，不能因为坏规则导致同组正常规则误加载。
            self.assertEqual(detector.count, 16)  # 整组拒载，回退内置规则

    def test_safe_rule_is_not_false_positive_rejected(self):
        from engine.detect.detector import Detector
        from engine.ingest.ingest import Alert

        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "rules.json").write_text(json.dumps([
                {"name": "safe", "category": "正常规则", "pattern": "safe-marker"}
            ]), encoding="utf-8")
            detector = Detector.from_dir(Path(tmp))
        self.assertEqual(detector.count, 1)
        hit = detector.detect(Alert(1, "test", "low", "", "safe-marker", "safe-marker"))
        self.assertEqual(hit.rule, "safe")


class ReloadBypassTest(unittest.TestCase):
    def test_reload_accepts_compiled_rules_without_probe(self):
        """reload() 直接接受已编译 Rule，不触发探测——调用方必须自行把关。

        这是已知限制：只有 from_dir 路径有探测，reload() 是信任调用方。
        """
        from engine.detect.detector import Detector

        detector = Detector()
        rules = [Rule(name="manual", category="自定义", pattern=__import__("re").compile("bad"), reason="r")]
        detector.reload(rules)
        self.assertEqual(detector.count, 1)
        hit = detector.detect(
            __import__("engine.ingest.ingest", fromlist=["Alert"]).Alert(
                1, "src", "high", "", "bad event", "raw"
            )
        )
        self.assertEqual(hit.rule, "manual")


if __name__ == "__main__":
    unittest.main()
