"""规则固定集回归门禁单测。"""
import unittest

from bench.rule_gate import load_cases, rules_fingerprint, run_gate


class RuleGateTest(unittest.TestCase):
    def test_gate_passes_on_default_rules(self):
        result = run_gate()
        self.assertTrue(result["ok"], result["mismatches"])
        self.assertEqual(result["failed"], 0)
        self.assertGreaterEqual(result["case_count"], 20)

    def test_cases_cover_every_default_rule(self):
        from engine.detect.detector import DEFAULT_RULES

        expected = {c["expect_rule"] for c in load_cases() if c["expect_rule"]}
        self.assertEqual(expected, {r.name for r in DEFAULT_RULES})

    def test_gate_detects_mismatch(self):
        cases = [{"text": "hello world", "expect_rule": "sqli"}]
        result = run_gate(cases)
        self.assertFalse(result["ok"])
        self.assertEqual(result["failed"], 1)

    def test_gate_detects_false_positive(self):
        cases = [{"text": "<script>alert(1)</script>", "expect_rule": None}]
        result = run_gate(cases)
        self.assertFalse(result["ok"])
        self.assertEqual(result["mismatches"][0]["got_rule"], "xss")

    def test_fingerprint_stable(self):
        fp = rules_fingerprint()
        self.assertEqual(len(fp), 16)
        self.assertEqual(fp, rules_fingerprint())

    def test_engine_fingerprint_matches_gate(self):
        from engine.detect.detector import Detector, rules_fingerprint as engine_fp

        self.assertEqual(rules_fingerprint(), engine_fp())
        self.assertEqual(Detector().fingerprint, engine_fp())

    def test_detector_fingerprint_changes_after_reload(self):
        from engine.detect.detector import DEFAULT_RULES, Detector

        detector = Detector()
        before = detector.fingerprint
        detector.reload(DEFAULT_RULES[:-1])
        self.assertNotEqual(detector.fingerprint, before)


if __name__ == "__main__":
    unittest.main()
