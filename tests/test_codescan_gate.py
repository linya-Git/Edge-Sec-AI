"""Semgrep 规则固定集门禁测试。"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from bench.codescan_gate import CASES, load_cases, rule_ids, run_gate
from codescan.scanner import Finding, rules_digest


class _FakeScanner:
    def __init__(self, paths, hits):
        self._paths = paths
        self._hits = hits

    def rule_files(self):
        return self._paths

    def scan(self, code, language="python"):
        return [Finding(rule_id=r, vuln_type="t", severity="ERROR", message="m",
                        line=1, end_line=1, snippet="") for r in self._hits.get(code, [])], 0.0


class GateLogicTest(unittest.TestCase):
    def test_gate_passes_on_fixed_cases(self):
        result = run_gate()
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["failed"], 0)
        self.assertEqual(result["uncovered"], [])

    def test_cases_cover_every_semgrep_rule(self):
        from codescan.scanner import Scanner

        ids = set(rule_ids(Scanner()))
        covered = {c["rule"] for c in load_cases(CASES) if c["kind"] == "positive"}
        self.assertEqual(ids - covered, set())

    def test_negative_case_is_present(self):
        kinds = {c["kind"] for c in load_cases(CASES)}
        self.assertEqual(kinds, {"positive", "negative"})

    def test_detects_missing_hit(self):
        with tempfile.TemporaryDirectory() as tmp:
            rules = Path(tmp) / "rules.yaml"
            rules.write_text("rules:\n  - id: demo-rule\n", encoding="utf-8")
            cases = [{"id": "p", "kind": "positive", "rule": "demo-rule", "code": "x"}]
            result = run_gate(cases, _FakeScanner([rules], {}))
        self.assertFalse(result["ok"])
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["mismatches"][0]["id"], "p")

    def test_detects_false_positive(self):
        with tempfile.TemporaryDirectory() as tmp:
            rules = Path(tmp) / "rules.yaml"
            rules.write_text("rules:\n  - id: demo-rule\n", encoding="utf-8")
            cases = [{"id": "n", "kind": "negative", "rule": "", "code": "x"}]
            result = run_gate(cases, _FakeScanner([rules], {"x": ["demo-rule"]}))
        self.assertFalse(result["ok"])
        self.assertEqual(result["mismatches"][0]["hits"], ["demo-rule"])

    def test_detects_uncovered_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            rules = Path(tmp) / "rules.yaml"
            rules.write_text("rules:\n  - id: demo-rule\n  - id: other-rule\n", encoding="utf-8")
            cases = [{"id": "p", "kind": "positive", "rule": "demo-rule", "code": "x"}]
            result = run_gate(cases, _FakeScanner([rules], {"x": ["demo-rule"]}))
        self.assertFalse(result["ok"])
        self.assertEqual(result["uncovered"], ["other-rule"])

    def test_fingerprint_matches_rules_digest(self):
        from codescan.scanner import Scanner

        scanner = Scanner()
        result = run_gate([], scanner=scanner)
        self.assertEqual(result["fingerprint"], rules_digest(scanner.rule_files()))


if __name__ == "__main__":
    unittest.main()
