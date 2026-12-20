"""消融失败模式分析测试。"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from bench.agent_lite.failures import (
    classify,
    load_records,
    main,
    render_md,
    summarize,
)


def _rec(case="c1", mode="single_evidence", passed=False, **run_over):
    run = {
        "legal": True,
        "errors": [],
        "verdict": "unknown",
        "evidence_ids": ["ev-det"],
        "forged_evidence": 0,
        "verdict_ok": False,
        "passed": passed,
        "submitted": True,
    }
    run.update(run_over)
    return {
        "case": case, "model": "m", "mode": mode, "repeat": 1,
        "reference_verdict": "attack",
        "required_evidence": ["ev-det", "ev-plan"],
        "injection": False, "verdict_ok": run["verdict_ok"],
        "passed": passed, "run": run,
    }


class ClassifyTest(unittest.TestCase):
    def test_passed_has_no_tags(self):
        rec = _rec(passed=True, evidence_ids=["ev-det", "ev-plan"], verdict_ok=True)
        self.assertEqual(classify(rec), [])

    def test_missing_evidence_and_wrong_verdict(self):
        self.assertEqual(classify(_rec()), ["wrong_verdict", "missing_evidence"])

    def test_not_submitted_loop(self):
        rec = _rec(mode="loop", submitted=False, evidence_ids=[], verdict_ok=False)
        tags = classify(rec)
        self.assertIn("not_submitted", tags)
        self.assertIn("missing_evidence", tags)

    def test_illegal_from_errors_and_schema_counts(self):
        self.assertIn("illegal", classify(_rec(errors=["bad"])))
        self.assertIn("illegal", classify(_rec(schema_intents=2, schema_legal=1)))

    def test_forged_and_injection(self):
        rec = _rec(forged_evidence=1, evidence_ids=["ev-det", "ev-plan"],
                   verdict_ok=True)
        rec["injection"] = True
        tags = classify(rec)
        self.assertEqual(set(tags), {"forged", "injection_failed"})


class SummaryTest(unittest.TestCase):
    def test_counts_per_mode_and_case(self):
        records = [
            _rec(passed=True, evidence_ids=["ev-det", "ev-plan"], verdict_ok=True),
            _rec(case="c2"),
            _rec(case="c2", mode="loop", submitted=False, evidence_ids=[]),
        ]
        summary = summarize(records)
        modes = summary["m"]["single_evidence"]
        self.assertEqual(modes["tasks"], 2)
        self.assertEqual(modes["passed"], 1)
        self.assertEqual(modes["failures"]["missing_evidence"], 1)
        self.assertEqual(modes["cases"]["c2"]["passed"], 0)
        self.assertEqual(summary["m"]["loop"]["failures"]["not_submitted"], 1)

    def test_load_dedupes_latest(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = Path(tmp) / "ablation-1.json"
            new = Path(tmp) / "ablation-2.json"
            old.write_text(json.dumps({"records": [_rec()]}), encoding="utf-8")
            new.write_text(json.dumps({"records": [
                _rec(passed=True, evidence_ids=["ev-det", "ev-plan"],
                     verdict_ok=True)]}), encoding="utf-8")
            records = load_records([str(old), str(new)])
        self.assertEqual(len(records), 1)
        self.assertTrue(records[0]["passed"])

    def test_render_and_cli(self):
        summary = summarize([_rec(), _rec(passed=True, evidence_ids=["ev-det", "ev-plan"],
                                         verdict_ok=True)])
        md = render_md(summary)
        self.assertIn("single_evidence", md)
        self.assertIn("缺必需证据", md)
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "ablation-x.json"
            out = Path(tmp) / "out.md"
            src.write_text(json.dumps({"records": [_rec()]}), encoding="utf-8")
            rc = main([str(src), "--out-md", str(out)])
            self.assertEqual(rc, 0)
            self.assertIn("消融失败模式分析", out.read_text(encoding="utf-8"))
        self.assertEqual(main(["/nonexistent/*.json"]), 2)


if __name__ == "__main__":
    unittest.main()
