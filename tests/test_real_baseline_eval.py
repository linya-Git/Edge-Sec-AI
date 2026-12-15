"""候选判定评测台：模型 vs「全判真」基线（方向决策 §3）的纯函数与 CLI 单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from bench.real.baseline_eval import (
    BASELINE,
    baseline_rows,
    consistency,
    decision,
    evaluate,
    gate,
    main,
    render,
    reviewed_negatives,
)

ROOT = Path(__file__).resolve().parents[1]
REAL = ROOT / "bench" / "real" / "annotations.jsonl"


def row(index, label, status, case="c", side="vulnerable"):
    return {"case": case, "side": side, "index": index, "label": label, "status": status}


def sample():
    return [
        row(1, "true", "confirmed"),
        row(2, "true", "false_positive"),
        row(3, "unknown", "false_positive"),
        row(4, "unknown", "confirmed"),
        row(5, "unknown", "degraded"),
        row(6, "review_fixed", "confirmed", side="fixed"),
        row(7, "suppressed", None),
    ]


class DecisionTest(unittest.TestCase):
    def test_mapping(self):
        self.assertEqual(decision(row(1, "true", "confirmed")), "keep")
        self.assertEqual(decision(row(1, "true", "false_positive")), "reject")
        self.assertEqual(decision(row(1, "true", "degraded")), "undecided")
        self.assertEqual(decision(row(1, "true", None)), "undecided")
        self.assertEqual(decision(row(1, "suppressed", "confirmed")), "excluded")

    def test_baseline_keeps_everything_but_suppressed_and_copies(self):
        src = sample()
        rows = baseline_rows(src)
        self.assertEqual([decision(r) for r in rows], ["keep"] * 6 + ["excluded"])
        self.assertEqual(src[1]["status"], "false_positive")


class EvaluateTest(unittest.TestCase):
    def test_counts(self):
        m = evaluate(sample(), negatives=frozenset({"c|vulnerable|3", "c|vulnerable|4"}))
        self.assertEqual(m["judged"], 6)
        self.assertEqual((m["kept"], m["rejected"], m["undecided"]), (3, 2, 1))
        self.assertEqual((m["true_kept"], m["true_n"], m["true_recall"]), (1, 2, 0.5))
        self.assertEqual((m["unknown_rejected"], m["unknown_n"]), (1, 3))
        self.assertEqual(m["unknown_reject_rate"], 0.333)
        self.assertEqual((m["side_kept"], m["side_n"]), (1, 1))
        self.assertEqual((m["negatives_rejected"], m["negatives_n"]), (1, 2))

    def test_all_true_model_is_identical_to_baseline(self):
        rows = [row(i, "unknown", "confirmed") for i in range(1, 4)] + [row(9, "true", "confirmed")]
        self.assertEqual(evaluate(rows), evaluate(baseline_rows(rows)))
        self.assertEqual(evaluate(rows)["rejected"], 0)

    def test_negative_ids_outside_judged_are_ignored(self):
        m = evaluate(sample(), negatives=frozenset({"c|vulnerable|7", "x|y|1"}))
        self.assertEqual(m["negatives_n"], 0)
        self.assertIsNone(m["negative_reject_rate"])


class ReviewedNegativesTest(unittest.TestCase):
    def test_only_agreed_false_positive_from_two_reviewers(self):
        merged = {
            "candidates": [
                {"id": "a", "agreement": "agree", "verdicts": {"p1": "false_positive", "p2": "false_positive"}},
                {"id": "b", "agreement": "agree", "verdicts": {"p1": "real", "p2": "real"}},
                {"id": "c", "agreement": "disagree", "verdicts": {"p1": "false_positive", "p2": "real"}},
                {"id": "d", "agreement": "incomplete", "verdicts": {"p1": "false_positive", "p2": ""}},
                {"id": "e", "agreement": "agree", "verdicts": {"p1": "policy", "p2": "policy"}},
                {"id": "f", "agreement": "agree", "verdicts": {"p1": "false_positive"}},
            ]
        }
        self.assertEqual(reviewed_negatives(merged), frozenset({"a"}))

    def test_bad_shape_is_rejected(self):
        with self.assertRaises(ValueError):
            reviewed_negatives([])
        with self.assertRaises(ValueError):
            reviewed_negatives({"candidates": {}})


class GateTest(unittest.TestCase):
    def _pair(self):
        return [row(1, "true", "confirmed"), row(2, "unknown", "false_positive")]

    def test_pending_without_negatives_or_rerun(self):
        g = gate(evaluate([row(1, "true", "confirmed")]))
        self.assertEqual(g["status"], "待定")
        self.assertEqual([c["result"] for c in g["checks"]], ["通过", "待定", "待定"])

    def test_recall_below_floor_fails(self):
        m = evaluate([row(1, "true", "false_positive"), row(2, "true", "confirmed")])
        self.assertEqual(gate(m)["status"], "未通过")

    def test_all_checks_pass(self):
        rows = self._pair()
        m = evaluate(rows, negatives=frozenset({"c|vulnerable|2"}))
        self.assertEqual(gate(m, repeat=consistency(rows, rows))["status"], "通过")

    def test_baseline_cannot_pass_negative_check(self):
        rows = baseline_rows(self._pair())
        m = evaluate(rows, negatives=frozenset({"c|vulnerable|2"}))
        self.assertEqual(gate(m, repeat=consistency(rows, rows))["status"], "未通过")

    def test_rerun_difference_fails(self):
        a = self._pair()
        b = [row(1, "true", "confirmed"), row(2, "unknown", "confirmed")]
        c = consistency(a, b)
        self.assertEqual(c, {"shared": 2, "same": 1, "different": 1, "missing": 0})
        m = evaluate(a, negatives=frozenset({"c|vulnerable|2"}))
        self.assertEqual(gate(m, repeat=c)["status"], "未通过")

    def test_missing_rerun_rows_fail(self):
        a = self._pair()
        c = consistency(a, a[:1])
        self.assertEqual(c["missing"], 1)
        m = evaluate(a, negatives=frozenset({"c|vulnerable|2"}))
        self.assertEqual(gate(m, repeat=c)["status"], "未通过")


class RenderTest(unittest.TestCase):
    def test_render(self):
        rows = sample()
        base = evaluate(baseline_rows(rows))
        m = evaluate(rows)
        text = render(base, gate(base), [("1.5B", m, gate(m))], negatives_total=0)
        self.assertIn(f"| 指标 | {BASELINE} | 1.5B |", text)
        self.assertIn("与全判真不同的判定", text)
        self.assertIn("## 门槛", text)
        self.assertIn("E3-", text)


class CliTest(unittest.TestCase):
    def _write(self, d, name, rows):
        path = Path(d) / name
        path.write_text(
            "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8"
        )
        return path

    def test_end_to_end_writes_report_and_records_without_source(self):
        with tempfile.TemporaryDirectory() as d:
            rows = sample()
            for r in rows:
                r["snippet"] = "PLACEHOLDER_SOURCE_LINE"
            run = self._write(d, "run.jsonl", rows)
            merged = Path(d) / "merged.json"
            merged.write_text(
                json.dumps(
                    {
                        "candidates": [
                            {
                                "id": "c|vulnerable|3",
                                "agreement": "agree",
                                "verdicts": {"p1": "false_positive", "p2": "false_positive"},
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            out = Path(d) / "r.md"
            rec = Path(d) / "r.ndjson"
            with contextlib.redirect_stdout(io.StringIO()):
                code = main(
                    [
                        "--run", f"m={run}",
                        "--rerun", f"m={run}",
                        "--review", str(merged),
                        "--out", str(out),
                        "--records", str(rec),
                    ]
                )
            self.assertEqual(code, 0)
            text = out.read_text(encoding="utf-8")
            self.assertIn(f"| 指标 | {BASELINE} | m |", text)
            self.assertNotIn("PLACEHOLDER_SOURCE_LINE", text)
            raw = rec.read_text(encoding="utf-8")
            self.assertNotIn("PLACEHOLDER_SOURCE_LINE", raw)
            lines = [json.loads(line) for line in raw.splitlines()]
            self.assertEqual(len(lines), 7)
            self.assertEqual(lines[2]["id"], "c|vulnerable|3")
            self.assertTrue(lines[2]["reviewed_negative"])
            self.assertEqual(lines[2]["baseline"], "keep")
            self.assertEqual(lines[2]["decisions"], {"m": "reject"})
            self.assertEqual(lines[6]["baseline"], "excluded")

    def _expect_usage_error(self, argv):
        with self.assertRaises(SystemExit) as cm, contextlib.redirect_stderr(io.StringIO()):
            main(argv)
        self.assertEqual(cm.exception.code, 2)

    def test_mismatched_candidate_sets_are_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            a = self._write(d, "a.jsonl", sample())
            b = self._write(d, "b.jsonl", sample()[:3])
            self._expect_usage_error(["--run", f"a={a}", "--run", f"b={b}", "--out", str(Path(d) / "o.md")])

    def test_rerun_without_run_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            a = self._write(d, "a.jsonl", sample())
            self._expect_usage_error(["--run", f"a={a}", "--rerun", f"z={a}", "--out", str(Path(d) / "o.md")])

    def test_bad_review_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            a = self._write(d, "a.jsonl", sample())
            bad = Path(d) / "merged.json"
            bad.write_text("[]", encoding="utf-8")
            self._expect_usage_error(["--run", f"a={a}", "--review", str(bad), "--out", str(Path(d) / "o.md")])


@unittest.skipUnless(REAL.exists(), "缺少真实候选标注")
class RealCandidatesTest(unittest.TestCase):
    """锁住方向决策 §3 的现状：已入库的 1.5B 判定与全判真逐条相同。"""

    def test_recorded_run_is_identical_to_all_true(self):
        rows = [
            json.loads(line)
            for line in REAL.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        m = evaluate(rows)
        self.assertEqual(m, evaluate(baseline_rows(rows)))
        self.assertEqual(m["judged"], 219)
        self.assertEqual((m["true_kept"], m["true_n"]), (41, 41))
        self.assertEqual(m["rejected"], 0)
        self.assertEqual(gate(m)["status"], "待定")


if __name__ == "__main__":
    unittest.main()
