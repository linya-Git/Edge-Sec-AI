"""真实 CVE 评测集的纯函数单测：CWE 映射、提交链接、diff 行号、路径过滤。"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from bench.real.review import (
    candidate_id,
    mask_snippet,
    merge_packets,
    packet_rows,
    read_packet,
    write_packet,
)
from bench.real.fetch_cases import (
    is_candidate_path,
    map_type,
    matches_hint,
    parse_commit_url,
    parse_patch_lines,
)
from bench.real.compare_models import render, summarize
from bench.real.scan_cases import (
    label_finding,
    near_changed,
    top_rows,
    verdict_breakdown,
)


class MappingTest(unittest.TestCase):
    def test_single_type(self):
        self.assertEqual(map_type(["CWE-89"])[0], "SQL注入")
        self.assertEqual(map_type(["CWE-78", "CWE-20"])[0], "命令注入")
        self.assertEqual(map_type(["CWE-502"])[0], "不安全反序列化")

    def test_ambiguous_types_are_rejected(self):
        vuln_type, hits = map_type(["CWE-89", "CWE-94"])
        self.assertIsNone(vuln_type)
        self.assertEqual(hits, ["SQL注入", "代码执行"])

    def test_unmapped_cwe_is_ignored(self):
        self.assertIsNone(map_type(["CWE-79"])[0])
        self.assertIsNone(map_type([])[0])


class UrlAndDiffTest(unittest.TestCase):
    def test_parse_commit_url(self):
        self.assertEqual(
            parse_commit_url("https://github.com/django/django/commit/2044dac5c696"),
            ("django", "django", "2044dac5c696"),
        )
        self.assertIsNone(parse_commit_url("https://github.com/django/django/pull/1"))

    def test_parse_patch_lines(self):
        patch = (
            "@@ -10,4 +10,5 @@ def f():\n"
            " context\n"
            "-    old = 1\n"
            "+    new = 2\n"
            "+    extra = 3\n"
            " context2\n"
        )
        old, new = parse_patch_lines(patch)
        self.assertEqual(old, [11])
        self.assertEqual(new, [11, 12])

    def test_path_filter(self):
        self.assertTrue(is_candidate_path("src/pkg/app.py"))
        self.assertFalse(is_candidate_path("tests/test_app.py"))
        self.assertFalse(is_candidate_path("docs/conf.py"))
        self.assertFalse(is_candidate_path("src/pkg/app.js"))
        self.assertFalse(is_candidate_path("src/pkg/conftest.py"))


class HintAndNearTest(unittest.TestCase):
    def test_hints(self):
        self.assertTrue(matches_hint("SQL注入", "SQL Injection in Django"))
        self.assertTrue(matches_hint("不安全反序列化", "pickle deserialization"))
        self.assertFalse(matches_hint("命令注入", "MFA bypass"))

    def test_near_changed(self):
        self.assertTrue(near_changed(12, 12, [10], 2))
        self.assertFalse(near_changed(15, 15, [10], 2))
        self.assertTrue(near_changed(5, 9, [8], 1))


class LabelTest(unittest.TestCase):
    def test_cve_backed_labels(self):
        self.assertEqual(
            label_finding(side="vulnerable", near=True, same_type=True, suppressed=False),
            "true",
        )
        self.assertEqual(
            label_finding(side="fixed", near=True, same_type=True, suppressed=False),
            "review_fixed",
        )

    def test_near_but_different_type_is_review_on_both_sides(self):
        for side in ("vulnerable", "fixed"):
            with self.subTest(side=side):
                self.assertEqual(
                    label_finding(side=side, near=True, same_type=False, suppressed=False),
                    "review",
                )

    def test_far_and_suppressed(self):
        self.assertEqual(
            label_finding(side="fixed", near=False, same_type=True, suppressed=False),
            "unknown",
        )
        self.assertEqual(
            label_finding(side="vulnerable", near=True, same_type=True, suppressed=True),
            "suppressed",
        )


class ReportStatsTest(unittest.TestCase):
    def test_verdict_breakdown_counts_unjudged(self):
        rows = [
            {"label": "true", "status": "confirmed"},
            {"label": "true", "status": "false_positive"},
            {"label": "unknown", "status": "confirmed"},
            {"label": "suppressed", "status": None},
        ]
        out = verdict_breakdown(rows)
        self.assertEqual(out["true"]["n"], 2)
        self.assertEqual(out["true"]["confirmed"], 1)
        self.assertEqual(out["true"]["false_positive"], 1)
        self.assertEqual(out["true"]["unjudged"], 0)
        self.assertEqual(out["suppressed"]["unjudged"], 1)

    def test_top_rows_skips_suppressed_and_limits_per_side(self):
        rows = [
            {"case": "c", "side": "vulnerable", "label": "suppressed", "line": 0},
            {"case": "c", "side": "vulnerable", "label": "unknown", "line": 1},
            {"case": "c", "side": "vulnerable", "label": "unknown", "line": 2},
            {"case": "c", "side": "vulnerable", "label": "unknown", "line": 3},
            {"case": "c", "side": "vulnerable", "label": "unknown", "line": 4},
            {"case": "c", "side": "fixed", "label": "true", "line": 5},
        ]
        selected = top_rows(rows, limit=3)
        self.assertEqual([row["line"] for row in selected], [5, 1, 2, 3])


class ReviewWorkflowTest(unittest.TestCase):
    def _rows(self, n=20):
        return [
            {
                "case": "c",
                "side": "vulnerable",
                "index": index,
                "line": index,
                "end_line": index,
                "rule_id": "r",
                "vuln_type": "SQL注入",
                "expected_type": "SQL注入",
                "label": "unknown",
            }
            for index in range(1, n + 1)
        ]

    def _snippets(self, rows):
        return {
            (row["case"], row["side"], row["index"]): {"snippet": f"{row['line']} | x"}
            for row in rows
        }

    def test_candidate_id_is_stable(self):
        row = {"case": "c", "side": "fixed", "index": 2}
        self.assertEqual(candidate_id(row), "c|fixed|2")

    def test_packets_are_deterministic_and_differ_between_reviewers(self):
        rows = self._rows()
        snippets = self._snippets(rows)
        first = packet_rows(rows, snippets, reviewer=1, seed=7)
        again = packet_rows(rows, snippets, reviewer=1, seed=7)
        second = packet_rows(rows, snippets, reviewer=2, seed=7)

        self.assertEqual(first, again)
        self.assertEqual(
            {row["id"] for row in first}, {row["id"] for row in second}
        )
        self.assertNotEqual(
            [row["id"] for row in first], [row["id"] for row in second]
        )
        self.assertEqual([row["order"] for row in first], list(range(1, 21)))

    def test_credential_snippet_is_masked(self):
        self.assertEqual(
            mask_snippet("硬编码凭证", 'password = "hunter2"'),
            'password = "***"',
        )
        self.assertEqual(
            mask_snippet("SQL注入", 'cursor.execute(f"SELECT {name}")'),
            'cursor.execute(f"SELECT {name}")',
        )

    def test_merge_reports_agreement_disagreement_and_missing(self):
        merged = merge_packets(
            {
                "a.csv": [
                    {"id": "1", "auto_label": "true", "verdict": "real"},
                    {"id": "2", "auto_label": "unknown", "verdict": "false_positive"},
                    {"id": "3", "auto_label": "unknown", "verdict": ""},
                ],
                "b.csv": [
                    {"id": "1", "auto_label": "true", "verdict": "real"},
                    {"id": "2", "auto_label": "unknown", "verdict": "policy"},
                    {"id": "3", "auto_label": "unknown", "verdict": "real"},
                ],
            }
        )
        summary = merged["summary"]
        self.assertEqual(summary["candidates"], 3)
        self.assertEqual(summary["agree"], 1)
        self.assertEqual(summary["disagree"], 1)
        self.assertEqual(summary["incomplete"], 1)
        self.assertEqual(merged["disputes"], ["2"])
        self.assertEqual(summary["by_auto_label"]["true"]["agree"], 1)
        self.assertEqual(summary["verdicts"]["a.csv"]["real"], 1)

    def test_unknown_verdict_is_treated_as_incomplete(self):
        merged = merge_packets(
            {
                "a.csv": [{"id": "1", "auto_label": "true", "verdict": "maybe"}],
                "b.csv": [{"id": "1", "auto_label": "true", "verdict": "real"}],
            }
        )
        self.assertEqual(merged["summary"]["incomplete"], 1)
        self.assertEqual(merged["summary"]["verdicts"]["a.csv"]["real"], 0)

    def test_packet_roundtrip_keeps_newlines_and_chinese(self):
        rows = [
            {
                "id": "c|vulnerable|1",
                "order": 1,
                "case": "c",
                "side": "vulnerable",
                "line": 3,
                "end_line": 3,
                "rule_id": "r",
                "vuln_type": "SQL注入",
                "expected_type": "SQL注入",
                "auto_label": "true",
                "snippet": "  2 | 中文\n  3 | cursor.execute(q)",
                "verdict": "",
                "note": "",
            }
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "packet.csv"
            write_packet(path, rows)
            self.assertEqual(read_packet(path), rows)


class CompareModelsTest(unittest.TestCase):
    def _rows(self):
        return [
            {"case": "c", "side": "v", "label": "true", "status": "confirmed", "latency_ms": 20},
            {"case": "c", "side": "v", "label": "unknown", "status": "false_positive", "latency_ms": 30},
            {"case": "c", "side": "v", "label": "unknown", "status": "confirmed", "latency_ms": 40},
            {"case": "c", "side": "v", "label": "unknown", "status": "confirmed", "latency_ms": 50},
            {"case": "c", "side": "v", "label": "unknown", "status": "confirmed", "latency_ms": 60},
            {"case": "c", "side": "f", "label": "suppressed", "status": None},
        ]

    def test_summary(self):
        item = summarize(self._rows())
        self.assertEqual(item["candidates"], 6)
        self.assertEqual(item["judged"], 5)
        self.assertEqual(item["confirmed"], 4)
        self.assertEqual(item["false_positive"], 1)
        self.assertEqual(item["true_confirmed"], 1)
        self.assertEqual(item["top_n"], 3)
        self.assertEqual(item["top_true"], 1)
        self.assertEqual(item["top_true_confirmed"], 1)
        self.assertEqual(item["top_noise"], 2)
        self.assertEqual(item["top_noise_rejected"], 1)
        self.assertEqual(item["latency_median"], 40)

    def test_render_has_columns_and_rule_baseline(self):
        summary = summarize(self._rows())
        text = render(summary, [("1.5B", summary)])
        self.assertIn("| 指标 | 规则层 | 1.5B |", text)
        self.assertIn("top-3 非 true", text)
        self.assertIn("规则层基线", text)


if __name__ == "__main__":
    unittest.main()
