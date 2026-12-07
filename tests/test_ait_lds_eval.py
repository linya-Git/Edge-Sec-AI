"""AIT-LDS 行级评测的纯函数单测（不下载数据、不调模型）。"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from bench.real.ait_lds_eval import (
    DEFAULT_MAPPING,
    evaluate,
    map_label,
    normalize_mapping,
    parse_labels_csv,
    render_md,
)


class FakeDetector:
    def __init__(self, hits):
        self.hits = hits

    def detect(self, alert):
        category = self.hits.get(alert.message)
        return None if category is None else SimpleNamespace(category=category, rule="fake")


class LabelsTest(unittest.TestCase):
    def test_parse_plain_and_json_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "labels.csv"
            path.write_text(
                "line,labels,rules\n"
                '1,webshell_upload,\n'
                '2,"[""password_cracking"", ""scanning""]",\n'
                "3,,\n",
                encoding="utf-8",
            )
            labels = parse_labels_csv(path)
            self.assertEqual(labels[1], ["webshell_upload"])
            self.assertEqual(labels[2], ["password_cracking", "scanning"])
            self.assertNotIn(3, labels)

    def test_missing_line_column(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.csv"
            path.write_text("id,labels\n1,x\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                parse_labels_csv(path)


class MappingTest(unittest.TestCase):
    def test_default_mapping(self):
        mapping = normalize_mapping()
        self.assertEqual(map_label("Webshell_Upload", mapping), "WebShell")
        self.assertEqual(map_label("password_cracking", mapping), "暴力破解")
        self.assertEqual(map_label("Portscan", mapping), "端口扫描")
        self.assertIsNone(map_label("dns_tunneling", mapping))

    def test_override(self):
        mapping = normalize_mapping({"dns tunneling": "数据外传"})
        self.assertEqual(map_label("DNS_Tunneling", mapping), "数据外传")


class EvaluateTest(unittest.TestCase):
    def test_counts(self):
        lines = ["a", "b", "c", "d", "e", "f"]
        labels = {1: ["webshell_upload"], 2: ["password_cracking"], 6: ["dns_tunneling"]}
        detector = FakeDetector(
            {"a": "WebShell", "d": "正常公钥登录", "e": "暴力破解"}
        )
        report = evaluate(detector, lines, labels, normalize_mapping())
        self.assertEqual(report["lines_read"], 6)
        self.assertEqual(report["attack_lines_mapped"], 2)
        self.assertEqual(report["attack_lines_any_hit"], 1)
        self.assertAlmostEqual(report["attack_recall_any_rule"], 0.5)
        self.assertEqual(report["benign_lines"], 3)
        self.assertEqual(report["benign_false_positives"], 1)
        self.assertEqual(report["benign_whitelist_hits"], 1)
        self.assertAlmostEqual(report["benign_fpr"], 1 / 3)
        self.assertEqual(report["unmapped_labels"], {"dns_tunneling": 1})
        self.assertEqual(report["per_category"]["WebShell"]["support"], 1)
        self.assertEqual(report["per_category"]["WebShell"]["recall_same_category"], 1.0)
        self.assertEqual(report["per_category"]["暴力破解"]["recall_same_category"], 0.0)

    def test_render_contains_table(self):
        report = {
            "generated_at": "now",
            "lines_read": 2,
            "attack_lines_mapped": 1,
            "attack_lines_any_hit": 1,
            "attack_recall_any_rule": 1.0,
            "benign_lines": 1,
            "benign_false_positives": 0,
            "benign_fpr": 0.0,
            "benign_whitelist_hits": 0,
            "per_category": {"WebShell": {"support": 1, "recall_same_category": 1.0,
                                          "recall_any_rule": 1.0}},
            "unmapped_labels": {},
        }
        md = render_md(report, "log", "labels")
        self.assertIn("WebShell", md)
        self.assertIn("E3-", md)


if __name__ == "__main__":
    unittest.main()