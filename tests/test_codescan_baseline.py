"""基线指纹单测：稳定性、读取格式、标注与门禁字段。"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from codescan.baseline import (
    BaselineError,
    annotate,
    build_file,
    fingerprint,
    fingerprints_from_report,
    load,
    load_with_root,
    normalize_line,
)

VULN_LINE = "    os.system(cmd)"


class FingerprintTest(unittest.TestCase):
    def test_line_shift_keeps_fingerprint(self):
        # 行号不参与指纹：代码上下移动不算新问题。
        first = fingerprint("pkg/a.py", "py-cmd", "命令注入", VULN_LINE)
        second = fingerprint("pkg/a.py", "py-cmd", "命令注入", "os.system(cmd)")
        self.assertEqual(first, second)

    def test_path_rule_or_type_changes_fingerprint(self):
        base = fingerprint("a.py", "r1", "命令注入", VULN_LINE)
        self.assertNotEqual(
            base, fingerprint("b.py", "r1", "命令注入", VULN_LINE)
        )
        self.assertNotEqual(
            base, fingerprint("a.py", "r2", "命令注入", VULN_LINE)
        )
        self.assertNotEqual(
            base, fingerprint("a.py", "r1", "SQL注入", VULN_LINE)
        )

    def test_changed_line_is_new_fingerprint(self):
        base = fingerprint("a.py", "r1", "命令注入", VULN_LINE)
        self.assertNotEqual(
            base, fingerprint("a.py", "r1", "命令注入", "os.system(other)")
        )

    def test_windows_separator_is_normalised(self):
        self.assertEqual(
            fingerprint("pkg\\a.py", "r", "命令注入", VULN_LINE),
            fingerprint("pkg/a.py", "r", "命令注入", VULN_LINE),
        )

    def test_normalize_line_collapses_whitespace(self):
        self.assertEqual(normalize_line("  a\t b  "), "a b")

    def test_credential_values_are_redacted_before_hashing(self):
        # 指纹不能成为口令校验器：不同口令、同一行结构应得到同一指纹。
        first = fingerprint(
            "a.py", "r", "硬编码凭证", 'PASSWORD = "hunter2"'
        )
        second = fingerprint(
            "a.py", "r", "硬编码凭证", 'PASSWORD = "another-secret"'
        )
        self.assertEqual(first, second)
        # 非凭证类仍按原文区分。
        self.assertNotEqual(
            fingerprint("a.py", "r", "命令注入", "os.system('a')"),
            fingerprint("a.py", "r", "命令注入", "os.system('b')"),
        )

    def test_nested_quote_credential_is_redacted_before_hashing(self):
        # 值里含另一种引号时也要整段掩码，否则指纹仍能区分口令。
        first = fingerprint("a.py", "r", "硬编码凭证", """PASSWORD = "pa'ss\"""")
        second = fingerprint("a.py", "r", "硬编码凭证", 'PASSWORD = "other"')
        self.assertEqual(first, second)

    def test_occurrence_separates_identical_lines(self):
        base = fingerprint("a.py", "r", "命令注入", VULN_LINE)
        self.assertEqual(
            base, fingerprint("a.py", "r", "命令注入", VULN_LINE, occurrence=0)
        )
        self.assertNotEqual(
            base, fingerprint("a.py", "r", "命令注入", VULN_LINE, occurrence=1)
        )


class LoadTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name: str, payload) -> Path:
        path = self.dir / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_report_only_uses_confirmed_findings(self):
        payload = {
            "files": [
                {
                    "findings": [
                        {"status": "confirmed", "fingerprint": "aaa"},
                        {"status": "degraded", "fingerprint": "bbb"},
                        {"status": "false_positive", "fingerprint": "ccc"},
                        {"status": "confirmed"},
                    ]
                }
            ]
        }
        self.assertEqual(fingerprints_from_report(payload), {"aaa"})
        self.assertEqual(load(self.write("r.json", payload)), {"aaa"})

    def test_report_without_fingerprints_is_rejected(self):
        path = self.write("old.json", {"files": [{"findings": [{"status": "confirmed"}]}]})
        with self.assertRaises(BaselineError):
            load(path)

    def test_sarif_report_is_rejected(self):
        path = self.write("report.sarif", {"version": "2.1.0", "runs": []})
        with self.assertRaises(BaselineError):
            load(path)

    def test_clean_or_all_degraded_report_is_empty_baseline(self):
        clean = self.write("clean.json", {"files": [{"findings": []}]})
        degraded = self.write(
            "degraded.json",
            {
                "files": [
                    {
                        "findings": [
                            {"status": "degraded", "fingerprint": "aaa"},
                            {"status": "false_positive", "fingerprint": "bbb"},
                        ]
                    }
                ]
            },
        )
        self.assertEqual(load(clean), set())
        self.assertEqual(load(degraded), set())

    def test_build_file_round_trip_and_root(self):
        payload = build_file(
            {"a", "b"}, root="examples", generated_at="2026-11-30 12:00:00"
        )
        path = self.write("base.json", payload)
        self.assertEqual(load(path), {"a", "b"})
        self.assertEqual(load_with_root(path), ({"a", "b"}, "examples"))

    def test_dict_and_list_forms(self):
        self.assertEqual(
            load(self.write("d.json", {"fingerprints": ["a", 3, "", "b"]})),
            {"a", "b"},
        )
        self.assertEqual(load(self.write("l.json", ["x", None, "y"])), {"x", "y"})

    def test_invalid_json_and_missing_file(self):
        bad = self.dir / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        with self.assertRaises(BaselineError):
            load(bad)
        with self.assertRaises(BaselineError):
            load(self.dir / "missing.json")

    def test_build_file_is_sorted_and_has_no_source(self):
        payload = build_file(
            {"b", "a"}, root="/src", generated_at="2026-11-30 12:00:00"
        )
        self.assertEqual(payload["tool"], "sec-ai-baseline")
        self.assertEqual(payload["version"], 1)
        self.assertEqual(payload["fingerprints"], ["a", "b"])
        self.assertNotIn("os.system", json.dumps(payload))


class AnnotateTest(unittest.TestCase):
    def test_known_flag_and_fingerprint(self):
        code = "x = 1\n" + VULN_LINE + "\n"
        findings = [
            {"line": 2, "rule_id": "r", "vuln_type": "命令注入", "status": "confirmed"}
        ]
        expected = fingerprint("a.py", "r", "命令注入", VULN_LINE)

        annotate(findings, "a.py", code, {expected})

        self.assertEqual(findings[0]["fingerprint"], expected)
        self.assertTrue(findings[0]["known"])

    def test_unknown_finding_and_out_of_range_line(self):
        findings = [
            {"line": 99, "rule_id": "r", "vuln_type": "命令注入", "status": "confirmed"}
        ]

        annotate(findings, "a.py", "x = 1\n", set())

        self.assertFalse(findings[0]["known"])
        self.assertEqual(
            findings[0]["fingerprint"], fingerprint("a.py", "r", "命令注入", "")
        )

    def test_duplicate_lines_get_separate_occurrences(self):
        code = "x\nos.system(cmd)\ny\nos.system(cmd)\n"
        findings = [
            {"line": 2, "rule_id": "r", "vuln_type": "命令注入", "status": "confirmed"},
            {"line": 4, "rule_id": "r", "vuln_type": "命令注入", "status": "confirmed"},
        ]
        first = fingerprint("a.py", "r", "命令注入", "os.system(cmd)")

        annotate(findings, "a.py", code, {first})

        self.assertNotEqual(findings[0]["fingerprint"], findings[1]["fingerprint"])
        self.assertTrue(findings[0]["known"])
        self.assertFalse(findings[1]["known"])

    def test_line_numbering_follows_newlines(self):
        # semgrep 按 \n 计行；换页符不应把第 3 行算成第 4 行。
        code = "a\n\x0cb\nos.system(cmd)\n"
        findings = [
            {"line": 3, "rule_id": "r", "vuln_type": "命令注入", "status": "confirmed"}
        ]

        annotate(findings, "a.py", code, set())

        self.assertEqual(
            findings[0]["fingerprint"],
            fingerprint("a.py", "r", "命令注入", "os.system(cmd)"),
        )

    def test_credential_line_is_redacted_before_hashing(self):
        code = 'PASSWORD = "hunter2"\n'
        findings = [
            {"line": 1, "rule_id": "r", "vuln_type": "硬编码凭证", "status": "confirmed"}
        ]

        annotate(findings, "a.py", code, set())

        self.assertEqual(
            findings[0]["fingerprint"],
            fingerprint("a.py", "r", "硬编码凭证", 'PASSWORD = "***"'),
        )


if __name__ == "__main__":
    unittest.main()
