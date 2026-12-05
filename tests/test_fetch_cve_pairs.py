"""CVE 修复对抓取器的纯函数单测（不联网、不调用 gh）。"""
import unittest

from bench.finetune.fetch_cve_pairs import (
    CWE_TYPES,
    is_candidate_path,
    map_type,
    matches_hint,
    parse_commit_url,
    parse_patch_lines,
)


class MapTypeTest(unittest.TestCase):
    def test_single_hit(self):
        self.assertEqual(map_type(["CWE-89"]), ("SQL注入", ["CWE-89"]))

    def test_multiple_types_return_none(self):
        vuln_type, _ = map_type(["CWE-89", "CWE-78"])
        self.assertIsNone(vuln_type)

    def test_unknown_cwe(self):
        vuln_type, _ = map_type(["CWE-1234"])
        self.assertIsNone(vuln_type)

    def test_cwe_map_size(self):
        self.assertEqual(len(CWE_TYPES), 11)
        from bench.finetune.fetch_cve_pairs import TYPE_ORDER
        self.assertEqual(len(TYPE_ORDER), 5)


class ParseCommitTest(unittest.TestCase):
    def test_parse(self):
        url = "https://github.com/foo/bar/commit/a1b2c3d4e5f6"
        self.assertEqual(parse_commit_url(url), ("foo", "bar", "a1b2c3d4e5f6"))

    def test_non_commit(self):
        self.assertIsNone(parse_commit_url("https://github.com/foo/bar"))

    def test_none(self):
        self.assertIsNone(parse_commit_url(None))


class PatchLinesTest(unittest.TestCase):
    def test_single_hunk(self):
        patch = "@@ -10,3 +10,4 @@\n context\n-removed\n+added\n kept"
        old, new = parse_patch_lines(patch)
        self.assertEqual(old, [11])
        self.assertEqual(new, [11])

    def test_no_patch(self):
        old, new = parse_patch_lines("")
        self.assertEqual((old, new), ([], []))

    def test_off_by_one_fixed(self):
        patch = "@@ -1,2 +1,2 @@\n context\n-x\n+y"
        old, new = parse_patch_lines(patch)
        self.assertEqual(old, [2])
        self.assertEqual(new, [2])

    def test_no_newline_marker_ignored(self):
        patch = "@@ -1,1 +1,1 @@\n-x\n\\ No newline at end of file"
        old, _ = parse_patch_lines(patch)
        self.assertEqual(old, [1])

    def test_multiple_hunks(self):
        old, _ = parse_patch_lines("@@ -1,1 +1,1 @@\n-x\n@@ -5,1 +5,1 @@\n-z")
        self.assertIn(1, old)
        self.assertIn(5, old)


class PathFilterTest(unittest.TestCase):
    def test_python_file(self):
        self.assertTrue(is_candidate_path("src/main.py"))

    def test_test_file_rejected(self):
        self.assertFalse(is_candidate_path("tests/test_x.py"))
        self.assertFalse(is_candidate_path("src/test_x.py"))
        self.assertFalse(is_candidate_path("conftest.py"))

    def test_docs_rejected(self):
        self.assertFalse(is_candidate_path("docs/guide.py"))

    def test_non_python_rejected(self):
        self.assertFalse(is_candidate_path("src/main.js"))


class HintTest(unittest.TestCase):
    def test_sql_hint(self):
        self.assertTrue(matches_hint("SQL注入", "Remote SQL injection in login"))
        self.assertFalse(matches_hint("SQL注入", "performance improved"))


if __name__ == "__main__":
    unittest.main()
