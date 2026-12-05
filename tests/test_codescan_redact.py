"""凭证掩码单测：同引号、嵌套另一种引号、多段引号与截断未闭合。"""
from __future__ import annotations

import unittest

from engine.ingest.redact import redact_quoted


class RedactQuotedTest(unittest.TestCase):
    def test_plain_value_is_masked(self):
        self.assertEqual(
            redact_quoted('PASSWORD = "hunter2"'), 'PASSWORD = "***"'
        )
        self.assertEqual(redact_quoted("TOKEN = 'abc123'"), "TOKEN = '***'")

    def test_other_quote_inside_value_is_masked(self):
        # Bandit 消息：值里含另一种引号，不能只掩到第一个同种引号。
        self.assertEqual(
            redact_quoted("Possible hardcoded password: 'pa'ss'"),
            'Possible hardcoded password: "***"',
        )
        self.assertEqual(
            redact_quoted("""PASSWORD = "pa'ss\""""), 'PASSWORD = "***"'
        )
        self.assertEqual(
            redact_quoted("""PASSWORD = 'pa"ss'"""), "PASSWORD = '***'"
        )

    def test_multiple_values_on_one_line_are_masked(self):
        self.assertEqual(
            redact_quoted('USER = "a"; PASSWORD = "b"'),
            'USER = "***"; PASSWORD = "***"',
        )

    def test_unclosed_quote_masks_to_end_of_line(self):
        self.assertEqual(
            redact_quoted("Possible hardcoded password: 'abc123"),
            'Possible hardcoded password: "***"',
        )
        self.assertEqual(
            redact_quoted("Possible hardcoded password: 'abc123\nnext line"),
            'Possible hardcoded password: "***"\nnext line',
        )

    def test_escaped_quote_stays_inside_value(self):
        self.assertEqual(
            redact_quoted(r'PASSWORD = "a\"b"'), 'PASSWORD = "***"'
        )

    def test_lines_without_quotes_are_unchanged(self):
        self.assertEqual(redact_quoted("password = os.getenv('X')").count("***"), 1)
        self.assertEqual(redact_quoted("no quotes here"), "no quotes here")
        self.assertEqual(redact_quoted(""), "")


if __name__ == "__main__":
    unittest.main()
