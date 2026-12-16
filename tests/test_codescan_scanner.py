"""扫描层单测：Bandit 解析、字面量抑制、双引擎合并（不依赖外部命令）。"""
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from codescan.scanner import (
    Finding,
    Scanner,
    ScannerError,
    merge_findings,
    parse_bandit_json,
    parse_semgrep_json,
)


def _finding(rule_id, vuln_type, line, severity="ERROR", engine="semgrep"):
    return Finding(
        rule_id=rule_id,
        vuln_type=vuln_type,
        severity=severity,
        message=f"{vuln_type} issue",
        line=line,
        end_line=line,
        snippet=f"{line:>4} | code",
        cwe="",
        engine=engine,
    )


class BanditParseTest(unittest.TestCase):
    SOURCE = "\n".join(
        [
            "import os",
            "def run(cmd):",
            '    os.system(cmd)',
            '    os.system("uptime")',
            '    os.system(f"ping {cmd}")',
            '    eval("1 + 1")',
            '    eval(cmd)',
        ]
    )

    def _payload(self, *items):
        return {"results": list(items)}

    @staticmethod
    def _item(test_id, line, severity="HIGH", cwe=78):
        return {
            "test_id": test_id,
            "test_name": "test",
            "issue_text": "test issue",
            "line_number": line,
            "line_range": [line, line],
            "issue_severity": severity,
            "issue_cwe": {"id": cwe},
        }

    def test_maps_to_canonical_type(self):
        findings = parse_bandit_json(
            self._payload(self._item("B608", 3, "MEDIUM", 89)), self.SOURCE
        )
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.vuln_type, "SQL注入")
        self.assertEqual(finding.severity, "WARNING")
        self.assertEqual(finding.cwe, "CWE-89")
        self.assertEqual(finding.engine, "bandit")

    def test_skips_unmapped_tests(self):
        findings = parse_bandit_json(
            self._payload(self._item("B101", 2)), self.SOURCE
        )
        self.assertEqual(findings, [])

    def test_suppresses_literal_calls(self):
        payload = self._payload(
            self._item("B605", 3),
            self._item("B605", 4),
            self._item("B605", 5),
            self._item("B307", 6),
            self._item("B307", 7),
        )
        findings = parse_bandit_json(payload, self.SOURCE)
        lines = sorted(f.line for f in findings)
        # 3=变量参数、5=f-string、7=变量参数保留；4、6 是纯字面量，抑制。
        self.assertEqual(lines, [3, 5, 7])

    def test_mixed_literal_and_dynamic_call_on_same_line_is_kept(self):
        source = 'import os\n\n\ndef f(cmd):\n    os.system("uptime"); os.system(cmd)\n'
        findings = parse_bandit_json(self._payload(self._item("B605", 5)), source)
        self.assertEqual(len(findings), 1, "同一行还有动态调用时不能按字面量抑制")

    def test_literal_call_with_keyword_argument_is_kept(self):
        source = 'import os\n\n\ndef f(cmd):\n    os.system(command="uptime")\n'
        findings = parse_bandit_json(self._payload(self._item("B605", 5)), source)
        self.assertEqual(len(findings), 1)

    def test_dangerous_eval_literal_is_kept(self):
        # eval 的常量参数本身就是待执行代码：含调用/属性的字面量不能当普通字面量抑制
        source = 'eval("__import__(\'os\').system(\'id\')")\n'
        findings = parse_bandit_json(self._payload(self._item("B307", 1)), source)
        self.assertEqual(len(findings), 1)

    def test_inert_eval_literal_is_suppressed(self):
        source = 'eval("1 + 1")\n'
        findings = parse_bandit_json(self._payload(self._item("B307", 1)), source)
        self.assertEqual(findings, [])

    def test_requires_results_key(self):
        with self.assertRaises(Exception):
            parse_bandit_json({}, self.SOURCE)


class SemgrepParseTest(unittest.TestCase):
    def test_normalize_rule_id(self):
        payload = {
            "results": [
                {
                    "check_id": "data.rules.semgrep.py-sql-injection",
                    "start": {"line": 4},
                    "end": {"line": 4},
                    "extra": {
                        "message": "sql",
                        "severity": "ERROR",
                        "metadata": {"vuln_type": "SQL注入"},
                    },
                }
            ]
        }
        findings = parse_semgrep_json(payload, "\n".join(["x"] * 10))
        self.assertEqual(findings[0].rule_id, "py-sql-injection")
        self.assertEqual(findings[0].engine, "semgrep")

    def test_missing_results_raises(self):
        with self.assertRaises(Exception):
            parse_semgrep_json({"errors": [{"message": "bad rules"}]}, "x")


class MergeTest(unittest.TestCase):
    def test_same_line_semgrep_wins(self):
        merged = merge_findings(
            [_finding("py-sql-injection", "SQL注入", 5)],
            [_finding("B608", "SQL注入", 5, "WARNING", engine="bandit")],
        )
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0].engine, "semgrep")

    def test_adjacent_same_type_cross_engine_dedup(self):
        merged = merge_findings(
            [_finding("py-sql-injection", "SQL注入", 19)],
            [_finding("B608", "SQL注入", 18, "WARNING", engine="bandit")],
        )
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0].line, 19)

    def test_different_types_adjacent_kept(self):
        merged = merge_findings(
            [_finding("py-sql-injection", "SQL注入", 19)],
            [_finding("B605", "命令注入", 18, engine="bandit")],
        )
        self.assertEqual(len(merged), 2)

    def test_canonical_type_beats_fallback(self):
        merged = merge_findings(
            [
                _finding("py-sql-injection", "SQL注入", 5, "WARNING"),
                _finding("B605", "安全风险", 5, engine="bandit"),
            ]
        )
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0].vuln_type, "SQL注入")


@unittest.skipUnless(
    importlib.util.find_spec("bandit") is not None, "bandit 未安装"
)
class InProcBanditTest(unittest.TestCase):
    SOURCE = 'import os\n\ndef run(host):\n    os.system("ping " + host)\n'

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.scanner = Scanner(rules_dir="data/rules", scan_dir=self.tmp.name)
        self.path = Path(self.tmp.name) / "sample.py"
        self.path.write_text(self.SOURCE, encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_inproc_finds_shell_injection(self):
        findings, error = self.scanner._run_bandit_inproc(self.path, self.SOURCE)
        self.assertIsNone(error)
        self.assertIn("命令注入", [f.vuln_type for f in findings])
        self.assertIn("B605", [f.rule_id for f in findings])

    def test_inproc_rejects_oversized_source(self):
        with mock.patch("codescan.scanner.BANDIT_INPROC_MAX_BYTES", 1):
            with self.assertRaises(ScannerError):
                self.scanner._run_bandit_inproc(self.path, self.SOURCE)

    def test_falls_back_to_cli_when_inproc_fails(self):
        with mock.patch.object(
            self.scanner, "_run_bandit_inproc", side_effect=RuntimeError("boom")
        ), mock.patch.object(
            self.scanner, "_run_bandit_cli", return_value=([], None)
        ) as cli:
            self.assertEqual(self.scanner._run_bandit(self.path, self.SOURCE), ([], None))
        cli.assert_called_once_with(self.path, self.SOURCE)


if __name__ == "__main__":
    unittest.main()
