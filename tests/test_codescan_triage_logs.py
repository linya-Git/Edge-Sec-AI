"""告警研判 CLI 单测：输入限制、报告渲染、退出码。"""
import json
import tempfile
import unittest
import unittest.mock
from datetime import datetime
from pathlib import Path

from codescan.triage import TriageResult
from scripts.triage_logs import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, build_parser, run


class FakeTriage:
    model = "fake-model"

    def __init__(self, verdicts=None):
        self.verdicts = verdicts or []
        self.calls = []

    def triage(self, alert_text, hint=""):
        self.calls.append((alert_text, hint))
        if self.verdicts:
            return self.verdicts.pop(0)
        return TriageResult(verdict="needs_review", summary="需人工复核")


class TriageCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = Path(self.tmp.name) / "report.json"

    def args(self, *extra, out=None):
        return build_parser().parse_args(
            ["-", "--out", str(out or self.out), "--quiet", *extra]
        )

    def test_json_report_and_hint(self):
        text = json.dumps([{"source": "sshd", "message": "Failed password for root"}])
        fake = FakeTriage([TriageResult(verdict="true_positive", summary="多次失败登录")])
        code = run(self.args(), stdin=text, triage=fake.triage)
        self.assertEqual(code, EXIT_FINDINGS)
        payload = json.loads(self.out.read_text())
        self.assertEqual(payload["total"], 1)
        self.assertEqual(payload["results"][0]["result"]["verdict"], "true_positive")
        self.assertIn("暴力破解", payload["results"][0]["hint"])
        self.assertIn("仅供参考", payload["disclaimer"])
        self.assertNotIn("hunter2", fake.calls[0][0])

    def test_no_llm_does_not_call_model(self):
        with unittest.mock.patch("codescan.llm.OllamaClient") as client:
            code = run(self.args("--no-llm"), stdin="plain alert")
        client.assert_not_called()
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(self.out.read_text())
        self.assertTrue(payload["results"][0]["result"]["degraded"])

    def test_strict_fails_on_needs_review(self):
        fake = FakeTriage([TriageResult(verdict="needs_review")])
        code = run(self.args("--strict"), stdin="alert", triage=fake.triage)
        self.assertEqual(code, EXIT_FINDINGS)

    def test_cap_and_truncation(self):
        fake = FakeTriage()
        code = run(
            self.args("--max-alerts", "1"),
            stdin="first\nsecond",
            triage=fake.triage,
        )
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(len(fake.calls), 1)
        payload = json.loads(self.out.read_text())
        self.assertTrue(payload["truncated"])

    def test_empty_input_is_usage_error(self):
        code = run(self.args(), stdin="  \n", triage=FakeTriage().triage)
        self.assertEqual(code, EXIT_USAGE)
        self.assertFalse(self.out.exists())

    def test_existing_report_requires_force(self):
        self.out.write_text("previous")
        code = run(self.args(), stdin="alert", triage=FakeTriage().triage)
        self.assertEqual(code, EXIT_USAGE)
        self.assertEqual(self.out.read_text(), "previous")

    def test_markdown_escapes_fences_and_tables(self):
        out = Path(self.tmp.name) / "report.md"
        args = build_parser().parse_args(["-", "--out", str(out), "--quiet"])
        code = run(
            args,
            stdin='{"source":"a|b","message":"```\\nmalicious"}',
            triage=FakeTriage([TriageResult(verdict="needs_review", summary="x|y")]).triage,
        )
        self.assertEqual(code, EXIT_OK)
        text = out.read_text()
        self.assertIn("````text", text)
        self.assertIn("a\\|b", text)
        self.assertIn("x\\|y", text)

    def test_markdown_report_has_disclaimer(self):
        out = Path(self.tmp.name) / "report.md"
        args = build_parser().parse_args(["-", "--out", str(out), "--quiet"])
        code = run(args, stdin="alert", triage=FakeTriage().triage)
        self.assertEqual(code, EXIT_OK)
        text = out.read_text()
        self.assertIn("需人工复核", text)
        self.assertIn("## 1.", text)


if __name__ == "__main__":
    unittest.main()
