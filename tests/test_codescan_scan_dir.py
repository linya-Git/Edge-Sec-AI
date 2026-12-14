"""目录扫描 CLI 单测：报告落盘、只读边界、退出码、降级。"""
from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from scripts.scan_dir import _read_source, _scan_dir_for, build_parser, run
from codescan.scanner import rules_digest

VULN = 'import os\n\n\ndef f(cmd):\n    os.system(cmd)\n'
SAFE = 'import os\n\n\nos.system("ls")\n'


@contextlib.contextmanager
def _chdir(path):
    """切目录并保证退出时还原。contextlib.chdir 是 3.11 才加的，CI 还跑 3.10。"""
    old = os.getcwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(old)


@dataclass(frozen=True)
class Finding:
    vuln_type: str = "命令注入"
    line: int = 5
    end_line: int = 5
    severity: str = "ERROR"
    rule_id: str = "py-command-injection"
    snippet: str = "5 | os.system(cmd)"
    message: str = "外部输入进入命令"


@dataclass(frozen=True)
class JudgeResult:
    verdict: bool | None
    latency_ms: int = 3
    note: str = ""
    degraded: bool = False


class FakeScanner:
    def scan(self, code, language="python"):
        if "os.system(cmd)" in code:
            return [Finding()], 4.0
        return [], 2.0

    def rule_count(self):
        return 15

    def rule_files(self):
        return []


class FakeJudge:
    def __init__(self, verdict=True):
        self.verdict = verdict
        self.calls = 0

    def __call__(self, vuln_type, snippet):
        self.calls += 1
        return JudgeResult(self.verdict)


class ScanDirTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "src"
        self.root.mkdir()
        self.out_dir = Path(self.tmp.name) / "out"
        self.out_dir.mkdir()
        (self.root / "a.py").write_text(VULN, encoding="utf-8")
        (self.root / "b.py").write_text(SAFE, encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def args(self, *extra):
        return build_parser().parse_args([str(self.root), *extra])

    _DEFAULT = object()

    def execute(self, *extra, judge=_DEFAULT, explain=None, **kwargs):
        args = self.args(*extra)
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = run(
                args,
                scanner=FakeScanner(),
                judge=FakeJudge() if judge is self._DEFAULT else judge,
                retrieve=lambda vuln_type: None,
                explain=explain,
                model_name="test-model",
                now=datetime(2026, 11, 30, 12, 0, 0),
                **kwargs,
            )
        return code, stdout.getvalue(), stderr.getvalue()

    def test_writes_markdown_report(self):
        out = self.out_dir / "report.md"

        code, stdout, _ = self.execute("--out", str(out), "--quiet")

        self.assertEqual(code, 0)
        text = out.read_text(encoding="utf-8")
        self.assertIn("# Sec-AI 目录扫描报告", text)
        self.assertIn("第 5 行（已确认）", text)
        self.assertIn("test-model", text)
        self.assertIn("确认 1", stdout)
        self.assertEqual(out.stat().st_mode & 0o777, 0o640)

    def test_json_format_by_suffix(self):
        out = self.out_dir / "report.json"

        code, _, _ = self.execute("--out", str(out), "--quiet")

        self.assertEqual(code, 0)
        payload = __import__("json").loads(out.read_text(encoding="utf-8"))
        self.assertEqual(payload["summary"]["confirmed"], 1)
        self.assertEqual(payload["files"][0]["path"], "a.py")

    def test_model_false_positive_counted_separately_from_undecidable(self):
        out = self.out_dir / "report.json"

        code, _, _ = self.execute(
            "--out", str(out), "--quiet", judge=FakeJudge(verdict=False)
        )

        self.assertEqual(code, 0)
        summary = json.loads(out.read_text(encoding="utf-8"))["summary"]
        self.assertEqual(summary["false_positive"], 1)
        self.assertEqual(summary["dropped"], 0)
        self.assertEqual(summary["confirmed"], 0)

    def test_html_format_by_suffix(self):
        out = self.out_dir / "report.html"

        code, _, _ = self.execute("--out", str(out), "--quiet")

        self.assertEqual(code, 0)
        text = out.read_text(encoding="utf-8")
        self.assertIn("<!DOCTYPE html>", text)
        self.assertIn("已确认", text)
        self.assertNotIn("<script", text)

    def test_sarif_format_by_suffix(self):
        out = self.out_dir / "report.sarif"

        code, _, _ = self.execute("--out", str(out), "--quiet")

        self.assertEqual(code, 0)
        payload = json.loads(out.read_text(encoding="utf-8"))
        run = payload["runs"][0]
        self.assertEqual(payload["version"], "2.1.0")
        self.assertEqual(len(run["results"]), 1)
        self.assertEqual(run["results"][0]["level"], "error")
        self.assertEqual(
            run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"][
                "uri"
            ],
            "a.py",
        )
        self.assertNotIn("os.system(cmd)", json.dumps(payload))

    def test_refuses_report_inside_scanned_tree(self):
        out = self.root / "report.md"

        code, _, stderr = self.execute("--out", str(out))

        self.assertEqual(code, 2)
        self.assertIn("只读分析", stderr)
        self.assertFalse(out.exists())

    def test_existing_report_needs_force(self):
        out = self.out_dir / "report.md"
        out.write_text("old", encoding="utf-8")

        code, _, stderr = self.execute("--out", str(out))
        self.assertEqual(code, 2)
        self.assertIn("--force", stderr)

        code, _, _ = self.execute("--out", str(out), "--force")
        self.assertEqual(code, 0)
        self.assertIn("Sec-AI", out.read_text(encoding="utf-8"))

    def test_strict_returns_one_on_confirmed(self):
        out = self.out_dir / "report.md"

        code, _, _ = self.execute("--out", str(out), "--strict", "--quiet")

        self.assertEqual(code, 1)

    def test_no_llm_marks_degraded_without_calling_model(self):
        judge = FakeJudge()
        out = self.out_dir / "report.md"

        code, _, _ = self.execute("--out", str(out), "--no-llm", "--quiet", judge=None)

        self.assertEqual(code, 0)
        self.assertEqual(judge.calls, 0)
        self.assertIn("模型不可用", out.read_text(encoding="utf-8"))

    def test_strict_fails_when_no_llm_leaves_candidates_unjudged(self):
        out = self.out_dir / "report.md"

        code, _, stderr = self.execute(
            "--out", str(out), "--no-llm", "--strict", "--quiet", judge=None
        )

        # --strict 下「没判过」不能当作「没问题」：降级候选必须让 CI 失败。
        self.assertEqual(code, 1)
        self.assertIn("未完成判定", stderr)

    def test_explain_conflicts_with_no_llm(self):
        code, _, stderr = self.execute("--no-llm", "--explain", "--out", str(self.out_dir / "r.md"))

        self.assertEqual(code, 2)
        self.assertIn("--explain", stderr)

    def test_collect_only_lists_files(self):
        code, stdout, _ = self.execute("--collect-only")

        self.assertEqual(code, 0)
        self.assertIn("a.py", stdout)
        self.assertIn("共 2 个文件", stdout)
        self.assertEqual(list(self.out_dir.iterdir()), [])

    def test_unreadable_file_is_reported_and_exit_one(self):
        bad = self.root / "bad.py"
        bad.write_bytes(b"\xff\xfe\x00bad")
        out = self.out_dir / "report.md"

        code, _, _ = self.execute("--out", str(out), "--quiet")

        self.assertEqual(code, 1)
        self.assertIn("非 UTF-8", out.read_text(encoding="utf-8"))

    def test_empty_init_file_is_not_an_error(self):
        (self.root / "__init__.py").write_text("", encoding="utf-8")
        out = self.out_dir / "report.md"

        code, stdout, _ = self.execute("--out", str(out), "--quiet")

        self.assertEqual(code, 0)
        self.assertNotIn("执行错误 1", stdout)
        self.assertNotIn("执行错误：", out.read_text(encoding="utf-8"))

    def test_explain_adds_advice(self):
        out = self.out_dir / "report.md"

        code, _, _ = self.execute(
            "--out", str(out), "--explain", "--quiet",
            explain=lambda **kwargs: iter(["建议：改用参数化查询"]),
        )

        self.assertEqual(code, 0)
        self.assertIn("建议：改用参数化查询", out.read_text(encoding="utf-8"))

    def test_symlink_report_path_is_refused(self):
        target = self.out_dir / "target.md"
        target.write_text("keep", encoding="utf-8")
        link = self.out_dir / "link.md"
        link.symlink_to(target)

        code, _, stderr = self.execute("--out", str(link), "--force")

        self.assertEqual(code, 2)
        self.assertIn("符号链接", stderr)
        self.assertEqual(target.read_text(encoding="utf-8"), "keep")

    def test_default_output_inside_scanned_tree_is_refused(self):
        stderr = io.StringIO()
        args = build_parser().parse_args([str(self.root)])
        with _chdir(self.root), contextlib.redirect_stderr(stderr):
            code = run(args, scanner=FakeScanner(), judge=FakeJudge())

        self.assertEqual(code, 2)
        self.assertIn("只读分析", stderr.getvalue())
        self.assertEqual(list(self.root.glob("secai-report-*")), [])

    def test_unwritable_report_path_returns_usage_error(self):
        blocker = self.out_dir / "blocker"
        blocker.write_text("x", encoding="utf-8")

        code, _, stderr = self.execute("--out", str(blocker / "report.md"))

        self.assertEqual(code, 2)
        self.assertIn("无法写入报告", stderr)

    def test_scan_dir_falls_back_outside_scanned_tree(self):
        import os
        from unittest import mock

        inside = self.root / "data" / "tmp"
        inside.mkdir(parents=True)
        with mock.patch.dict(os.environ, {"SCAN_DIR": str(inside)}):
            chosen = _scan_dir_for(self.root)

        self.assertFalse(str(chosen).startswith(str(self.root)))
        self.assertTrue(chosen.is_dir())

    def test_missing_target_is_usage_error(self):
        args = build_parser().parse_args([str(self.root / "nope")])
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = run(args, scanner=FakeScanner(), judge=FakeJudge())

        self.assertEqual(code, 2)
        self.assertIn("目录不可用", stderr.getvalue())

    def test_truncation_notice_in_report(self):
        out = self.out_dir / "report.md"

        code, _, _ = self.execute("--out", str(out), "--max-files", "1", "--quiet")

        self.assertEqual(code, 0)
        self.assertIn("达到文件数或总大小上限", out.read_text(encoding="utf-8"))

    def test_baseline_marks_known_and_strict_passes(self):
        first = self.out_dir / "first.json"
        self.execute("--out", str(first), "--quiet")
        payload = json.loads(first.read_text(encoding="utf-8"))
        self.assertTrue(payload["files"][0]["findings"][0]["fingerprint"])

        second = self.out_dir / "second.md"
        code, stdout, _ = self.execute(
            "--baseline",
            str(first),
            "--strict",
            "--out",
            str(second),
            "--quiet",
        )

        self.assertEqual(code, 0)
        self.assertIn("已确认 · 已知", second.read_text(encoding="utf-8"))
        self.assertIn("新增 0 · 已知 1", stdout)

    def test_strict_with_baseline_fails_on_new_finding(self):
        baseline = self.out_dir / "baseline.json"
        baseline.write_text(
            json.dumps({"fingerprints": ["deadbeef"]}), encoding="utf-8"
        )

        code, stdout, _ = self.execute(
            "--baseline",
            str(baseline),
            "--strict",
            "--out",
            str(self.out_dir / "r.md"),
            "--quiet",
        )

        self.assertEqual(code, 1)
        self.assertIn("新增 1", stdout)

    def test_write_baseline_has_no_source(self):
        baseline = self.out_dir / "secai-baseline.json"

        code, stdout, _ = self.execute(
            "--out",
            str(self.out_dir / "r.md"),
            "--write-baseline",
            str(baseline),
            "--quiet",
        )

        self.assertEqual(code, 0)
        payload = json.loads(baseline.read_text(encoding="utf-8"))
        self.assertEqual(payload["tool"], "sec-ai-baseline")
        self.assertEqual(len(payload["fingerprints"]), 1)
        self.assertNotIn("os.system", baseline.read_text(encoding="utf-8"))
        self.assertEqual(baseline.stat().st_mode & 0o777, 0o640)
        self.assertIn("基线：", stdout)

    def test_missing_baseline_is_usage_error(self):
        code, _, stderr = self.execute(
            "--baseline",
            str(self.out_dir / "nope.json"),
            "--out",
            str(self.out_dir / "r.md"),
            "--quiet",
        )

        self.assertEqual(code, 2)
        self.assertIn("基线", stderr)

    def test_write_baseline_inside_scanned_tree_is_refused(self):
        code, _, stderr = self.execute(
            "--out",
            str(self.out_dir / "r.md"),
            "--write-baseline",
            str(self.root / "baseline.json"),
            "--quiet",
        )

        self.assertEqual(code, 2)
        self.assertIn("只读分析", stderr)
        self.assertFalse((self.root / "baseline.json").exists())

    def test_out_and_write_baseline_must_differ(self):
        target = self.out_dir / "same.json"

        code, _, stderr = self.execute(
            "--out",
            str(target),
            "--write-baseline",
            str(target),
            "--quiet",
        )

        self.assertEqual(code, 2)
        self.assertIn("同一个文件", stderr)
        self.assertFalse(target.exists())

    def test_existing_baseline_needs_force_before_scanning(self):
        target = self.out_dir / "baseline.json"
        target.write_text("{}", encoding="utf-8")

        code, _, stderr = self.execute(
            "--out",
            str(self.out_dir / "r.md"),
            "--write-baseline",
            str(target),
            "--quiet",
        )

        self.assertEqual(code, 2)
        self.assertIn("--force", stderr)
        self.assertEqual(target.read_text(encoding="utf-8"), "{}")

    def test_write_baseline_refuses_degraded_scan(self):
        from types import SimpleNamespace

        def degraded(vuln_type, snippet):
            return SimpleNamespace(
                verdict=None, latency_ms=1, note="模型不可用", degraded=True
            )

        code, _, stderr = self.execute(
            "--out",
            str(self.out_dir / "r.md"),
            "--write-baseline",
            str(self.out_dir / "baseline.json"),
            "--quiet",
            judge=degraded,
        )

        self.assertEqual(code, 2)
        self.assertIn("扫描不完整", stderr)
        self.assertFalse((self.out_dir / "baseline.json").exists())

    def test_write_baseline_refuses_truncated_scan(self):
        code, _, stderr = self.execute(
            "--max-files",
            "1",
            "--out",
            str(self.out_dir / "r.md"),
            "--write-baseline",
            str(self.out_dir / "baseline.json"),
            "--quiet",
        )

        self.assertEqual(code, 2)
        self.assertIn("扫描不完整", stderr)
        self.assertFalse((self.out_dir / "baseline.json").exists())

    def test_collect_only_rejects_baseline_flags(self):
        for extra in (
            ("--baseline", str(self.out_dir / "b.json")),
            ("--write-baseline", str(self.out_dir / "b.json")),
        ):
            code, _, stderr = self.execute("--collect-only", *extra)
            self.assertEqual(code, 2)
            self.assertIn("--collect-only", stderr)

    def test_force_keeps_report_permissions(self):
        out = self.out_dir / "report.md"
        out.write_text("old", encoding="utf-8")
        out.chmod(0o644)

        code, _, _ = self.execute("--out", str(out), "--force", "--quiet")

        self.assertEqual(code, 0)
        self.assertEqual(out.stat().st_mode & 0o777, 0o640)


class ReadSourceTest(unittest.TestCase):
    def test_symlink_is_not_followed(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "real.py"
            target.write_text("x = 1\n", encoding="utf-8")
            link = Path(tmp) / "link.py"
            link.symlink_to(target)

            code, error = _read_source(link, 1000)

        self.assertIsNone(code)
        self.assertIn("符号链接", error)

    def test_grown_file_is_rejected_before_full_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "big.py"
            path.write_text("x = 1\n" * 100, encoding="utf-8")

            code, error = _read_source(path, 10)

        self.assertIsNone(code)
        self.assertIn("变大", error)

    def test_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, error = _read_source(Path(tmp), 1000)

        self.assertIsNone(code)
        self.assertIn("不是普通文件", error)


class RulesDigestTest(unittest.TestCase):
    def test_digest_is_order_independent_and_content_sensitive(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "a.yaml"
            b = Path(tmp) / "b.yaml"
            a.write_text("rule a\n", encoding="utf-8")
            b.write_text("rule b\n", encoding="utf-8")

            first = rules_digest([a, b])
            second = rules_digest([b, a])
            self.assertEqual(first, second)
            self.assertEqual(len(first), 16)

            b.write_text("rule b changed\n", encoding="utf-8")
            self.assertNotEqual(first, rules_digest([a, b]))


if __name__ == "__main__":
    unittest.main()
