"""服务端目录扫描单测：根目录白名单、限制夹紧、逐文件失败隔离与汇总。"""
from __future__ import annotations

import os
import tempfile
import time
import unittest
from dataclasses import dataclass
from pathlib import Path
from unittest import mock

from codescan.dirscan import (
    HARD_MAX_FILES,
    HARD_MAX_FILE_BYTES,
    HARD_MAX_FINDINGS,
    HARD_MAX_SECONDS,
    HARD_MAX_TOTAL_BYTES,
    DirScanError,
    DirScanLease,
    build_analyzer,
    iter_results,
    make_plan,
    parse_limits,
    parse_roots,
    resolve_root,
    summarize_results,
)
from codescan.pipeline import Analysis


@dataclass(frozen=True)
class Finding:
    vuln_type: str = "命令注入"
    line: int = 1
    end_line: int = 1
    severity: str = "ERROR"
    rule_id: str = "py-command-injection"
    snippet: str = "1 | os.system(cmd)"
    message: str = "检测到命令注入"


@dataclass(frozen=True)
class JudgeResult:
    verdict: bool | None = True
    latency_ms: int = 5
    note: str = ""
    degraded: bool = False


class FakeScanner:
    def __init__(self, findings=()):
        self.findings = list(findings)
        self.calls = 0

    def scan(self, code, language="python"):
        self.calls += 1
        return list(self.findings), 3.0


class FakeJudge:
    def __init__(self):
        self.calls = 0

    def __call__(self, vuln_type, snippet):
        self.calls += 1
        return JudgeResult(True)


class RootsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = self.base / "app"
        self.root.mkdir()
        self.other = self.base / "other"
        self.other.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def test_parse_roots_accepts_existing_absolute_dirs(self):
        value = os.pathsep.join([str(self.root), str(self.other), str(self.root)])

        roots = parse_roots(value)

        self.assertEqual(roots, (self.root.resolve(), self.other.resolve()))

    def test_parse_roots_rejects_relative_missing_and_fs_root(self):
        with self.assertRaisesRegex(DirScanError, "绝对路径"):
            parse_roots("relative/path")
        with self.assertRaisesRegex(DirScanError, "不可用"):
            parse_roots(str(self.base / "missing"))
        with self.assertRaisesRegex(DirScanError, "根目录"):
            parse_roots(os.path.abspath(os.sep))

    def test_empty_config_disables(self):
        self.assertEqual(parse_roots(None), ())
        self.assertEqual(parse_roots(""), ())

    def test_resolve_root_inside_and_subdir(self):
        roots = (self.root.resolve(),)
        sub = self.root / "pkg"
        sub.mkdir()

        self.assertEqual(resolve_root(str(self.root), roots), (self.root.resolve(), "app"))
        self.assertEqual(
            resolve_root(str(sub), roots), (sub.resolve(), "app/pkg")
        )

    def test_resolve_root_rejects_outside_and_relative(self):
        roots = (self.root.resolve(),)
        sibling = self.base / "app2"
        sibling.mkdir()

        with self.assertRaisesRegex(DirScanError, "允许范围"):
            resolve_root(str(self.other), roots)
        with self.assertRaisesRegex(DirScanError, "允许范围"):
            resolve_root(str(sibling), roots)
        with self.assertRaisesRegex(DirScanError, "绝对路径"):
            resolve_root("pkg", roots)
        with self.assertRaisesRegex(DirScanError, "缺少 root"):
            resolve_root("", roots)

    def test_resolve_root_rejects_symlink_escape(self):
        roots = (self.root.resolve(),)
        link = self.root / "escape"
        try:
            link.symlink_to(self.other, target_is_directory=True)
        except OSError:
            self.skipTest("当前平台不支持创建符号链接")

        with self.assertRaisesRegex(DirScanError, "允许范围"):
            resolve_root(str(link), roots)

    def test_resolve_root_without_roots_is_refused(self):
        with self.assertRaisesRegex(DirScanError, "SECAI_SCAN_ROOTS"):
            resolve_root(str(self.root), ())

    def test_unknown_user_home_is_a_clean_error(self):
        for func in (resolve_root, parse_roots):
            with self.subTest(func=func.__name__):
                with self.assertRaises(DirScanError):
                    if func is resolve_root:
                        func("~secai_no_such_user_9f3a/x", (self.root.resolve(),))
                    else:
                        func("~secai_no_such_user_9f3a/x")

    def test_resolve_root_rejects_nul_and_bad_surrogate(self):
        roots = (self.root.resolve(),)
        for bad in (str(self.root) + "\x00", str(self.root) + "\ud800"):
            with self.subTest(value=repr(bad)):
                with self.assertRaises(DirScanError) as ctx:
                    resolve_root(bad, roots)
                # 错误文本不回显非法请求串，避免编码响应时二次失败。
                self.assertNotIn("\x00", str(ctx.exception))
                self.assertNotIn("\ud800", str(ctx.exception))


class LimitsTest(unittest.TestCase):
    def test_defaults(self):
        self.assertEqual(
            parse_limits({}),
            {
                "max_files": 200,
                "max_file_bytes": 200_000,
                "max_total_bytes": 20_000_000,
                "max_findings": 3,
                "max_seconds": 300,
            },
        )

    def test_custom_default_findings_and_hard_caps(self):
        self.assertEqual(parse_limits({}, default_findings=7)["max_findings"], 7)
        self.assertEqual(parse_limits({}, default_findings=99)["max_findings"], HARD_MAX_FINDINGS)

        limits = parse_limits(
            {
                "max_files": 10**9,
                "max_file_bytes": 10**9,
                "max_total_bytes": 10**9,
                "max_findings": 10**9,
                "max_seconds": 10**9,
            }
        )
        self.assertEqual(limits["max_files"], HARD_MAX_FILES)
        self.assertEqual(limits["max_file_bytes"], HARD_MAX_FILE_BYTES)
        self.assertEqual(limits["max_total_bytes"], HARD_MAX_TOTAL_BYTES)
        self.assertEqual(limits["max_findings"], HARD_MAX_FINDINGS)
        self.assertEqual(limits["max_seconds"], HARD_MAX_SECONDS)

    def test_rejects_bool_string_and_non_positive(self):
        for bad in (True, "10", 0, -1):
            with self.subTest(value=bad):
                with self.assertRaises(DirScanError):
                    parse_limits({"max_files": bad})


class LeaseTest(unittest.TestCase):
    def test_second_acquire_fails_until_release(self):
        lease = DirScanLease()
        token = lease.acquire(30)
        self.assertIsNotNone(token)
        self.assertIsNone(lease.acquire(30))
        lease.release(token)
        again = lease.acquire(30)
        self.assertIsNotNone(again)
        lease.release(again)

    def test_expiry_releases_and_stale_release_is_ignored(self):
        lease = DirScanLease()
        token = lease.acquire(0.05)
        time.sleep(0.2)
        self.assertFalse(lease.held)
        new = lease.acquire(30)
        self.assertIsNotNone(new)
        # 旧租约的迟到释放不能把新租约放掉。
        lease.release(token)
        self.assertTrue(lease.held)
        lease.release(new)
        self.assertFalse(lease.held)


class ResultsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "a.py").write_text("import os\nos.system(cmd)\n", encoding="utf-8")
        (self.root / "b.py").write_text("x = 1\n", encoding="utf-8")
        (self.root / "notes.txt").write_text("skip", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_iter_results_streams_each_file_and_isolates_errors(self):
        plan = make_plan(
            self.root, max_files=200, max_file_bytes=200_000, max_total_bytes=20_000_000
        )
        calls = []

        def analyze_one(code):
            calls.append(code)
            if "os.system" in code:
                raise RuntimeError("模型挂了")
            return Analysis(
                summary={
                    "total": 0,
                    "confirmed": 0,
                    "dropped": 0,
                    "degraded": 0,
                    "suppressed": 0,
                    "unjudged": 0,
                    "scan_ms": 4,
                },
                findings=[],
            )

        results = list(iter_results(plan, analyze_one))

        self.assertEqual([item["path"] for item in results], ["a.py", "b.py"])
        self.assertIn("分析失败", results[0]["error"])
        self.assertEqual(results[1]["summary"]["scan_ms"], 4)
        self.assertEqual(len(calls), 2)

    def test_read_error_is_reported_per_file(self):
        plan = make_plan(
            self.root, max_files=200, max_file_bytes=200_000, max_total_bytes=20_000_000
        )

        def fake_read(path, max_bytes, **kwargs):
            return None, "非 UTF-8 编码"

        with mock.patch("codescan.dirscan.read_source", side_effect=fake_read):
            results = list(iter_results(plan, lambda code: Analysis()))

        self.assertEqual([item["error"] for item in results], ["非 UTF-8 编码"] * 2)

    def test_time_budget_stops_and_marks_truncated(self):
        plan = make_plan(
            self.root, max_files=200, max_file_bytes=200_000, max_total_bytes=20_000_000
        )

        results = list(iter_results(plan, lambda code: Analysis(), max_seconds=0))

        self.assertEqual(results, [])
        self.assertTrue(plan.truncated)
        self.assertEqual(plan.skipped.get("time_limit"), 1)

    def test_file_outside_root_is_rejected_at_read_time(self):
        plan = make_plan(
            self.root, max_files=200, max_file_bytes=200_000, max_total_bytes=20_000_000
        )
        outside_dir = tempfile.TemporaryDirectory()
        self.addCleanup(outside_dir.cleanup)
        outside = Path(outside_dir.name) / "outside.py"
        outside.write_text("x = 1\n", encoding="utf-8")
        # 模拟收集后路径被换成指向根外的链接/挂载。
        plan.files[0] = type(plan.files[0])(
            path=outside, relative=plan.files[0].relative, size=4
        )

        results = list(iter_results(plan, lambda code: Analysis()))

        self.assertIn("不在扫描根目录内", results[0]["error"])

    def test_invalid_utf8_filename_is_sanitized(self):
        raw = os.path.join(os.fsencode(self.root), b"bad\xff.py")
        fd = os.open(raw, os.O_CREAT | os.O_WRONLY, 0o600)
        os.write(fd, b"x = 1\n")
        os.close(fd)
        plan = make_plan(
            self.root, max_files=200, max_file_bytes=200_000, max_total_bytes=20_000_000
        )

        results = list(iter_results(plan, lambda code: Analysis()))

        paths = [item["path"] for item in results]
        self.assertEqual(len(paths), len(results))
        for path in paths:
            path.encode("utf-8")  # 不再含孤立代理字符
        self.assertTrue(any("bad" in path for path in paths))

    def test_summarize_results_adds_counts(self):
        plan = make_plan(
            self.root, max_files=1, max_file_bytes=200_000, max_total_bytes=20_000_000
        )
        results = [
            {
                "path": "a.py",
                "summary": {
                    "total": 2,
                    "confirmed": 1,
                    "dropped": 1,
                    "degraded": 0,
                    "suppressed": 0,
                    "unjudged": 0,
                    "scan_ms": 5,
                },
            },
            {"path": "b.py", "error": "非 UTF-8 编码"},
        ]

        summary = summarize_results(plan, results, 42)

        self.assertEqual(summary["files"], 1)
        self.assertTrue(summary["truncated"])
        self.assertEqual(summary["errors"], 1)
        self.assertEqual(summary["total"], 2)
        self.assertEqual(summary["confirmed"], 1)
        self.assertEqual(summary["scan_ms"], 5)
        self.assertEqual(summary["total_ms"], 42)

    def test_build_analyzer_passes_max_findings(self):
        scanner = FakeScanner([Finding(), Finding()])
        judge = FakeJudge()
        analyze_one = build_analyzer(scanner=scanner, judge=judge, max_findings=1)

        analysis = analyze_one("import os\nos.system(cmd)\n")

        self.assertEqual(analysis.summary["confirmed"], 1)
        self.assertEqual(judge.calls, 1)


if __name__ == "__main__":
    unittest.main()
