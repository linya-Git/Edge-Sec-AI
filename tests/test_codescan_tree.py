"""目录收集单测：排除目录、符号链接、大小与数量上限、确定顺序。"""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from codescan.tree import TreeError, collect_python_files, read_source


class TreeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, relative: str, content: str = "x = 1\n") -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def test_read_source_accepts_bom_and_rejects_growth(self):
        path = self.root / "bom.py"
        path.write_bytes(b"\xef\xbb\xbfx = 1\n")

        self.assertEqual(read_source(path, 100), ("x = 1\n", None))
        self.assertIn("变大", read_source(path, 2)[1])

    def test_read_source_rejects_invalid_utf8_and_directory(self):
        path = self.root / "bad.py"
        path.write_bytes(b"\xff\xfe\x00")
        self.assertEqual(read_source(path, 100), (None, "非 UTF-8 编码"))
        self.assertEqual(read_source(self.root, 100), (None, "不是普通文件"))

    def test_read_source_rejects_non_regular_files_without_blocking(self):
        fifo = self.root / "pipe.py"
        try:
            os.mkfifo(fifo)
        except (AttributeError, OSError):
            self.skipTest("当前平台不支持 FIFO")

        # O_NONBLOCK 打开 + fstat 判断普通文件：没有写端也不会卡住。
        self.assertEqual(read_source(fifo, 100), (None, "不是普通文件"))
        plan = collect_python_files(self.root)
        self.assertEqual(plan.files, [])
        self.assertEqual(plan.skipped.get("not_regular"), 1)

    def test_read_source_rejects_replaced_file(self):
        path = self.write("swap.py", "x = 1\n")
        plan = collect_python_files(self.root)
        item = plan.files[0]
        replacement = self.write("other.py", "y = 2\n")
        os.replace(replacement, path)

        code, error = read_source(path, 100, expect=(item.dev, item.ino))

        self.assertIsNone(code)
        self.assertIn("被替换", error)

    def test_read_source_does_not_follow_symlink(self):
        target = self.write("target.py")
        link = self.root / "link.py"
        try:
            link.symlink_to(target)
        except OSError:
            self.skipTest("当前平台不支持创建符号链接")

        self.assertEqual(read_source(link, 100), (None, "符号链接，已跳过"))

    def test_collects_python_files_in_stable_order(self):
        self.write("b.py")
        self.write("a/z.py")
        self.write("a.py")
        self.write("notes.txt", "not python")

        plan = collect_python_files(self.root)

        self.assertEqual([f.relative for f in plan.files], ["a.py", "a/z.py", "b.py"])
        self.assertFalse(plan.truncated)
        self.assertEqual(plan.total_bytes, sum(f.size for f in plan.files))

    def test_excluded_directories_are_skipped(self):
        self.write("app.py")
        self.write("node_modules/lib.py")
        self.write(".venv/site.py")
        self.write("pkg/__pycache__/cached.py")

        plan = collect_python_files(self.root)

        self.assertEqual([f.relative for f in plan.files], ["app.py"])

    def test_symlinked_files_and_dirs_are_skipped(self):
        outside_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(outside_tmp.cleanup)
        outside = Path(outside_tmp.name)
        outside.joinpath("x.py").write_text("secret = 1\n", encoding="utf-8")
        os.symlink(outside.joinpath("x.py"), self.root / "link.py")
        os.symlink(outside, self.root / "linked_dir")
        self.write("real.py")

        plan = collect_python_files(self.root)

        self.assertEqual([f.relative for f in plan.files], ["real.py"])
        # 一个符号链接文件 + 一个符号链接目录，都要计数。
        self.assertEqual(plan.skipped.get("symlink"), 2)

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root 无视目录权限")
    def test_unreadable_directory_is_counted(self):
        blocked = self.root / "blocked"
        blocked.mkdir()
        (blocked / "x.py").write_text("x = 1\n", encoding="utf-8")
        self.write("ok.py")
        blocked.chmod(0o000)
        self.addCleanup(lambda: blocked.chmod(0o700) if blocked.exists() else None)

        plan = collect_python_files(self.root)

        self.assertEqual([f.relative for f in plan.files], ["ok.py"])
        self.assertEqual(plan.skipped.get("unreadable"), 1)

    def test_oversized_file_is_skipped(self):
        self.write("big.py", "x = 1\n" * 100)
        self.write("small.py")

        plan = collect_python_files(self.root, max_file_bytes=50)

        self.assertEqual([f.relative for f in plan.files], ["small.py"])
        self.assertEqual(plan.skipped.get("too_large"), 1)

    def test_file_cap_truncates_and_stays_sorted(self):
        for name in ("d.py", "c.py", "b.py", "a.py"):
            self.write(name)

        plan = collect_python_files(self.root, max_files=2)

        self.assertTrue(plan.truncated)
        self.assertEqual([f.relative for f in plan.files], ["a.py", "b.py"])

    def test_truncation_uses_sorted_paths_not_walk_order(self):
        self.write("z.py")
        self.write("a/a.py")

        plan = collect_python_files(self.root, max_files=1)

        self.assertTrue(plan.truncated)
        self.assertEqual([f.relative for f in plan.files], ["a/a.py"])

    def test_total_bytes_cap_truncates(self):
        for name in ("a.py", "b.py", "c.py"):
            self.write(name, "x=1\n")

        plan = collect_python_files(self.root, max_total_bytes=9)

        self.assertTrue(plan.truncated)
        self.assertEqual(len(plan.files), 2)
        self.assertLessEqual(plan.total_bytes, 9)

    def test_missing_or_non_directory_root_raises(self):
        with self.assertRaises(TreeError):
            collect_python_files(self.root / "nope")
        self.write("file.py")
        with self.assertRaises(TreeError):
            collect_python_files(self.root / "file.py")

    def test_invalid_limits_raise(self):
        with self.assertRaises(TreeError):
            collect_python_files(self.root, max_files=0)
        with self.assertRaises(TreeError):
            collect_python_files(self.root, max_total_bytes=0)

    def test_empty_directory_returns_empty_plan(self):
        plan = collect_python_files(self.root)

        self.assertEqual(plan.files, [])
        self.assertFalse(plan.truncated)

    def test_collect_goes_through_codetree_provider(self):
        from unittest import mock

        import codescan.tree as tree_module
        from engine.providers.codetree import CodeTreeProvider

        self.write("pkg/a.py")
        with mock.patch.object(
            tree_module, "CodeTreeProvider", wraps=CodeTreeProvider
        ) as spy:
            plan = collect_python_files(self.root)
        self.assertTrue(spy.called)
        self.assertEqual([f.relative for f in plan.files], ["pkg/a.py"])


if __name__ == "__main__":
    unittest.main()
