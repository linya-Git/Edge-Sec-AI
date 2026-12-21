"""桌面一键体验单测：报告生成辅助函数与帮助入口（不实际打开窗口）。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import gui
from engine import main as engine_main


class GuiHelpersTest(unittest.TestCase):
    def test_default_report_path_is_named_and_not_in_repo(self):
        path = gui.default_report_path()
        self.assertEqual(path.name, "sec-ai-demo.html")
        self.assertNotEqual(path.parent, Path.cwd())

    def test_run_demo_to_file_returns_report_and_writes_html(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "gui-demo.html"
            code, report, err = gui.run_demo_to_file(out)
            self.assertEqual(code, 0, err)
            self.assertIsNotNone(report)
            self.assertEqual(report["summary"]["domains"], 10)
            self.assertGreater(report["summary"]["findings"], 0)
            self.assertIn("Sec-AI", out.read_text(encoding="utf-8"))

    def test_gui_help_does_not_open_window(self):
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            with self.assertRaises(SystemExit) as ctx:
                engine_main.run(["gui", "--help"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("gui", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
