"""一键体验（demo）单测：内置示例汇总、报告落盘、JSON 输出与帮助入口。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main


def _run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = engine_main.main(argv)
    return code, out.getvalue(), err.getvalue()


class DemoTest(unittest.TestCase):
    def test_demo_runs_all_domains_and_writes_report(self):
        with tempfile.TemporaryDirectory() as td:
            html_path = Path(td) / "demo.html"
            code, out, err = _run(["demo", "--out-html", str(html_path)])
            self.assertEqual(code, 0, err)
            self.assertIn("演示完成：10 个域", out)
            self.assertIn("条候选发现（UNCONFIRMED）", out)
            self.assertIn(f"报告：{html_path}", out)
            self.assertNotIn("说明：以上", out)
            page = html_path.read_text(encoding="utf-8")
            self.assertIn("Sec-AI", page)
            self.assertIn("跨域统一报告", page)

    def test_demo_json_is_machine_readable(self):
        with tempfile.TemporaryDirectory() as td:
            html_path = Path(td) / "demo.html"
            code, out, err = _run([
                "demo", "--json", "--out-html", str(html_path),
            ])
            self.assertEqual(code, 0, err)
            report = json.loads(out)
            self.assertEqual(report["summary"]["domains"], 10)
            self.assertGreater(report["summary"]["findings"], 0)
            self.assertIn("报告已写入", err)
            self.assertTrue(html_path.exists())

    def test_help_demo_mentions_one_command_experience(self):
        code, out, err = _run(["help", "demo"])
        self.assertEqual(code, 0, err)
        self.assertIn("一键体验", out)
        self.assertIn("python3 -m engine demo", out)

    def test_overview_puts_demo_first(self):
        code, out, err = _run([])
        self.assertEqual(code, 2)
        self.assertIn("第一次使用：python3 -m engine demo", out)
        self.assertIn("demo", out)


if __name__ == "__main__":
    unittest.main()
