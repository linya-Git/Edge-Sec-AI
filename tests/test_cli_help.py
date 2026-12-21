"""命令行总览与帮助单测：命令发现、单个命令帮助、版本与拼写提示。"""
from __future__ import annotations

import contextlib
import io
import unittest

from engine import main as engine_main


def _run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = engine_main.main(argv)
    return code, out.getvalue(), err.getvalue()


class CliDiscoveryTest(unittest.TestCase):
    def test_no_args_prints_command_overview_as_usage_error(self):
        code, out, err = _run([])
        self.assertEqual(code, 2)
        self.assertIn("Edge Security AI V1.0", out)
        self.assertIn("域检测（只读离线）", out)
        for name in ("scan", "falco", "overview", "runpack", "doctor"):
            self.assertIn(name, out)
        self.assertEqual(err, "")

    def test_top_level_help_returns_ok(self):
        for argv in (["--help"], ["-h"], ["help"]):
            with self.subTest(argv=argv):
                code, out, err = _run(argv)
                self.assertEqual(code, 0, err)
                self.assertIn("python3 -m engine.main help <命令>", out)

    def test_command_help_shows_usage_and_safety_scope(self):
        code, out, err = _run(["help", "falco"])
        self.assertEqual(code, 0, err)
        self.assertIn("Falco 运行时告警导入", out)
        self.assertIn("不运行 Falco", out)
        self.assertIn("python3 -m engine.main falco --help", out)

    def test_unknown_help_topic_returns_usage(self):
        code, _, err = _run(["help", "nope"])
        self.assertEqual(code, 2)
        self.assertIn("未知帮助主题", err)

    def test_unknown_command_suggests_nearest_name(self):
        code, _, err = _run(["ovreview", "examples/sample-alerts.jsonl"])
        self.assertEqual(code, 2)
        self.assertIn("未知子命令", err)
        self.assertIn("overview", err)

    def test_version_flag(self):
        code, out, err = _run(["--version"])
        self.assertEqual(code, 0, err)
        self.assertIn("Edge Security AI V1.0", out)

    def test_plain_filename_still_goes_to_default_alert_mode(self):
        # 不存在的带扩展名文件不能被当成子命令，应继续走默认告警研判。
        code, _, err = _run(["not-a-command.jsonl"])
        self.assertEqual(code, 2)
        self.assertIn("文件不存在", err)
        self.assertNotIn("未知子命令", err)

    def test_existing_extensionless_file_is_not_a_command(self):
        code, _, err = _run(["examples"])
        self.assertNotIn("未知子命令", err)


if __name__ == "__main__":
    unittest.main()
