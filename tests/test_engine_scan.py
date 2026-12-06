"""engine.main scan 子命令的接入测试：代码漏洞线 CLI 经 engine/main 转发能跑通。

背景：codescan 模块（代码漏洞线）此前只有 scripts/scan_dir.py 一个独立入口，
engine/main.py 只有防御研判线告警研判，两条线不共用一个 CLI。本次接入把代码漏洞线
目录扫描加成 engine.main 的 `scan` 子命令，共用研判后端（OllamaClient）。
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main


VULN = 'import os\n\n\ndef f(cmd):\n    os.system(cmd)\n'
SAFE = 'import os\n\n\nos.system("ls")\n'


class TestEngineMainScanSubcommand(unittest.TestCase):
    """python -m engine.main scan <dir> 能完成目录扫描并写报告。"""

    def _write_tree(self, root: Path) -> None:
        (root / "pkg").mkdir(parents=True)
        (root / "pkg" / "__init__.py").write_text("", encoding="utf-8")
        (root / "pkg" / "vuln.py").write_text(VULN, encoding="utf-8")
        (root / "pkg" / "safe.py").write_text(SAFE, encoding="utf-8")

    def test_scan_writes_json_report(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "target"
            self._write_tree(root)
            report = Path(td) / "report.json"

            code = engine_main.run(
                ["scan", str(root), "--out", str(report), "--format", "json", "--no-llm"]
            )

            # 0=成功无告警；1=成功有告警；都不是 2/其他错误码
            self.assertIn(code, (0, 1), f"expected 0 or 1, got {code}")
            self.assertTrue(report.exists(), "scan should write a report file")
            data = json.loads(report.read_text(encoding="utf-8"))
            # build_json 契约：tool/root/summary/files
            self.assertEqual(data["tool"], "sec-ai")
            self.assertIn("root", data)
            self.assertIn("files", data)
            self.assertIn("summary", data)
            # 至少命中一个文件（vuln.py 里有 os.system）
            self.assertTrue(
                any("vuln.py" in str(f.get("path", "")) for f in data["files"]),
                "expected vuln.py in files"
            )

    def test_scan_without_target_returns_usage(self):
        # argparse 对缺失 target 抛 SystemExit(2)，与 --help 行为一致
        with self.assertRaises(SystemExit) as ctx:
            engine_main.run(["scan"])
        self.assertEqual(ctx.exception.code, 2)

    def test_scan_help_does_not_require_target(self):
        # --help 应正常退出 0（argparse 会抛 SystemExit(0)），不进入扫描流程
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            with self.assertRaises(SystemExit) as ctx:
                engine_main.run(["scan", "--help"])
        self.assertEqual(ctx.exception.code, 0)
        # 帮助文本里应能看到 scan 用法
        self.assertIn("scan", buf.getvalue().lower())


if __name__ == "__main__":
    unittest.main()
