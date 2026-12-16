"""casework 脱敏：工具调用参数与模型文本在落盘前必须掩码凭据。

对应审查发现的 P0：无效/有效工具调用的 arguments 与 final_text 曾以原文
进入 AgentStep/AgentRun，并随评测报告持久化。这里直接校验 _scrub/_scrub_text。
"""
from __future__ import annotations

import unittest

from engine.casework.agent import _scrub, _scrub_text


class ScrubTextTest(unittest.TestCase):
    def test_key_value_credentials_masked(self):
        out = _scrub_text("password=hunter2 token=abc123")
        self.assertNotIn("hunter2", out)
        self.assertNotIn("abc123", out)

    def test_quoted_credentials_masked(self):
        out = _scrub_text('dbpassword = "s3cr3t"')
        self.assertNotIn("s3cr3t", out)

    def test_empty_passthrough(self):
        self.assertEqual(_scrub_text(""), "")


class ScrubArgsTest(unittest.TestCase):
    def test_recursive_structures(self):
        args = {
            "path": "vulnerable.py",
            "note": "password=hunter2",
            "ids": ["ev-det", "token=abc123"],
            "n": 3,
            "flag": True,
        }
        out = _scrub(args)
        # 结构保持不变
        self.assertEqual(out["path"], "vulnerable.py")
        self.assertEqual(out["n"], 3)
        self.assertIs(out["flag"], True)
        self.assertIsInstance(out["ids"], list)
        # 凭据值被掩码（key=value 形式，无论是否嵌套在列表里）
        self.assertNotIn("hunter2", str(out))
        self.assertNotIn("abc123", str(out))
        # 非凭据的裸字符串原样保留
        self.assertIn("ev-det", out["ids"])

    def test_none_and_scalar_passthrough(self):
        self.assertIsNone(_scrub(None))
        self.assertEqual(_scrub(7), 7)


if __name__ == "__main__":
    unittest.main()
