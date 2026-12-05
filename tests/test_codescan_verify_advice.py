"""授权验证建议单测：五类覆盖、结构完整、载荷无害、返回副本。"""
from __future__ import annotations

import ast
import unittest
from pathlib import Path

from codescan.verify_advice import (
    DISCLAIMER,
    SCOPE,
    VULN_TYPES,
    verification_for,
)

# 只检查探针本身；说明文字里的“不要用 DROP / 不要写文件”是劝阻，不是载荷。
FORBIDDEN = (
    "rm ",
    "rm -",
    "curl",
    "wget",
    "ncat",
    "nc ",
    "bash",
    "sh -c",
    "chmod",
    "chown",
    "mkfifo",
    "shutdown",
    "reboot",
    "sleep(",
    "drop ",
    "delete ",
    "insert ",
    "update ",
    "truncate",
    "http://",
    "https://",
    "socket",
    "/etc/passwd",
    "os.system",
    "subprocess",
    "popen",
    "open(",
    "write(",
    "requests",
    "urllib",
    "ftp://",
    "kill ",
    "tee ",
    "> ",
    ">>",
)

# 精确钉住载荷：任何一条被改动都必须同时改这里，逼评审者重新确认无害性。
EXPECTED_PROBES = {
    "SQL注入": ("'", "1' AND '1'='1", "1' AND '1'='2"),
    "命令注入": (
        "; echo secai-probe-7f3a",
        "$(echo secai-probe-7f3a)",
        "| echo secai-probe-7f3a",
    ),
    "代码执行": ("1+1", '__import__("os").getcwd()', "1/0"),
    "硬编码凭证": (
        "密钥管理平台按该值只读检索",
        "版本历史与构建产物中检索该值（本地只读）",
    ),
    "不安全反序列化": (
        "{invalid",
        "!!python/object/apply:builtins.len [[1,2]]",
        "b\"cbuiltins\\nlen\\n(S'abc'\\ntR.\"",
    ),
}


class VerifyAdviceTest(unittest.TestCase):
    def test_all_standard_types_are_covered(self):
        self.assertEqual(
            VULN_TYPES,
            ("SQL注入", "命令注入", "代码执行", "硬编码凭证", "不安全反序列化"),
        )
        for vuln_type in VULN_TYPES:
            with self.subTest(vuln_type=vuln_type):
                advice = verification_for(vuln_type)
                self.assertIsNotNone(advice)
                self.assertEqual(advice["scope"], SCOPE)
                self.assertTrue(advice["title"])
                self.assertGreaterEqual(len(advice["steps"]), 3)
                self.assertGreaterEqual(len(advice["probes"]), 2)
                self.assertGreaterEqual(len(advice["cautions"]), 3)
                self.assertEqual(advice["disclaimer"], DISCLAIMER)
                for probe in advice["probes"]:
                    self.assertEqual(set(probe), {"probe", "expect"})
                    self.assertTrue(probe["probe"])
                    self.assertTrue(probe["expect"])

    def test_unknown_type_returns_none(self):
        self.assertIsNone(verification_for("SSRF"))
        self.assertIsNone(verification_for(""))

    def test_probes_are_pinned(self):
        for vuln_type in VULN_TYPES:
            probes = tuple(item["probe"] for item in verification_for(vuln_type)["probes"])
            with self.subTest(vuln_type=vuln_type):
                self.assertEqual(probes, EXPECTED_PROBES[vuln_type])

    def test_probes_are_benign(self):
        for vuln_type in VULN_TYPES:
            for probe in verification_for(vuln_type)["probes"]:
                lowered = probe["probe"].lower()
                for token in FORBIDDEN:
                    with self.subTest(vuln_type=vuln_type, probe=probe["probe"], token=token):
                        self.assertNotIn(token, lowered)

    def test_advice_is_a_fresh_copy(self):
        first = verification_for("命令注入")
        first["steps"].append("mutated")
        first["probes"][0]["probe"] = "mutated"
        first["cautions"].clear()

        second = verification_for("命令注入")

        self.assertNotIn("mutated", second["steps"])
        self.assertNotEqual(second["probes"][0]["probe"], "mutated")
        self.assertTrue(second["cautions"])

    def test_texts_state_authorization_and_no_automation(self):
        for vuln_type in VULN_TYPES:
            advice = verification_for(vuln_type)
            blob = " ".join([advice["scope"], *advice["cautions"]])
            with self.subTest(vuln_type=vuln_type):
                self.assertIn("授权", blob)
                self.assertIn("不内置自动化攻击", advice["disclaimer"])

    def test_module_is_pure_data(self):
        """红线 5：建议模块不导入网络/进程/子进程能力，只提供文本。"""
        source = Path(__file__).resolve().parent.parent / "codescan" / "verify_advice.py"
        tree = ast.parse(source.read_text(encoding="utf-8"))
        imported = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported += [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                imported.append(node.module or "")
        self.assertEqual(imported, ["__future__"])


if __name__ == "__main__":
    unittest.main()
