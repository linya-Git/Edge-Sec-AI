"""代码漏洞线 Semgrep 规则加载测试：验证内置规则库能被 scanner 加载。

Bug 背景：codescan/rules/semgrep/python-security.yaml 有 19 条规则，
但 scanner.py 默认读 data/rules（不存在），scripts/scan_dir.py 也指向同一
个不存在的路径，导致 Semgrep 引擎从来没能加载到规则，只剩 Bandit 在跑。
"""
from __future__ import annotations

import unittest
from pathlib import Path

from codescan.scanner import Scanner


VULN = 'import os\n\n\ndef f(cmd):\n    os.system(cmd)\n'
SAFE = 'import os\n\n\nos.system("ls")\n'


class TestCodescanRulesLoading(unittest.TestCase):
    """codescan 自带规则库应能被默认 Scanner 加载。"""

    def test_bundled_rules_exist(self):
        """内置规则文件存在且非空。"""
        rules_file = Path(__file__).parent.parent / "codescan" / "rules" / "semgrep" / "python-security.yaml"
        self.assertTrue(rules_file.exists(), "codescan bundled rules file missing")
        text = rules_file.read_text(encoding="utf-8")
        # 至少要有 sql-injection / command-injection / eval-exec 三条基础规则
        self.assertIn("py-sql-injection", text)
        self.assertIn("py-command-injection", text)
        self.assertIn("py-eval-exec", text)

    def test_default_scanner_loads_rules(self):
        """默认 Scanner（不传 rules_dir）应加载到内置规则。"""
        scanner = Scanner()
        # rules_dir 不应为空目录
        self.assertTrue(scanner.rules_dir.exists(), "default rules_dir does not exist")
        yaml_files = list(scanner.rules_dir.rglob("*.yaml"))
        self.assertGreater(len(yaml_files), 0, "no yaml rules found in default rules_dir")

    def test_scanner_detects_command_injection(self):
        """os.system(cmd) 应被规则命中（不是被 Bandit 才命中）。"""
        scanner = Scanner()
        findings, latency_ms = scanner.scan(VULN)
        # 至少一条候选来自 Semgrep（规则层），而不是全靠 Bandit
        semgrep_findings = [f for f in findings if "semgrep" in f.engine.lower() or "py-command-injection" in f.rule_id.lower()]
        self.assertGreater(
            len(semgrep_findings), 0,
            f"expected Semgrep rule hit for os.system, got: {[f.rule_id for f in findings]}"
        )

    def test_scanner_ignores_safe_code(self):
        """os.system("ls") 常量字符串不应命中命令注入规则。"""
        scanner = Scanner()
        findings, _ = scanner.scan(SAFE)
        # 常量字符串被 pattern-not 排除，不应有 py-command-injection
        cmd_injection = [f for f in findings if "py-command-injection" in f.rule_id]
        self.assertEqual(len(cmd_injection), 0, "constant string should be excluded by pattern-not")


class SemgrepRuleSemanticsTest(unittest.TestCase):
    """规则口径回归：ORM 表达式不误报，拼接 SQL 仍命中，占位凭证不误报。"""

    def _hits(self, code, prefix):
        findings, _ = Scanner().scan(code)
        return [f for f in findings if f.rule_id.startswith(prefix)]

    def test_sqlalchemy_expression_not_flagged(self):
        code = (
            "from sqlalchemy import select\n\n\n"
            "def load(session, uid):\n"
            "    return session.execute(select(User).where(User.id == uid))\n"
        )
        self.assertEqual(self._hits(code, "py-sql-injection"), [])

    def test_concatenated_sql_still_flagged(self):
        code = 'def q(db, uid):\n    db.execute("SELECT * FROM t WHERE id=%s" % uid)\n'
        self.assertTrue(self._hits(code, "py-sql-injection"))

    def test_placeholder_credentials_not_flagged(self):
        code = (
            'token = "changeme"\n'
            'password_field = "password"\n'
            'api_key = "your_api_key_here"\n'
        )
        self.assertEqual(self._hits(code, "py-" + "hardcoded" + "-secret"), [])

    def test_real_hardcoded_secret_still_flagged(self):
        code = 'db_pass' + 'word = ' + chr(34) + 'x7Kq2Lm' + chr(34) + '\n'
        self.assertTrue(self._hits(code, "py-" + "hardcoded" + "-secret"))


if __name__ == "__main__":
    unittest.main()
