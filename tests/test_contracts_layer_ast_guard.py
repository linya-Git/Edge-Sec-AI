"""V1.x 契约/策略/账本/证据/连接器层的 AST 门禁：不得具备执行能力。

红线（CLAUDE.md/AGENTS.md）：处置不执行、AI 不能直接执行工具。这些层只做判断、
映射、校验与只读接入，绝不能调用 `subprocess` / `os.system` / `os.popen` /
`eval` / `exec` / 动态导入等执行手段。

与处置层门禁（test_respond_ast_guard）的差异：本层允许 `import os`（store 用
`os.open`/`os.fchmod` 做安全落盘），但仍禁止从 os 直接导入执行类函数，也禁止
任何执行调用，避免 `from os import system` 这类绕过。
"""
from __future__ import annotations

import ast
import unittest
from pathlib import Path

import engine.connectors
import engine.contracts
import engine.evidence
import engine.findings
import engine.policy

LAYER_PACKAGES = (
    engine.contracts,
    engine.policy,
    engine.findings,
    engine.evidence,
    engine.connectors,
)

FORBIDDEN_IMPORTS = {"subprocess", "pty", "ctypes", "multiprocessing", "importlib"}
FORBIDDEN_OS_NAMES = {
    "system",
    "popen",
    "fork",
    "forkpty",
    "posix_spawn",
    "posix_spawnp",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnv",
    "spawnve",
    "spawnvp",
    "spawnvpe",
}
FORBIDDEN_CALLS = {
    "eval",
    "exec",
    "compile",
    "__import__",
    "os.system",
    "os.popen",
    "os.fork",
    "os.forkpty",
    "os.posix_spawn",
    "os.posix_spawnp",
    "os.exec",
    "os.execl",
    "os.execle",
    "os.execlp",
    "os.execlpe",
    "os.execv",
    "os.execve",
    "os.execvp",
    "os.execvpe",
    "os.spawnl",
    "os.spawnle",
    "os.spawnlp",
    "os.spawnlpe",
    "os.spawnv",
    "os.spawnve",
    "os.spawnvp",
    "os.spawnvpe",
}


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _call_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _layer_files():
    for package in LAYER_PACKAGES:
        directory = Path(package.__file__).parent
        for path in sorted(directory.glob("*.py")):
            yield package.__name__, path


def scan_source(text: str) -> list[str]:
    """扫描一段源码，返回违反执行禁令的说明列表（空表示干净）。"""
    violations: list[str] = []
    tree = ast.parse(text)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in FORBIDDEN_IMPORTS:
                    violations.append(f"import {root}")
        elif isinstance(node, ast.ImportFrom):
            if node.module == "os":
                for alias in node.names:
                    if alias.name in FORBIDDEN_OS_NAMES:
                        violations.append(f"from os import {alias.name}")
            elif node.module:
                root = node.module.split(".")[0]
                if root in FORBIDDEN_IMPORTS:
                    violations.append(f"from {root} import ...")
        elif isinstance(node, ast.Call):
            name = _call_name(node.func)
            if name in FORBIDDEN_CALLS:
                violations.append(f"call {name}")
    return violations


class ContractsLayerAstGuardTest(unittest.TestCase):
    def test_layer_has_files(self):
        names = {path.name for _, path in _layer_files()}
        self.assertIn("store.py", names)
        self.assertIn("plan_gate.py", names)
        self.assertIn("ledger.py", names)
        self.assertIn("book.py", names)
        self.assertIn("assets.py", names)

    def test_no_execution_primitives_in_layer(self):
        for package_name, path in _layer_files():
            with self.subTest(module=f"{package_name}/{path.name}"):
                violations = scan_source(path.read_text(encoding="utf-8"))
                self.assertEqual(violations, [], f"{path.name} 出现执行原语：{violations}")

    def test_guard_detects_violations(self):
        # 反向用例：确认门禁不是永远通过。
        bad = (
            "import subprocess\n"
            "import os\n"
            "from os import system\n"
            "os.system('id')\n"
            "eval('1')\n"
        )
        violations = scan_source(bad)
        self.assertTrue(violations)
        joined = " ".join(violations)
        self.assertIn("subprocess", joined)
        self.assertIn("from os import system", joined)
        self.assertIn("os.system", joined)
        self.assertIn("eval", joined)


if __name__ == "__main__":
    unittest.main()
