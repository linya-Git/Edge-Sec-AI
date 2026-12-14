"""处置层硬约束的 AST 门禁：所有 engine/respond/*.py 都不得具备执行能力。

红线（CLAUDE.md/AGENTS.md）：处置只出干跑命令文本，不执行；不引入
`subprocess` / `os.system` / `os.popen` / `eval` / `exec` / 动态导入等执行手段。
这里对整层做参数化扫描，避免只保护某一个文件（此前 cli/response/store 各自
重复一份且只看 import，漏掉调用与新增文件）。
"""
from __future__ import annotations

import ast
import unittest
from pathlib import Path

import engine.respond

RESPOND_DIR = Path(engine.respond.__file__).parent
FORBIDDEN_IMPORTS = {"subprocess", "os", "pty", "ctypes", "multiprocessing", "importlib"}
FORBIDDEN_CALLS = {
    "eval",
    "exec",
    "compile",
    "__import__",
    "os.system",
    "os.popen",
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


def _module_files():
    return sorted(RESPOND_DIR.glob("*.py"))


class RespondAstGuardTest(unittest.TestCase):
    def test_respond_files_exist(self):
        names = {path.name for path in _module_files()}
        self.assertIn("store.py", names)
        self.assertIn("cli.py", names)
        self.assertIn("response.py", names)

    def test_no_execution_primitives_in_any_respond_module(self):
        for path in _module_files():
            with self.subTest(module=path.name):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            root = alias.name.split(".")[0]
                            self.assertNotIn(
                                root,
                                FORBIDDEN_IMPORTS,
                                f"{path.name} 不得导入 {root}",
                            )
                    elif isinstance(node, ast.ImportFrom):
                        if node.module:
                            root = node.module.split(".")[0]
                            self.assertNotIn(
                                root,
                                FORBIDDEN_IMPORTS,
                                f"{path.name} 不得从 {root} 导入",
                            )
                    elif isinstance(node, ast.Call):
                        name = _call_name(node.func)
                        self.assertNotIn(
                            name,
                            FORBIDDEN_CALLS,
                            f"{path.name} 出现禁止的执行调用：{name}",
                        )


if __name__ == "__main__":
    unittest.main()
