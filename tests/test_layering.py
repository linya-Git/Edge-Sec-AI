"""分层门禁：依赖方向只能单向向下，防止生产层反向依赖实验/脚本目录。

规则（2026-12-15 架构重构定稿）：
1. `engine/**` 任何模块都不得 import `bench` 或 `scripts`；
2. `engine/**` 只在组合入口（`engine/main.py`、`engine/cli/scan.py`）可以 import
   `codescan`；其余模块不得依赖代码漏洞线，避免生产管线被扫描器拖入；
3. `bench/**` 可以依赖 `engine`（评测调用生产代码），反向依赖见第 1 条。

门禁用 AST 扫描源码（含函数内延迟导入），另有一条运行期检查：导入研判层不得
把 `bench` / `sklearn` 拉进 `sys.modules`。
"""
from __future__ import annotations

import ast
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FORBIDDEN_ANYWHERE = ("bench", "scripts")
FORBIDDEN_OUTSIDE_MAIN = ("codescan",)
COMPOSITION_ENTRIES = {"engine/main.py", "engine/cli/scan.py"}


def imported_modules(path: Path) -> list[tuple[str, int]]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: list[tuple[str, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.append((node.module, node.lineno))
        elif isinstance(node, ast.Import):
            for alias in node.names:
                found.append((alias.name, node.lineno))
    return found


def violations(root: Path) -> list[str]:
    out: list[str] = []
    engine = root / "engine"
    if not engine.exists():
        return out
    for path in sorted(engine.rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        for module, lineno in imported_modules(path):
            top = module.split(".")[0]
            reason = ""
            if top in FORBIDDEN_ANYWHERE:
                reason = f"engine 不得依赖 {top}"
            elif top in FORBIDDEN_OUTSIDE_MAIN and rel not in COMPOSITION_ENTRIES:
                reason = f"只有 {sorted(COMPOSITION_ENTRIES)} 可以依赖 {top}"
            if reason:
                out.append(f"{rel}:{lineno} import {module}（{reason}）")
    return out


class LayeringTest(unittest.TestCase):
    def test_engine_has_no_upward_dependencies(self):
        found = violations(ROOT)
        self.assertEqual(found, [], "依赖方向被破坏：\n" + "\n".join(found))

    def test_gate_detects_a_planted_violation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "engine").mkdir()
            (root / "engine" / "bad.py").write_text(
                "from bench.spike.gbdt.classifier import GBDTAdjudicator\n",
                encoding="utf-8",
            )
            self.assertTrue(violations(root))

    def test_composition_entries_may_use_codescan(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "engine").mkdir()
            (root / "engine" / "cli").mkdir()
            for rel in ("main.py", "cli/scan.py"):
                (root / "engine" / rel).write_text(
                    "def f():\n    from codescan.cli import run\n    return run\n",
                    encoding="utf-8",
                )
            self.assertEqual(violations(root), [])

    def test_core_module_may_not_use_codescan(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "engine").mkdir()
            (root / "engine" / "pipeline.py").write_text(
                "from codescan.cli import run\n", encoding="utf-8"
            )
            self.assertTrue(violations(root))

    def test_importing_adjudicator_pulls_neither_bench_nor_sklearn(self):
        code = (
            "import sys\n"
            "import engine.adjudicate.adjudicator\n"
            "print(sorted(m for m in ('bench', 'sklearn') if m in sys.modules))\n"
        )
        out = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True, text=True, check=True, cwd=ROOT,
        )
        self.assertEqual(out.stdout.strip(), "[]", out.stdout)


if __name__ == "__main__":
    unittest.main()