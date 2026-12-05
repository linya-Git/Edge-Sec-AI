"""处置审批 CLI 单测：子命令行为、不可执行边界。"""
import ast
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from engine.respond import cli as cli_module
from engine.respond.cli import main
from engine.respond.response import ActionPlan


def _plan_dict(**overrides) -> dict:
    plan = ActionPlan(
        action="block_ip",
        label="限时封禁源 IP",
        target="203.0.113.5",
        reason="多次失败认证",
        evidence=["规则命中：brute_force"],
        confidence="medium",
        risk="medium",
        level="L1",
        requires_approval=True,
        reversible=True,
        blast_radius="仅封禁该源 IP 的入站连接",
        rollback="iptables -D INPUT -s 203.0.113.5 -j DROP",
        commands=["iptables -I INPUT -s 203.0.113.5 -j DROP"],
    )
    data = plan.to_dict()
    data.update(overrides)
    return data


class CliTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store_dir = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def _run(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["--store-dir", self.store_dir, *args])
        return code, buf.getvalue()

    def _submit(self) -> str:
        # 输入文件必须写在 store 目录之外：PlanStore 扫描 store 目录下所有 *.json，
        # 把输入文件混进去会被当成一条记录读入，污染 list 结果。
        plan_file = Path(self._tmp.name) / "input" / "plan.json"
        plan_file.parent.mkdir(parents=True, exist_ok=True)
        plan_file.write_text(json.dumps(_plan_dict()), encoding="utf-8")
        _, out = self._run("submit", str(plan_file))
        return out.split("已提交：")[1].split("（")[0].strip()

    def test_submit_then_list_then_approve_then_execute(self):
        plan_id = self._submit()

        code, out = self._run("list")
        self.assertEqual(code, 0)
        self.assertIn(plan_id, out)

        code, out = self._run("approve", plan_id)
        self.assertEqual(code, 0)
        self.assertIn("approved", out)

        code, out = self._run("execute", plan_id)
        self.assertEqual(code, 0)
        self.assertIn("仍为干跑", out)

    def test_show_renders_detail(self):
        plan_id = self._submit()
        code, out = self._run("show", plan_id)
        self.assertEqual(code, 0)
        self.assertIn("203.0.113.5", out)
        self.assertIn("回滚", out)

    def test_decide_unknown_plan_reports_error(self):
        code, _ = self._run("approve", "unknown-id")
        self.assertEqual(code, 2)

    def test_illegal_transition_reports_error(self):
        plan_id = self._submit()
        code, _ = self._run("execute", plan_id)  # 未先 approve
        self.assertEqual(code, 2)

    def test_module_never_executes(self):
        tree = ast.parse(Path(cli_module.__file__).read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertFalse(imported & {"subprocess", "os", "pty"})


if __name__ == "__main__":
    unittest.main()
