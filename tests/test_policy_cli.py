"""策略 CLI 测试：policy check 读取授权/任务 JSON，输出判定与退出码。"""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from engine.main import main


class PolicyCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def _write(self, name, data):
        path = self.dir / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return str(path)

    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def _auth(self, networks=None, **overrides):
        data = {
            "assets": ["asset-1"],
            "tools": ["trivy"],
            "window_start": "2026-12-14T00:00:00Z",
            "window_end": "2026-12-15T00:00:00Z",
        }
        if networks is not None:
            data["networks"] = networks
        data.update(overrides)
        return self._write("auth.json", data)

    def _plan(self, **overrides):
        data = {"action": "block_ip", "target": "10.0.0.5", "level": "L1", "risk": "medium"}
        data.update(overrides)
        return self._write("plan.json", data)

    def _task(self, **overrides):
        data = {"tool": "trivy", "asset_id": "asset-1", "action_class": "read_only"}
        data.update(overrides)
        return self._write("task.json", data)

    def test_allowed_exits_zero(self):
        code, out, _ = self._run([
            "policy", "check", "--authorization", self._auth(), "--task", self._task(),
            "--now", "2026-12-14T12:00:00Z", "--json",
        ])
        self.assertEqual(code, 0)
        decision = json.loads(out.strip())
        self.assertEqual(decision["status"], "allowed")
        self.assertEqual(decision["approval_level"], "L0")

    def test_needs_approval_exits_one(self):
        code, out, _ = self._run([
            "policy", "check", "--authorization", self._auth(),
            "--task", self._task(action_class="non_destructive"),
            "--now", "2026-12-14T12:00:00Z", "--json",
        ])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out.strip())["status"], "needs_approval")

    def test_out_of_scope_denied(self):
        code, out, _ = self._run([
            "policy", "check", "--authorization", self._auth(),
            "--task", self._task(asset_id="asset-9"),
            "--now", "2026-12-14T12:00:00Z", "--json",
        ])
        self.assertEqual(code, 1)
        decision = json.loads(out.strip())
        self.assertEqual(decision["status"], "denied")
        self.assertIn("授权", "".join(decision["reasons"]))

    def test_outside_window_denied(self):
        code, out, _ = self._run([
            "policy", "check", "--authorization", self._auth(),
            "--task", self._task(), "--now", "2026-12-20T12:00:00Z", "--json",
        ])
        self.assertEqual(code, 1)
        self.assertIn("时间窗", "".join(json.loads(out.strip())["reasons"]))

    def test_human_output(self):
        code, out, _ = self._run([
            "policy", "check", "--authorization", self._auth(), "--task", self._task(),
            "--now", "2026-12-14T12:00:00Z",
        ])
        self.assertEqual(code, 0)
        self.assertIn("allowed", out)

    def test_unknown_field_is_usage_error(self):
        code, _, err = self._run([
            "policy", "check", "--authorization", self._auth(extra="x"),
            "--task", self._task(),
        ])
        self.assertEqual(code, 2)
        self.assertIn("未知", err)

    def test_missing_task_file_is_usage_error(self):
        code, _, err = self._run([
            "policy", "check", "--authorization", self._auth(),
            "--task", str(self.dir / "nope.json"),
        ])
        self.assertEqual(code, 2)
        self.assertIn("错误", err)


    def test_check_plan_ticket_allowed(self):
        code, out, _ = self._run([
            "policy", "check-plan", "--authorization", self._auth(networks=["10.0.0.0/8"]),
            "--plan", self._plan(action="create_ticket", target="", level="L2",
                                 risk="low", requires_approval=False),
            "--json",
        ])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.strip())["status"], "allowed")

    def test_check_plan_out_of_scope_denied(self):
        code, out, _ = self._run([
            "policy", "check-plan", "--authorization", self._auth(networks=["10.0.0.0/8"]),
            "--plan", self._plan(target="8.8.8.8"), "--json",
        ])
        self.assertEqual(code, 1)
        decision = json.loads(out.strip())
        self.assertEqual(decision["status"], "denied")
        self.assertIn("网段", "".join(decision["reasons"]))

    def test_check_plan_in_scope_needs_approval(self):
        code, out, _ = self._run([
            "policy", "check-plan", "--authorization", self._auth(networks=["10.0.0.0/8"]),
            "--plan", self._plan(), "--json",
        ])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out.strip())["status"], "needs_approval")


if __name__ == "__main__":
    unittest.main()
