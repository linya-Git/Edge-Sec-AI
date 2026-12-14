"""处置计划存储单测：提交、审批流转、查询、不可执行边界。"""
import ast
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from engine.respond import store as store_module
from engine.respond.response import ActionPlan
from engine.respond.store import PlanNotFound, PlanStore


def _plan(**overrides) -> ActionPlan:
    base = dict(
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
    base.update(overrides)
    return ActionPlan(**base)


class PlanStoreTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = PlanStore(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_submit_starts_pending(self):
        plan_id = self.store.submit(_plan())
        record = self.store.load(plan_id)
        self.assertEqual(record["status"], "pending")
        self.assertEqual(record["plan"]["target"], "203.0.113.5")
        self.assertEqual(len(record["history"]), 1)

    def test_load_missing_raises(self):
        with self.assertRaises(PlanNotFound):
            self.store.load("deadbeef0000")

    def test_rejects_path_traversal_and_absolute_ids(self):
        for plan_id in ("../secret", "/tmp/secret", "not-hex-id", ""):
            with self.subTest(plan_id=plan_id):
                with self.assertRaises(ValueError):
                    self.store.load(plan_id)
                with self.assertRaises(ValueError):
                    self.store.decide(plan_id, "approve")

    def test_approve_execute_rollback_chain(self):
        plan_id = self.store.submit(_plan())
        self.store.decide(plan_id, "approve")
        record = self.store.decide(plan_id, "execute")
        self.assertEqual(record["status"], "executed")
        record = self.store.decide(plan_id, "rollback")
        self.assertEqual(record["status"], "rolled_back")
        self.assertEqual(
            [h["event"] for h in record["history"]],
            ["submit", "approve", "execute", "rollback"],
        )

    def test_execute_without_approval_rejected(self):
        plan_id = self.store.submit(_plan())
        with self.assertRaises(ValueError):
            self.store.decide(plan_id, "execute")
        self.assertEqual(self.store.load(plan_id)["status"], "pending")

    def test_reject_from_pending(self):
        plan_id = self.store.submit(_plan())
        record = self.store.decide(plan_id, "reject")
        self.assertEqual(record["status"], "rejected")

    def test_list_by_status(self):
        pending_id = self.store.submit(_plan())
        approved_id = self.store.submit(_plan(target="198.51.100.9"))
        self.store.decide(approved_id, "approve")
        pending = self.store.list_by_status("pending")
        approved = self.store.list_by_status("approved")
        self.assertEqual([r["id"] for r in pending], [pending_id])
        self.assertEqual([r["id"] for r in approved], [approved_id])

    def test_protected_net_plan_still_requires_approval(self):
        plan = _plan(
            risk="high",
            blast_radius="仅封禁该源 IP 的入站连接；目标在受保护资产清单内，禁止自动处置",
        )
        plan_id = self.store.submit(plan)
        record = self.store.load(plan_id)
        self.assertEqual(record["plan"]["risk"], "high")
        self.assertTrue(record["plan"]["requires_approval"])

    def test_atomic_write_failure_cleans_temp_file_and_store_recovers(self):
        """replace 模拟中断失败：临时文件清理，之后可正常写入/读取。"""
        with mock.patch.object(Path, "replace", side_effect=OSError("simulated interruption")):
            with self.assertRaises(OSError):
                self.store._write("abcdef012345", {"id": "abcdef012345", "plan": {}})

        tmp_path = Path(self._tmp.name) / "abcdef012345.json.tmp"
        final_path = Path(self._tmp.name) / "abcdef012345.json"
        self.assertFalse(tmp_path.exists())
        self.assertFalse(final_path.exists())

        plan_id = self.store.submit(_plan())
        record = self.store.load(plan_id)
        self.assertEqual(record["status"], "pending")
        self.assertEqual(list(Path(self._tmp.name).glob("*.json.tmp")), [])

    def test_module_never_executes(self):
        tree = ast.parse(Path(store_module.__file__).read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertFalse(imported & {"subprocess", "os", "pty"})


if __name__ == "__main__":
    unittest.main()
