"""策略层单测：工具白名单、授权资产、时间窗、动作分级、风险与干跑约束。

策略层只做确定性判定，不执行任何工具；LLM/上层只能提交结构化任务，
由这里检查授权范围、目标与风险。
"""
import unittest
from datetime import datetime, timezone

from engine.policy import Authorization, Decision, TaskRequest, evaluate_task

NOW = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)


def _auth(**overrides):
    base = dict(
        assets=("asset-1", "asset-2"),
        tools=("nmap", "trivy"),
        window_start="2026-12-14T00:00:00Z",
        window_end="2026-12-15T00:00:00Z",
    )
    base.update(overrides)
    return Authorization(**base)


def _task(**overrides):
    base = dict(tool="trivy", asset_id="asset-1", action_class="read_only")
    base.update(overrides)
    return TaskRequest(**base)


class AuthorizationTest(unittest.TestCase):
    def test_rejects_empty_asset_id(self):
        with self.assertRaises(ValueError):
            Authorization(assets=("",), tools=("nmap",))

    def test_rejects_half_open_window(self):
        with self.assertRaises(ValueError):
            Authorization(assets=("a",), tools=("t",), window_start="2026-12-14T00:00:00Z")

    def test_rejects_reversed_window(self):
        with self.assertRaises(ValueError):
            Authorization(
                assets=("a",), tools=("t",),
                window_start="2026-12-15T00:00:00Z", window_end="2026-12-14T00:00:00Z",
            )

    def test_rejects_naive_timestamp(self):
        with self.assertRaises(ValueError):
            Authorization(
                assets=("a",), tools=("t",),
                window_start="2026-12-14T00:00:00", window_end="2026-12-15T00:00:00",
            )

    def test_no_window_allows_any_time(self):
        auth = Authorization(assets=("asset-1",), tools=("trivy",))
        decision = evaluate_task(_task(), auth, now=NOW)
        self.assertEqual(decision.status, "allowed")


class EvaluateTaskTest(unittest.TestCase):
    def test_read_only_in_scope_allowed(self):
        decision = evaluate_task(_task(), _auth(), now=NOW)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.status, "allowed")
        self.assertEqual(decision.approval_level, "L0")
        self.assertEqual(decision.reasons, ())

    def test_unknown_tool_denied(self):
        decision = evaluate_task(_task(tool="curl"), _auth(), now=NOW)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.status, "denied")
        self.assertIn("工具", decision.reasons[0])

    def test_asset_out_of_scope_denied(self):
        decision = evaluate_task(_task(asset_id="asset-9"), _auth(), now=NOW)
        self.assertFalse(decision.allowed)
        self.assertIn("授权", "".join(decision.reasons))

    def test_outside_window_denied(self):
        auth = _auth(window_start="2026-12-10T00:00:00Z", window_end="2026-12-11T00:00:00Z")
        decision = evaluate_task(_task(), auth, now=NOW)
        self.assertFalse(decision.allowed)
        self.assertIn("时间窗", "".join(decision.reasons))

    def test_non_destructive_needs_approval(self):
        decision = evaluate_task(_task(action_class="non_destructive"), _auth(), now=NOW)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.status, "needs_approval")
        self.assertEqual(decision.approval_level, "L1")

    def test_exploit_requires_explicit_allow(self):
        denied = evaluate_task(_task(action_class="exploit"), _auth(), now=NOW)
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.status, "denied")
        self.assertIn("利用", "".join(denied.reasons))

        allowed = evaluate_task(
            _task(action_class="exploit"), _auth(allow_exploit=True), now=NOW
        )
        self.assertEqual(allowed.status, "needs_approval")
        self.assertEqual(allowed.approval_level, "L1")

    def test_high_risk_escalates_read_only(self):
        decision = evaluate_task(_task(risk="high"), _auth(), now=NOW)
        self.assertEqual(decision.status, "needs_approval")
        self.assertEqual(decision.approval_level, "L1")

    def test_non_dry_run_always_denied(self):
        decision = evaluate_task(_task(dry_run=False), _auth(), now=NOW)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.status, "denied")
        self.assertIn("执行", "".join(decision.reasons))

    def test_multiple_violations_reported_together(self):
        decision = evaluate_task(
            _task(tool="curl", asset_id="asset-9", action_class="exploit"),
            _auth(),
            now=NOW,
        )
        self.assertFalse(decision.allowed)
        self.assertGreaterEqual(len(decision.reasons), 3)

    def test_decision_to_dict_roundtrip(self):
        decision = evaluate_task(_task(), _auth(), now=NOW)
        data = decision.to_dict()
        self.assertEqual(data["status"], "allowed")
        self.assertTrue(data["allowed"])
        self.assertIsInstance(data["reasons"], list)


class TaskRequestValidationTest(unittest.TestCase):
    def test_rejects_unknown_action_class(self):
        with self.assertRaises(ValueError):
            TaskRequest(tool="trivy", asset_id="asset-1", action_class="write")

    def test_rejects_blank_tool(self):
        with self.assertRaises(ValueError):
            TaskRequest(tool="", asset_id="asset-1", action_class="read_only")

    def test_rejects_bad_risk(self):
        with self.assertRaises(ValueError):
            TaskRequest(tool="trivy", asset_id="asset-1", action_class="read_only", risk="critical")


if __name__ == "__main__":
    unittest.main()
