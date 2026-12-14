"""策略-处置计划测试：授权网段校验与 L0/L2/L1 处置判定。"""
import unittest

from engine.contracts import PlanAction
from engine.policy import evaluate_plan_action
from engine.policy.authorization import Authorization as _Auth


def _auth(networks=()):
    return _Auth(assets=("asset-1",), tools=("trivy",), networks=networks)


def _action(**overrides):
    base = dict(action="block_ip", target="10.0.0.5", level="L1", risk="medium")
    base.update(overrides)
    return PlanAction(**base)


class NetworkAuthTest(unittest.TestCase):
    def test_rejects_bad_cidr(self):
        with self.assertRaises(ValueError):
            _auth(networks=("not-a-cidr",))

    def test_ip_in_scope(self):
        auth = _auth(networks=("10.0.0.0/8",))
        self.assertTrue(auth.ip_in_scope("10.1.2.3"))
        self.assertFalse(auth.ip_in_scope("8.8.8.8"))

    def test_empty_networks_unrestricted(self):
        self.assertTrue(_auth().ip_in_scope("8.8.8.8"))

    def test_non_ip_returns_none(self):
        self.assertIsNone(_auth(networks=("10.0.0.0/8",)).ip_in_scope("db-01"))


class EvaluatePlanActionTest(unittest.TestCase):
    def test_l2_ticket_allowed(self):
        action = PlanAction(action="create_ticket", level="L2", risk="low", requires_approval=False)
        decision = evaluate_plan_action(action, _auth())
        self.assertEqual(decision.status, "allowed")

    def test_l0_none_allowed(self):
        action = PlanAction(action="none", level="L0", risk="low", requires_approval=False)
        self.assertEqual(evaluate_plan_action(action, _auth()).status, "allowed")

    def test_l1_in_scope_needs_approval(self):
        decision = evaluate_plan_action(_action(), _auth(networks=("10.0.0.0/8",)))
        self.assertEqual(decision.status, "needs_approval")
        self.assertEqual(decision.approval_level, "L1")

    def test_l1_out_of_scope_ip_denied(self):
        decision = evaluate_plan_action(
            _action(target="8.8.8.8"), _auth(networks=("10.0.0.0/8",))
        )
        self.assertEqual(decision.status, "denied")
        self.assertIn("网段", "".join(decision.reasons))

    def test_non_ip_target_needs_manual_check(self):
        decision = evaluate_plan_action(
            _action(action="isolate_host", target="db-01"),
            _auth(networks=("10.0.0.0/8",)),
        )
        self.assertEqual(decision.status, "needs_approval")
        self.assertIn("人工", "".join(decision.reasons))

    def test_rejects_non_plan_action(self):
        with self.assertRaises(ValueError):
            evaluate_plan_action({"action": "block_ip"}, _auth())


if __name__ == "__main__":
    unittest.main()
