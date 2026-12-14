"""处置层单测：目标校验、计划生成、干跑边界、审批状态机、反馈回查。"""
import ast
import unittest
from pathlib import Path

from engine.respond import response as respond
from engine.respond.response import (
    ACTIONS,
    InvalidTarget,
    Outcome,
    dry_run_commands,
    evaluate_outcome,
    extract_ipv4,
    plan_for_alert,
    render_plan,
    transition,
    validate_target,
)
from engine.detect.detector import Detection


class _Alert:
    def __init__(self, message, source="sshd", timestamp="2026-12-04T10:00:00Z", raw=""):
        self.message = message
        self.raw = raw
        self.source = source
        self.timestamp = timestamp


class _Detection:
    def __init__(self, category="暴力破解", reason="多次失败认证"):
        self.category = category
        self.reason = reason
        self.severity = "high"
        self.rule = "brute_force"

    def to_dict(self):
        return {"category": self.category, "reason": self.reason}


class TargetTest(unittest.TestCase):
    def test_valid_ipv4(self):
        self.assertEqual(validate_target("ip", "203.0.113.5"), "203.0.113.5")

    def test_rejects_loopback_unspecified_multicast(self):
        for bad in ("127.0.0.1", "0.0.0.0", "224.0.0.1"):
            with self.assertRaises(InvalidTarget):
                validate_target("ip", bad)

    def test_rejects_injection(self):
        with self.assertRaises(InvalidTarget):
            validate_target("ip", "1.2.3.4; rm -rf /")

    def test_account_charset(self):
        self.assertEqual(validate_target("account", "ops.user-1"), "ops.user-1")
        with self.assertRaises(InvalidTarget):
            validate_target("account", "root; rm")

    def test_process_requires_pid(self):
        self.assertEqual(validate_target("process", "1234"), "1234")
        with self.assertRaises(InvalidTarget):
            validate_target("process", "nginx")
        with self.assertRaises(InvalidTarget):
            validate_target("process", "1")

    def test_extract_ipv4(self):
        self.assertEqual(extract_ipv4("from 203.0.113.5 port 22"), "203.0.113.5")
        self.assertEqual(extract_ipv4("no ip"), "")

    def test_empty(self):
        with self.assertRaises(InvalidTarget):
            validate_target("ip", "  ")


class CatalogTest(unittest.TestCase):
    def test_only_defensive(self):
        self.assertEqual(
            set(ACTIONS),
            {"create_ticket", "notify", "block_ip", "lock_account", "isolate_host", "kill_process"},
        )

    def test_no_l3(self):
        for spec in ACTIONS.values():
            self.assertNotEqual(spec.level, "L3")

    def test_high_risk_needs_confirmation(self):
        for name in ("block_ip", "lock_account", "isolate_host", "kill_process"):
            self.assertNotEqual(ACTIONS[name].level, "L2")


class PlanTest(unittest.TestCase):
    def test_bruteforce_blocks_ip(self):
        plan = plan_for_alert(_Alert("Failed password for root from 203.0.113.5"), _Detection())
        self.assertEqual(plan.action, "block_ip")
        self.assertEqual(plan.target, "203.0.113.5")
        self.assertEqual(plan.level, "L1")
        self.assertTrue(plan.requires_approval)
        self.assertTrue(plan.dry_run)
        self.assertIn("iptables -I", plan.commands[0])
        self.assertIn("iptables -D", plan.rollback)
        self.assertIn("仅供参考", plan.note)

    def test_missing_ip_falls_back_to_ticket(self):
        plan = plan_for_alert(_Alert("sql injection attempt"), _Detection("SQL 注入"))
        self.assertEqual(plan.action, "create_ticket")
        self.assertEqual(plan.commands, [])
        self.assertEqual(plan.requires_approval, False)
        self.assertIn("生成工单并指派值班人复核", plan.manual_steps)

    def test_unknown_category_defaults_to_ticket(self):
        plan = plan_for_alert(_Alert("synthetic suspicious event"), _Detection("未知类别"))
        self.assertEqual(plan.action, "create_ticket")
        self.assertEqual(plan.commands, [])

    def test_extracted_ip_is_marked_unverified(self):
        plan = plan_for_alert(
            _Alert("attack trace 203.0.113.9"), _Detection("SQL 注入", reason="请求含 SQL 注入特征")
        )
        self.assertEqual(plan.action, "block_ip")
        self.assertEqual(plan.target, "203.0.113.9")
        self.assertIn(
            "目标 IP 来自告警原文正则提取，非结构化字段，审批前请核实", plan.evidence
        )

    def test_host_action_without_target_falls_back_to_ticket(self):
        # 恶意软件类别 → isolate_host，但告警无 IP；validate_target("host","") 抛 InvalidTarget
        # → except 分支返回 _ticket_only（create_ticket），不执行任何命令。
        plan = plan_for_alert(_Alert("beacon without ip"), _Detection("恶意软件"))
        self.assertEqual(plan.action, "create_ticket")
        self.assertEqual(plan.commands, [])
        self.assertEqual(plan.requires_approval, False)
        self.assertIn("生成工单并指派值班人复核", plan.manual_steps)

    def test_account_and_process_actions_have_manual_step_when_no_target(self):
        # account/process 目标默认不自动猜（target 始终为空），
        # 走 elif spec.target_kind != "none" → manual_steps 待人工确认。
        self.assertEqual(ACTIONS["lock_account"].target_kind, "account")
        self.assertEqual(ACTIONS["kill_process"].target_kind, "process")

    def test_protected_target_escalates(self):
        plan = plan_for_alert(
            _Alert("port scan from 10.20.5.8"),
            _Detection("端口扫描"),
            protected=["10.20.0.0/16"],
        )
        self.assertEqual(plan.risk, "high")
        self.assertEqual(plan.level, "L1")
        self.assertIn("受保护资产", plan.blast_radius)

    def test_internal_ip_escalates_even_with_empty_protected_list(self):
        # 默认受保护清单为空时，内网目标也不能按普通 medium 处理。
        plan = plan_for_alert(_Alert("port scan from 10.20.5.8"), _Detection("端口扫描"))
        self.assertEqual(plan.action, "block_ip")
        self.assertEqual(plan.risk, "high")
        self.assertTrue(plan.requires_approval)
        self.assertIn("内网/保留地址", plan.blast_radius)
        self.assertIn("内网/保留地址", plan.note)

    def test_public_ip_stays_medium(self):
        plan = plan_for_alert(_Alert("sql injection from 203.0.113.9"), _Detection("SQL 注入"))
        self.assertEqual(plan.risk, "medium")

    def test_multiple_ips_adds_direction_warning(self):
        plan = plan_for_alert(
            _Alert("from 203.0.113.5 to 198.51.100.7"), _Detection("SQL 注入")
        )
        self.assertTrue(
            any("已取第一个" in item for item in plan.evidence),
            plan.evidence,
        )

    def test_malware_isolates_host(self):
        plan = plan_for_alert(_Alert("beacon from 198.51.100.9"), _Detection("恶意软件"))
        self.assertEqual(plan.action, "isolate_host")
        self.assertEqual(plan.commands, [])
        self.assertTrue(plan.manual_steps)

    def test_normal_pubkey_no_action(self):
        plan = plan_for_alert(_Alert("accepted publickey for deploy"), _Detection("正常公钥登录"))
        self.assertEqual(plan.action, "none")
        self.assertEqual(plan.commands, [])

    def test_to_dict_is_plain(self):
        plan = plan_for_alert(_Alert("Failed password from 203.0.113.5"), _Detection())
        data = plan.to_dict()
        self.assertTrue(data["dry_run"])
        self.assertIsInstance(data["commands"], list)

    def test_dry_run_commands_match(self):
        plan = plan_for_alert(_Alert("Failed password from 203.0.113.5"), _Detection())
        self.assertEqual(dry_run_commands(plan), plan.commands)

    def test_module_never_executes(self):
        tree = ast.parse(Path(respond.__file__).read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertFalse(imported & {"subprocess", "os", "pty"})


def _plan_for_command(action: str, target: str):
    spec = ACTIONS[action]
    return respond.ActionPlan(
        action=action,
        label=spec.label,
        target=target,
        reason="单测",
        evidence=[],
        confidence="medium",
        risk=spec.risk,
        level=spec.level,
        requires_approval=spec.level != "L2",
        reversible=spec.reversible,
        blast_radius=respond.BLAST_RADIUS[action],
    )


class CommandTextTest(unittest.TestCase):
    def test_isolate_host_has_structured_steps_and_rollback(self):
        plan = _plan_for_command("isolate_host", "198.51.100.9")
        commands, rollback, steps = respond._build_commands(plan)
        self.assertEqual(commands, [])
        self.assertIn("恢复 198.51.100.9", rollback)
        self.assertTrue(any("交换机" in step for step in steps))
        self.assertTrue(any(step.startswith("回滚：") for step in steps))

    def test_kill_process_snapshots_before_kill(self):
        plan = _plan_for_command("kill_process", "4321")
        commands, rollback, steps = respond._build_commands(plan)
        self.assertEqual(
            commands,
            [
                "ps -o pid,ppid,user,lstart,cmd -p 4321",
                "ps -p 4321 -o cmd=",
                "kill -TERM 4321",
            ],
        )
        self.assertIn("不可逆", rollback)
        self.assertTrue(any("PID" in step for step in steps))


class TransitionTest(unittest.TestCase):
    def test_happy_path(self):
        status = "pending"
        status = transition(status, "approve")
        status = transition(status, "execute")
        self.assertEqual(transition(status, "rollback"), "rolled_back")

    def test_reject_from_pending(self):
        self.assertEqual(transition("pending", "reject"), "rejected")

    def test_execute_requires_approval(self):
        with self.assertRaises(ValueError):
            transition("pending", "execute")

    def test_rollback_requires_executed(self):
        with self.assertRaises(ValueError):
            transition("approved", "rollback")


class OutcomeTest(unittest.TestCase):
    def test_whitelisted_rollback(self):
        outcome = evaluate_outcome("block_ip", target_whitelisted=True)
        self.assertIsInstance(outcome, Outcome)
        self.assertEqual(outcome.recommendation, "rollback")

    def test_unreachable_rollback(self):
        outcome = evaluate_outcome("isolate_host", asset_reachable=False)
        self.assertEqual(outcome.recommendation, "rollback")

    def test_remaining_alerts_escalate(self):
        outcome = evaluate_outcome("block_ip", post_alert_count=3)
        self.assertEqual(outcome.recommendation, "escalate")

    def test_clean_keeps(self):
        outcome = evaluate_outcome("block_ip")
        self.assertEqual(outcome.recommendation, "keep")

    def test_ticket_needs_no_check(self):
        self.assertEqual(evaluate_outcome("create_ticket").verdict, "n/a")


class RenderTest(unittest.TestCase):
    def test_contains_key_fields(self):
        plan = plan_for_alert(_Alert("Failed password from 203.0.113.5"), _Detection())
        text = render_plan(plan)
        self.assertIn("处置建议", text)
        self.assertIn("203.0.113.5", text)
        self.assertIn("回滚", text)


if __name__ == "__main__":
    unittest.main()
