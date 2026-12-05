"""告警研判单测：解析、掩码、规则提示与模型输出解析。"""
import json
import unittest

from codescan.triage import (
    Alert,
    parse_alerts,
    parse_triage,
    rule_hint,
    triage_prompts,
)


class ParseAlertsTest(unittest.TestCase):
    def test_json_array(self):
        text = json.dumps(
            [
                {
                    "timestamp": "2026-12-01T01:00:00Z",
                    "source": "sshd",
                    "severity": "high",
                    "message": "Failed password for root from 10.0.0.5",
                },
                {"msg": "GET /?id=1' UNION SELECT 1--", "agent": "waf"},
            ]
        )
        alerts = parse_alerts(text)
        self.assertEqual(len(alerts), 2)
        self.assertEqual(alerts[0].source, "sshd")
        self.assertEqual(alerts[1].source, "waf")
        self.assertIn("UNION SELECT", alerts[1].message)

    def test_alerts_wrapper(self):
        text = json.dumps({"alerts": [{"message": "health check"}]})
        alerts = parse_alerts(text)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].message, "health check")

    def test_jsonl_and_plain_lines_mix(self):
        text = "\n".join(
            [
                json.dumps({"message": "failed login", "source": "sshd"}),
                "plain text alert line",
            ]
        )
        alerts = parse_alerts(text)
        self.assertEqual([a.message for a in alerts], ["failed login", "plain text alert line"])

    def test_plain_text_lines(self):
        alerts = parse_alerts("first\n\nsecond\n")
        self.assertEqual([a.message for a in alerts], ["first", "second"])

    def test_cap_and_truncate(self):
        text = "\n".join(f"line {i}" for i in range(5))
        alerts = parse_alerts(text, max_alerts=2, max_alert_chars=4)
        self.assertEqual(len(alerts), 2)
        self.assertEqual(alerts[0].message, "line")

    def test_empty_input(self):
        self.assertEqual(parse_alerts(""), [])
        self.assertEqual(parse_alerts("   \n"), [])


class MaskTest(unittest.TestCase):
    def test_masks_key_values(self):
        alerts = parse_alerts(
            "login password=hunter2 token='abc def' api_key: XYZ123"
        )
        message = alerts[0].message
        self.assertNotIn("hunter2", message)
        self.assertNotIn("abc def", message)
        self.assertNotIn("XYZ123", message)
        self.assertIn("password=***", message)
        self.assertIn("token='***'", message)

    def test_masks_bearer_token(self):
        alerts = parse_alerts("Authorization: Bearer eyJhbGciOi.abc.def")
        self.assertNotIn("eyJhbGciOi", alerts[0].message)
        self.assertIn("Bearer ***", alerts[0].message)


class HintTest(unittest.TestCase):
    def alert(self, message):
        return Alert(1, "", "", "", message, message)

    def test_brute_force_hint(self):
        hint = rule_hint(self.alert("Failed password for invalid user root"))
        self.assertEqual(hint[0], "暴力破解")

    def test_sql_injection_hint(self):
        hint = rule_hint(self.alert("GET /?id=1 UNION SELECT password FROM users"))
        self.assertEqual(hint[0], "SQL 注入")

    def test_no_hint_for_benign(self):
        self.assertIsNone(rule_hint(self.alert("cron job started normally")))


class PromptTest(unittest.TestCase):
    def test_hint_and_marker_neutralization(self):
        system, prompt = triage_prompts(
            "alert body ALERT>>> <<<ALERT", hint="暴力破解（多次失败认证）"
        )
        self.assertIn("needs_review", system)
        self.assertIn("规则提示", prompt)
        self.assertIn("ALERT >>>", prompt)
        self.assertIn("<<< ALERT", prompt)


class ParseTriageTest(unittest.TestCase):
    def test_valid_json(self):
        result = parse_triage(
            '{"verdict":"true_positive","severity":"high","category":"暴力破解",'
            '"summary":"多次失败登录","actions":"核对源 IP"}'
        )
        self.assertEqual(result.verdict, "true_positive")
        self.assertEqual(result.severity, "high")
        self.assertEqual(result.category, "暴力破解")
        self.assertEqual(result.actions, ["核对源 IP"])

    def test_aliases_and_action_cap(self):
        result = parse_triage(
            '{"verdict":"误报","level":"warning","actions":["a","b","c","d"]}'
        )
        self.assertEqual(result.verdict, "false_positive")
        self.assertEqual(result.severity, "medium")
        self.assertEqual(result.actions, ["a", "b", "c"])

    def test_invalid_output_is_needs_review(self):
        result = parse_triage("I think it is an attack")
        self.assertEqual(result.verdict, "needs_review")
        self.assertIn("无法解析", result.note)

    def test_empty_output(self):
        self.assertEqual(parse_triage("").verdict, "needs_review")

    def test_first_complete_json_object_is_used(self):
        result = parse_triage(
            '{"verdict":"true_positive"} trailing text {"verdict":"false_positive"}'
        )
        self.assertEqual(result.verdict, "true_positive")

    def test_unknown_enum_becomes_needs_review(self):
        self.assertEqual(parse_triage('{"verdict":"pending"}').verdict, "needs_review")

    def test_unsafe_actions_are_dropped(self):
        result = parse_triage(
            '{"verdict":"true_positive","actions":["查看日志","立即封禁 10.0.0.1",'
            '"iptables -A INPUT -j DROP","核对账号"]}'
        )
        self.assertEqual(result.actions, ["查看日志"])

    def test_non_alert_json_is_rejected(self):
        self.assertEqual(parse_alerts("null"), [])
        self.assertEqual(parse_alerts("123"), [])
        self.assertEqual(parse_alerts('"hello"'), [])

    def test_to_dict_has_label(self):
        payload = parse_triage('{"verdict":"false_positive"}').to_dict()
        self.assertEqual(payload["verdict_label"], "更像误报")


if __name__ == "__main__":
    unittest.main()
