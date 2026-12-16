"""采集层单测：解析、截断、去重、凭据掩码。"""
import time
import unittest

from engine.ingest.ingest import (
    Alert,
    Deduper,
    mask_secrets,
    parse_lines,
    parse_payload,
)


class ParseTest(unittest.TestCase):
    def test_plain_lines(self):
        alerts = parse_lines(["failed password for root", "cron started"])
        self.assertEqual(len(alerts), 2)
        self.assertEqual(alerts[0].index, 1)
        self.assertEqual(alerts[0].severity, "unknown")

    def test_json_line_fields(self):
        line = '{"source":"waf","severity":"high","timestamp":"2026-12-04T10:00:00Z","message":"GET /?id=1 UNION SELECT"}'
        alerts = parse_lines([line])
        self.assertEqual(alerts[0].source, "waf")
        self.assertEqual(alerts[0].severity, "high")
        self.assertEqual(alerts[0].timestamp, "2026-12-04T10:00:00Z")
        self.assertIn("UNION SELECT", alerts[0].message)

    def test_json_array_payload(self):
        payload = '[{"source":"sshd","message":"failed password"},{"msg":"beacon"}]'
        alerts = parse_payload(payload)
        self.assertEqual(len(alerts), 2)
        self.assertEqual(alerts[1].source, "unknown")

    def test_alerts_wrapper(self):
        payload = '{"alerts":[{"message":"x"}]}'
        self.assertEqual(len(parse_payload(payload)), 1)

    def test_empty_payload(self):
        self.assertEqual(parse_payload("   \n  "), [])

    def test_max_alerts_truncates(self):
        payload = "\n".join(f"alert {i}" for i in range(50))
        self.assertEqual(len(parse_payload(payload, max_alerts=10)), 10)

    def test_max_alerts_logs_warning_when_truncating(self):
        # 截断不能静默：超出上限时要留告警日志，避免漏看攻击。
        payload = "\n".join(f"alert {i}" for i in range(50))
        with self.assertLogs("edge-secai.ingest", level="WARNING") as captured:
            alerts = parse_payload(payload, max_alerts=10)
        self.assertEqual(len(alerts), 10)
        self.assertTrue(any("截断" in line for line in captured.output))

    def test_long_message_clipped(self):
        alerts = parse_lines(["x" * 9000])
        self.assertLessEqual(len(alerts[0].message), 4000)


class DedupeTest(unittest.TestCase):
    def _alert(self, msg, source="sshd"):
        return Alert(1, source, "high", "", msg, msg)

    def test_suppresses_within_window(self):
        deduper = Deduper(60)
        self.assertEqual(deduper.should_emit(self._alert("same")), (True, 0))
        keep, suppressed = deduper.should_emit(self._alert("same"))
        self.assertFalse(keep)
        self.assertGreaterEqual(suppressed, 1)

    def test_different_source_not_suppressed(self):
        deduper = Deduper(60)
        self.assertTrue(deduper.should_emit(self._alert("same", "sshd"))[0])
        self.assertTrue(deduper.should_emit(self._alert("same", "waf"))[0])

    def test_window_expiry_reemits(self):
        deduper = Deduper(10)
        now = time.monotonic()
        self.assertTrue(deduper.should_emit(self._alert("a"), now=now)[0])
        keep, _ = deduper.should_emit(self._alert("a"), now=now + 20)
        self.assertTrue(keep)

    def test_zero_window_disables(self):
        deduper = Deduper(0)
        self.assertTrue(deduper.should_emit(self._alert("a"))[0])
        self.assertTrue(deduper.should_emit(self._alert("a"))[0])


class MaskTest(unittest.TestCase):
    def test_masks_kv_secret(self):
        self.assertIn("***", mask_secrets('password=hunter2'))
        self.assertNotIn("hunter2", mask_secrets('password=hunter2'))

    def test_masks_bearer(self):
        masked = mask_secrets("Authorization: Bearer abc123")
        self.assertNotIn("abc123", masked)

    def test_keeps_key_names(self):
        masked = mask_secrets("token=xyz")
        self.assertIn("token", masked)

    def test_no_secret_unchanged(self):
        text = "failed password for root"
        self.assertEqual(mask_secrets(text), text)


if __name__ == "__main__":
    unittest.main()
