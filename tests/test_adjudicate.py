"""研判层单测：规则优先、模型解析、超时降级、后端装配。"""
import unittest
from unittest import mock

from engine.adjudicate.adjudicator import (
    Adjudication,
    OllamaBackend,
    RknnBackend,
    RuleFirstAdjudicator,
    VERDICTS,
    _parse_verdict,
    build_backend,
)
from engine.detect.detector import Detector
from engine.ingest.ingest import Alert


def _alert(msg, source="waf"):
    return Alert(1, source, "high", "", msg, msg)


class ParseVerdictTest(unittest.TestCase):
    def test_true_forms(self):
        for text in ("True", "true", "attack", "True\n因为..."):
            self.assertEqual(_parse_verdict(text), "attack")

    def test_false_forms(self):
        for text in ("False", "benign", "no"):
            self.assertEqual(_parse_verdict(text), "benign")

    def test_garbage_returns_none(self):
        self.assertIsNone(_parse_verdict("可能是攻击"))
        self.assertIsNone(_parse_verdict(""))


class RuleFirstTest(unittest.TestCase):
    def setUp(self):
        self.detector = Detector()
        self.backend = mock.Mock(spec=OllamaBackend)
        self.backend.name = "ollama"
        self.adjudicator = RuleFirstAdjudicator(self.detector, self.backend)

    def test_rule_hit_skips_model(self):
        result = self.adjudicator.adjudicate(_alert("Failed password for root"))
        self.assertEqual(result.verdict, "attack")
        self.assertEqual(result.category, "暴力破解")
        self.assertEqual(result.backend, "rule")
        self.backend.adjudicate.assert_not_called()

    def test_normal_pubkey_is_benign(self):
        result = self.adjudicator.adjudicate(_alert("accepted publickey for deploy"))
        self.assertEqual(result.verdict, "benign")

    def test_rule_miss_calls_model(self):
        self.backend.adjudicate.return_value = Adjudication(
            "attack", "medium", "", "攻击", "ollama", 120
        )
        result = self.adjudicator.adjudicate(_alert("totally normal cron job"))
        self.assertEqual(result.verdict, "attack")
        self.backend.adjudicate.assert_called_once()

    def test_model_over_budget_flags_degraded(self):
        self.adjudicator.timeout_ms = 100
        self.backend.adjudicate.return_value = Adjudication(
            "attack", "medium", "", "攻击", "ollama", 900
        )
        result = self.adjudicator.adjudicate(_alert("normal line"))
        self.assertTrue(result.degraded)
        self.assertIn("超预算", result.note)


class RoutingPolicyTest(unittest.TestCase):
    """把路由规则固定下来：规则优先、未命中交主后端、升级默认关。"""

    def setUp(self):
        self.detector = Detector()
        self.primary = mock.Mock(spec=OllamaBackend)
        self.primary.name = "gbdt"
        self.secondary = mock.Mock(spec=OllamaBackend)
        self.secondary.name = "ollama"

    def _score(self, verdict, score, *, degraded=False):
        return Adjudication(
            verdict, "medium", "", "主后端结论", "gbdt", 10,
            degraded=degraded, score=score,
        )

    def test_rule_miss_goes_to_primary(self):
        self.primary.adjudicate.return_value = self._score("attack", 0.9)
        adj = RuleFirstAdjudicator(self.detector, self.primary)
        result = adj.adjudicate(_alert("totally normal cron job"))
        self.assertEqual(result.backend, "gbdt")
        self.primary.adjudicate.assert_called_once()

    def test_rule_hit_never_reaches_primary(self):
        adj = RuleFirstAdjudicator(
            self.detector, self.primary, escalation=self.secondary,
            enable_escalation=True,
        )
        result = adj.adjudicate(_alert("Failed password for root"))
        self.assertEqual(result.backend, "rule")
        self.primary.adjudicate.assert_not_called()
        self.secondary.adjudicate.assert_not_called()

    def test_escalation_off_by_default(self):
        """score 落在置信带内也不升级，除非显式开启。"""
        self.primary.adjudicate.return_value = self._score("attack", 0.5)
        adj = RuleFirstAdjudicator(
            self.detector, self.primary, escalation=self.secondary
        )
        result = adj.adjudicate(_alert("totally normal cron job"))
        self.assertEqual(result.backend, "gbdt")
        self.secondary.adjudicate.assert_not_called()

    def test_escalation_inside_band_uses_second_backend(self):
        self.primary.adjudicate.return_value = self._score("attack", 0.5)
        self.secondary.adjudicate.return_value = Adjudication(
            "benign", "medium", "", "复核", "ollama", 20, score=None
        )
        adj = RuleFirstAdjudicator(
            self.detector, self.primary, escalation=self.secondary,
            enable_escalation=True, low=0.35, high=0.65,
        )
        result = adj.adjudicate(_alert("totally normal cron job"))
        self.assertEqual(result.backend, "ollama")
        self.assertEqual(result.verdict, "benign")
        self.assertIn("置信带升级", result.note)

    def test_escalation_skipped_outside_band(self):
        self.primary.adjudicate.return_value = self._score("attack", 0.9)
        adj = RuleFirstAdjudicator(
            self.detector, self.primary, escalation=self.secondary,
            enable_escalation=True,
        )
        result = adj.adjudicate(_alert("totally normal cron job"))
        self.assertEqual(result.backend, "gbdt")
        self.secondary.adjudicate.assert_not_called()

    def test_escalation_skipped_when_primary_degraded(self):
        self.primary.adjudicate.return_value = self._score(
            "unknown", 0.5, degraded=True
        )
        adj = RuleFirstAdjudicator(
            self.detector, self.primary, escalation=self.secondary,
            enable_escalation=True,
        )
        adj.adjudicate(_alert("totally normal cron job"))
        self.secondary.adjudicate.assert_not_called()

    def test_escalation_rejects_unknown_review(self):
        self.primary.adjudicate.return_value = self._score("attack", 0.5)
        self.secondary.adjudicate.return_value = Adjudication(
            "unknown", "low", "", "不确定", "ollama", 20, degraded=True
        )
        adj = RuleFirstAdjudicator(
            self.detector, self.primary, escalation=self.secondary,
            enable_escalation=True,
        )
        result = adj.adjudicate(_alert("totally normal cron job"))
        self.assertEqual(result.backend, "gbdt")


class OllamaBackendTest(unittest.TestCase):
    def test_degrades_on_connection_error(self):
        backend = OllamaBackend(base_url="http://127.0.0.1:1", timeout_s=0.1)
        result = backend.adjudicate(_alert("failed password for root"))
        self.assertEqual(result.verdict, "unknown")
        self.assertTrue(result.degraded)

    def test_parses_true_response(self):
        backend = OllamaBackend(timeout_s=0.1)
        payload = {"response": "True"}
        with mock.patch("urllib.request.urlopen") as urlopen:
            urlopen.return_value.__enter__.return_value.read.return_value = (
                b'{"response":"True"}'
            )
            result = backend.adjudicate(_alert("normal"))
        self.assertEqual(result.verdict, "attack")
        self.assertFalse(result.degraded)

    def test_non_boolean_response_is_unknown(self):
        backend = OllamaBackend(timeout_s=0.1)
        body = '{"response":"可能是攻击"}'.encode("utf-8")
        with mock.patch("urllib.request.urlopen") as urlopen:
            urlopen.return_value.__enter__.return_value.read.return_value = body
            result = backend.adjudicate(_alert("normal"))
        self.assertEqual(result.verdict, "unknown")
        self.assertTrue(result.degraded)


class RknnBackendTest(unittest.TestCase):
    def test_degrades_without_runtime(self):
        backend = RknnBackend("models/x.rknn")
        result = backend.adjudicate(_alert("normal"))
        self.assertEqual(result.verdict, "unknown")
        self.assertTrue(result.degraded)


class BuildBackendTest(unittest.TestCase):
    def test_build_ollama(self):
        backend = build_backend(backend="ollama")
        self.assertIsInstance(backend, OllamaBackend)

    def test_build_rknn(self):
        backend = build_backend(backend="rknn")
        self.assertIsInstance(backend, RknnBackend)

    def test_build_cpu(self):
        """cpu 后端是 config 默认值、BACKENDS 合法值，必须能装配（不抛异常）。"""
        from engine.adjudicate.adjudicator import CpuBackend

        backend = build_backend(backend="cpu")
        self.assertIsInstance(backend, CpuBackend)
        self.assertEqual(backend.name, "cpu")

    def test_cpu_backend_adjudicates_unknown_without_model(self):
        """cpu 后端不调任何模型服务：未命中规则时降级 unknown，供人工复核。"""
        from engine.adjudicate.adjudicator import CpuBackend

        backend = build_backend(backend="cpu")
        result = backend.adjudicate(_alert("something with no rule match"))
        self.assertEqual(result.verdict, "unknown")
        self.assertTrue(result.degraded)
        self.assertEqual(result.backend, "cpu")

    def test_cpu_backend_over_rule_pipeline(self):
        """cpu 后端接进 RuleFirstAdjudicator：规则命中仍出结论，未命中才走 cpu 降级。"""
        from engine.adjudicate.adjudicator import CpuBackend

        detector = Detector()
        adjudicator = RuleFirstAdjudicator(
            detector=detector, backend=CpuBackend(), timeout_ms=600
        )
        # 规则命中的告警：结论来自规则，不经模型
        hit = adjudicator.adjudicate(_alert("failed password for root"))
        self.assertEqual(hit.verdict, "attack")
        self.assertEqual(hit.backend, "rule")
        # 规则未命中：cpu 后端降级 unknown
        miss = adjudicator.adjudicate(_alert("totally benign startup message"))
        self.assertEqual(miss.verdict, "unknown")

    def test_unknown_backend(self):
        with self.assertRaises(ValueError):
            build_backend(backend="cuda")

    def test_verdicts_constant(self):
        self.assertEqual(set(VERDICTS), {"attack", "benign", "unknown"})


if __name__ == "__main__":
    unittest.main()
