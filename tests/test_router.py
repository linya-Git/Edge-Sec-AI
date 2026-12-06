"""统一研判结构：后端注册表 + 路由层（规则优先 + 可选置信带升级）的测试。"""
from __future__ import annotations

import unittest
from unittest import mock

from engine.adjudicate.adjudicator import Adjudication
from engine.adjudicate.registry import (
    build_backend,
    list_backends,
    register_backend,
)
from engine.adjudicate.router import RoutingAdjudicator, RuleFirstAdjudicator
from engine.ingest.ingest import Alert


def _alert(msg="some alert", source="web"):
    return Alert(1, source, "medium", "", msg, msg)


def _result(verdict="attack", score=None, backend="fake", latency=0, degraded=False):
    return Adjudication(
        verdict=verdict, confidence="medium", category="", summary="x",
        backend=backend, latency_ms=latency, degraded=degraded, note="", score=score,
    )


class _FakeBackend:
    def __init__(self, result):
        self.name = "fake"
        self._result = result
        self.calls = 0

    def adjudicate(self, alert):
        self.calls += 1
        return self._result


class _Hit:
    def __init__(self, category="暴力破解", reason="failed password"):
        self.category = category
        self.reason = reason


class RegistryTest(unittest.TestCase):
    def test_builtin_backends_registered(self):
        self.assertEqual(set(list_backends()), {"cpu", "ollama", "rknn", "gbdt"})

    def test_unknown_backend_raises(self):
        with self.assertRaises(ValueError):
            build_backend(backend="cuda")

    def test_build_cpu_ok(self):
        self.assertEqual(build_backend(backend="cpu").name, "cpu")

    def test_register_custom_backend(self):
        @register_backend("dummy_test_backend")
        def _mk(*, model_path="models", **kwargs):
            return _FakeBackend(_result())

        try:
            self.assertIn("dummy_test_backend", list_backends())
            self.assertIsInstance(build_backend(backend="dummy_test_backend"), _FakeBackend)
            with self.assertRaises(ValueError):
                @register_backend("dummy_test_backend")
                def _dup(*, model_path="models", **kwargs):  # noqa: F811
                    return _FakeBackend(_result())
        finally:
            # 清理，避免污染其它测试
            from engine.adjudicate import registry
            registry._FACTORIES.pop("dummy_test_backend", None)


class RoutingTest(unittest.TestCase):
    def test_rule_hit_attack(self):
        primary = _FakeBackend(_result())
        adj = RoutingAdjudicator(mock.Mock(), primary)
        out = adj.adjudicate_detected(_alert(), _Hit(category="暴力破解"))
        self.assertEqual(out.verdict, "attack")
        self.assertEqual(out.backend, "rule")
        self.assertEqual(primary.calls, 0)

    def test_rule_hit_benign_pubkey(self):
        primary = _FakeBackend(_result())
        adj = RoutingAdjudicator(mock.Mock(), primary)
        out = adj.adjudicate_detected(_alert(), _Hit(category="正常公钥登录"))
        self.assertEqual(out.verdict, "benign")
        self.assertEqual(primary.calls, 0)

    def test_miss_goes_to_primary(self):
        primary = _FakeBackend(_result(verdict="benign"))
        adj = RoutingAdjudicator(mock.Mock(), primary)
        out = adj.adjudicate_detected(_alert(), None)
        self.assertEqual(out.verdict, "benign")
        self.assertEqual(primary.calls, 1)

    def test_escalation_disabled_by_default(self):
        primary = _FakeBackend(_result(verdict="attack", score=0.5))
        esc = _FakeBackend(_result(verdict="benign", backend="esc"))
        adj = RoutingAdjudicator(mock.Mock(), primary, escalation=esc)  # enable_escalation 默认 False
        out = adj.adjudicate_detected(_alert(), None)
        self.assertEqual(out.verdict, "attack")
        self.assertEqual(esc.calls, 0)

    def test_escalation_in_band_calls_second(self):
        primary = _FakeBackend(_result(verdict="attack", score=0.5, backend="gbdt"))
        esc = _FakeBackend(_result(verdict="benign", backend="llm"))
        adj = RoutingAdjudicator(mock.Mock(), primary, escalation=esc,
                                 enable_escalation=True, low=0.35, high=0.65)
        out = adj.adjudicate_detected(_alert(), None)
        self.assertEqual(esc.calls, 1)
        self.assertEqual(out.verdict, "benign")
        self.assertIn("升级复核", out.note)

    def test_escalation_out_of_band_skipped(self):
        primary = _FakeBackend(_result(verdict="attack", score=0.95, backend="gbdt"))
        esc = _FakeBackend(_result(verdict="benign", backend="llm"))
        adj = RoutingAdjudicator(mock.Mock(), primary, escalation=esc,
                                 enable_escalation=True, low=0.35, high=0.65)
        out = adj.adjudicate_detected(_alert(), None)
        self.assertEqual(esc.calls, 0)
        self.assertEqual(out.verdict, "attack")

    def test_escalation_skipped_when_no_score(self):
        primary = _FakeBackend(_result(verdict="attack", score=None))
        esc = _FakeBackend(_result(verdict="benign", backend="llm"))
        adj = RoutingAdjudicator(mock.Mock(), primary, escalation=esc, enable_escalation=True)
        out = adj.adjudicate_detected(_alert(), None)
        self.assertEqual(esc.calls, 0)

    def test_escalation_skipped_when_primary_degraded(self):
        primary = _FakeBackend(_result(verdict="unknown", score=0.5, degraded=True))
        esc = _FakeBackend(_result(verdict="benign", backend="llm"))
        adj = RoutingAdjudicator(mock.Mock(), primary, escalation=esc, enable_escalation=True)
        out = adj.adjudicate_detected(_alert(), None)
        self.assertEqual(esc.calls, 0)
        self.assertTrue(out.degraded)

    def test_timeout_marks_degraded(self):
        primary = _FakeBackend(_result(verdict="attack", score=0.9, latency=9999))
        adj = RoutingAdjudicator(mock.Mock(), primary, timeout_ms=600)
        out = adj.adjudicate_detected(_alert(), None)
        self.assertTrue(out.degraded)
        self.assertIn("超预算", out.note)

    def test_rule_first_alias_is_routing(self):
        self.assertIs(RuleFirstAdjudicator, RoutingAdjudicator)


if __name__ == "__main__":
    unittest.main()
