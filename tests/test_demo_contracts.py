"""评测展示平台契约（D0 首片）的纯函数单测：派生 id、改动即拒、严格 serde。"""
from __future__ import annotations

import unittest

from bench.demo.contracts import (
    EVIDENCE_LEVELS,
    MODES,
    OUTCOMES,
    CaseResult,
    Observed,
    RunManifest,
    derive_run_id,
)

SHA = "a" * 64


DERIVED = ("season_id", "suite", "dataset_sha256", "commit", "player_id", "mode", "backend", "model", "rules", "seed")


def manifest(**overrides):
    values = {
        "season_id": "s1",
        "suite": "cases.json",
        "dataset_sha256": SHA,
        "commit": "abc1234",
        "player_id": "rules",
        "mode": "builtin",
        "backend": "cpu",
        "model": "",
        "rules": "r1",
        "seed": None,
    }
    values.update(overrides)
    run_id = derive_run_id(**{key: values[key] for key in DERIVED})
    return RunManifest(run_id=run_id, **values)


class RunIdTest(unittest.TestCase):
    def test_stable_and_sensitive_to_every_field(self):
        first = derive_run_id(
            season_id="s", suite="c", dataset_sha256=SHA, commit="x", player_id="p",
            mode="builtin", backend="cpu", model="", rules="r", seed=None,
        )
        second = derive_run_id(
            season_id="s", suite="c", dataset_sha256=SHA, commit="x", player_id="p",
            mode="builtin", backend="cpu", model="", rules="r", seed=None,
        )
        self.assertEqual(first, second)
        self.assertTrue(first.startswith("run-"))
        self.assertEqual(len(first), 20)
        changed = derive_run_id(
            season_id="s", suite="c", dataset_sha256=SHA, commit="x", player_id="p",
            mode="builtin", backend="cpu", model="", rules="r", seed=1,
        )
        self.assertNotEqual(first, changed)

    def test_field_separators_are_unambiguous(self):
        # 拼接歧义会让两段不同的输入得到同一 id。
        a = derive_run_id(
            season_id="ab", suite="c", dataset_sha256="", commit="", player_id="p",
            mode="builtin", backend="cpu", model="", rules="", seed=None,
        )
        b = derive_run_id(
            season_id="a", suite="bc", dataset_sha256="", commit="", player_id="p",
            mode="builtin", backend="cpu", model="", rules="", seed=None,
        )
        self.assertNotEqual(a, b)


class ManifestTest(unittest.TestCase):
    def test_minimal_manifest(self):
        item = manifest()
        self.assertEqual(item.mode, "builtin")
        self.assertEqual(item.evidence_level, "")
        self.assertEqual(item.caveats, ())

    def test_tampered_field_is_rejected(self):
        item = manifest()
        with self.assertRaises(ValueError):
            RunManifest(**{**item.to_dict(), "rules": "r2"})

    def test_tampered_id_is_rejected(self):
        item = manifest()
        data = item.to_dict()
        data["run_id"] = "run-0123456789abcdef"
        with self.assertRaises(ValueError):
            RunManifest.from_dict(data)

    def test_timestamp_and_metrics_do_not_change_id(self):
        a = manifest(generated_at="2026-12-15T10:00:00+08:00", metrics={"score": 2050})
        b = manifest(generated_at="2026-12-16T10:00:00+08:00", metrics={"score": 1000})
        self.assertEqual(a.run_id, b.run_id)

    def test_bad_values(self):
        with self.assertRaises(ValueError):
            manifest(mode="cloud")
        with self.assertRaises(ValueError):
            manifest(dataset_sha256="abc")
        with self.assertRaises(ValueError):
            manifest(seed=True)
        with self.assertRaises(ValueError):
            manifest(generated_at="2026-12-15T10:00:00")
        with self.assertRaises(ValueError):
            manifest(metrics={"score": True})
        with self.assertRaises(ValueError):
            manifest(metrics={"nested": {"a": 1}})
        with self.assertRaises(ValueError):
            manifest(metrics={"": 1})
        with self.assertRaises(ValueError):
            manifest(evidence_level="E5")
        with self.assertRaises(ValueError):
            manifest(caveats=("ok", ""))
        with self.assertRaises(ValueError):
            manifest(caveats=["ok"])
        with self.assertRaises(ValueError):
            manifest(player_id="")

    def test_manifest_roundtrip(self):
        item = manifest(
            generated_at="2026-12-15T10:00:00+08:00",
            metrics={"score": 2050, "percent": 100.0, "note": "ok", "avg": None},
            evidence_level="E2",
            caveats=("合成题",),
            reproduce_cmd="python3 -m bench.demo build",
        )
        self.assertEqual(RunManifest.from_dict(item.to_dict()), item)

    def test_strict_serde(self):
        data = manifest().to_dict()
        with self.assertRaises(ValueError):
            RunManifest.from_dict({**data, "extra": 1})
        with self.assertRaises(ValueError):
            RunManifest.from_dict({**data, "schema_version": "0.9"})
        missing = {k: v for k, v in data.items() if k != "run_id"}
        with self.assertRaises(ValueError):
            RunManifest.from_dict(missing)
        with self.assertRaises(ValueError):
            RunManifest.from_dict([])


class CaseResultTest(unittest.TestCase):
    def test_all_outcomes_accept_zero_points(self):
        self.assertEqual(set(OUTCOMES), {
            "hit_line", "hit", "degraded", "miss", "safe", "false_positive",
            "degraded_noise", "error",
        })
        for outcome in OUTCOMES:
            item = CaseResult(run_id="run-1", case_id="c1", outcome=outcome, points=0, max_points=12)
            self.assertEqual(item.outcome, outcome)

    def test_bad_values(self):
        with self.assertRaises(ValueError):
            CaseResult(run_id="r", case_id="c", outcome="ok", points=0, max_points=5)
        with self.assertRaises(ValueError):
            CaseResult(run_id="r", case_id="c", outcome="hit", points=True, max_points=12)
        with self.assertRaises(ValueError):
            CaseResult(run_id="r", case_id="c", outcome="hit", points=13, max_points=12)
        with self.assertRaises(ValueError):
            CaseResult(run_id="r", case_id="c", outcome="hit", points=1, max_points=0)
        with self.assertRaises(ValueError):
            CaseResult(run_id="", case_id="c", outcome="hit", points=1, max_points=12)
        with self.assertRaises(ValueError):
            CaseResult(run_id="r", case_id="c", outcome="hit", points=1, max_points=12,
                       duration_ms=True)
        with self.assertRaises(ValueError):
            CaseResult(run_id="r", case_id="c", outcome="hit", points=1, max_points=12,
                       observed=[Observed("SQL注入", 3)])

    def test_safe_false_positive_keeps_negative_points(self):
        item = CaseResult(run_id="r", case_id="c", outcome="false_positive", points=-5, max_points=5)
        self.assertEqual(item.points, -5)

    def test_observed(self):
        with self.assertRaises(ValueError):
            Observed("", 1)
        with self.assertRaises(ValueError):
            Observed("SQL注入", -1)
        with self.assertRaises(ValueError):
            Observed("SQL注入", 1, "maybe")
        for status in ("confirmed", "degraded", "false_positive", "dropped"):
            self.assertEqual(Observed("SQL注入", 1, status).status, status)

    def test_roundtrip_with_nested_observed(self):
        item = CaseResult(
            run_id="run-1",
            case_id="case-001",
            outcome="hit_line",
            points=12,
            max_points=12,
            observed=(Observed("SQL注入", 7), Observed("命令注入", 9, "degraded")),
            duration_ms=36,
        )
        restored = CaseResult.from_dict(item.to_dict())
        self.assertEqual(restored, item)
        self.assertIsInstance(restored.observed, tuple)
        self.assertIsInstance(restored.observed[0], Observed)

    def test_evidence_levels_fixed(self):
        self.assertEqual(EVIDENCE_LEVELS, ("E0", "E1", "E2", "E3", "E3-", "E4", ""))
        self.assertEqual(MODES, ("builtin", "model", "endpoint"))


if __name__ == "__main__":
    unittest.main()