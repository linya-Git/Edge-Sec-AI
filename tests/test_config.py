"""引擎配置单测：profile、后端、阶段预算、受保护网段解析。"""
import unittest

from engine.config import (
    BACKENDS,
    BUDGET_MS,
    END_TO_END_MS,
    PROFILE_BACKEND,
    PROFILES,
    ConfigError,
    in_budget,
    load,
    parse_protected,
    stage_budgets,
)


class ProfileTest(unittest.TestCase):
    def test_default_is_dev(self):
        config = load({})
        self.assertEqual(config.profile, "dev")
        self.assertEqual(config.backend, "ollama")

    def test_edge_profile_defaults_to_rknn(self):
        config = load({"EDGE_PROFILE": "edge"})
        self.assertEqual(config.profile, "edge")
        self.assertEqual(config.backend, "rknn")
        self.assertTrue(config.uses_local_model)

    def test_backend_override(self):
        config = load({"EDGE_PROFILE": "edge", "MODEL_BACKEND": "cpu"})
        self.assertEqual(config.backend, "cpu")

    def test_invalid_profile(self):
        with self.assertRaises(ConfigError):
            load({"EDGE_PROFILE": "gpu"})

    def test_invalid_backend(self):
        with self.assertRaises(ConfigError):
            load({"MODEL_BACKEND": "cuda"})

    def test_bad_integer_env(self):
        with self.assertRaises(ConfigError):
            load({"ADJUDICATE_TIMEOUT_MS": "abc"})

    def test_dry_run_default_true(self):
        config = load({})
        self.assertTrue(config.dry_run)

    def test_dry_run_can_be_disabled(self):
        self.assertFalse(load({"SECAI_DRY_RUN": "0"}).dry_run)


class BudgetTest(unittest.TestCase):
    def test_end_to_end_under_one_second(self):
        self.assertLessEqual(END_TO_END_MS, 1000)

    def test_stage_budgets(self):
        self.assertEqual(BUDGET_MS["detect"], 50)
        self.assertEqual(BUDGET_MS["adjudicate"], 600)
        self.assertEqual(stage_budgets(), BUDGET_MS)

    def test_in_budget(self):
        self.assertTrue(in_budget("detect", 40))
        self.assertFalse(in_budget("detect", 80))

    def test_unknown_stage(self):
        with self.assertRaises(ConfigError):
            in_budget("nope", 1)


class ProtectedParseTest(unittest.TestCase):
    def test_parses_cidrs(self):
        nets = parse_protected("10.20.0.0/16,10.30.0.0/16 192.168.1.5")
        self.assertEqual(len(nets), 3)

    def test_empty(self):
        self.assertEqual(parse_protected(""), ())

    def test_load_reads_protected(self):
        config = load({"SECAI_PROTECTED_NETS": "10.0.0.0/8"})
        self.assertEqual(config.protected_nets, ("10.0.0.0/8",))


class ConstantsTest(unittest.TestCase):
    def test_profiles_and_backends(self):
        self.assertEqual(set(PROFILES), {"dev", "edge", "prod"})
        self.assertEqual(set(BACKENDS), {"cpu", "ollama", "rknn", "gbdt"})
        for profile in PROFILES:
            self.assertIn(PROFILE_BACKEND[profile], BACKENDS)


if __name__ == "__main__":
    unittest.main()
