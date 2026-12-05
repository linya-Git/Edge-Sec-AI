"""部署形态开关：full / lite 与环境变量覆盖。"""
import os
import unittest
from unittest import mock

from codescan.profile import current_profile, rag_enabled, web_enabled


def env(**values):
    return mock.patch.dict(os.environ, values, clear=True)


class ProfileTest(unittest.TestCase):
    def test_default_is_full(self):
        with env():
            self.assertEqual(current_profile(), "full")
            self.assertTrue(rag_enabled())
            self.assertTrue(web_enabled())

    def test_lite_disables_rag(self):
        with env(SECAI_PROFILE="lite"):
            self.assertEqual(current_profile(), "lite")
            self.assertFalse(rag_enabled())
            self.assertTrue(web_enabled())

    def test_explicit_rag_flag_overrides_profile(self):
        with env(SECAI_PROFILE="lite", SECAI_RAG="1"):
            self.assertTrue(rag_enabled())
        with env(SECAI_PROFILE="full", SECAI_RAG="0"):
            self.assertFalse(rag_enabled())

    def test_false_values(self):
        for value in ("0", "false", "OFF", "no", ""):
            with env(SECAI_RAG=value):
                self.assertFalse(rag_enabled(), value)

    def test_web_can_be_disabled(self):
        with env(SECAI_WEB="0"):
            self.assertFalse(web_enabled())

    def test_invalid_profile_falls_back_to_full(self):
        with env(SECAI_PROFILE="tiny"):
            self.assertEqual(current_profile(), "full")
            self.assertTrue(rag_enabled())


if __name__ == "__main__":
    unittest.main()
