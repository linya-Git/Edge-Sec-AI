"""鉴权单测：只存摘要、短令牌拒绝、审计标识不含明文、失败节流。"""
from __future__ import annotations

import hashlib
import unittest

from codescan.auth import (
    AuthConfigError,
    AuthGuard,
    FailureThrottle,
    TOKEN_ENV,
    digest_token,
    load_digest,
)

TOKEN = "demo-token-0123456789abcdef"


class DigestTest(unittest.TestCase):
    def test_missing_is_disabled(self):
        self.assertIsNone(load_digest({}))
        self.assertIsNone(load_digest({TOKEN_ENV: "   "}))

    def test_valid_digest_is_normalized(self):
        digest = hashlib.sha256(TOKEN.encode()).hexdigest().upper()
        self.assertEqual(load_digest({TOKEN_ENV: f"  {digest}  "}), digest.lower())

    def test_malformed_digest_fails_closed(self):
        for value in ("abc", "z" * 64, "0" * 63):
            with self.subTest(value=value):
                with self.assertRaises(AuthConfigError):
                    load_digest({TOKEN_ENV: value})


class GuardTest(unittest.TestCase):
    def setUp(self):
        self.guard = AuthGuard(digest_token(TOKEN))

    def test_open_guard_allows_everything(self):
        guard = AuthGuard()
        self.assertFalse(guard.required)
        self.assertTrue(guard.verify(""))
        self.assertEqual(guard.principal(""), "local")

    def test_verify_requires_exact_token(self):
        self.assertTrue(self.guard.verify(TOKEN))
        self.assertFalse(self.guard.verify(TOKEN + "x"))
        self.assertFalse(self.guard.verify("short"))
        self.assertFalse(self.guard.verify("a" * 513))

    def test_principal_is_a_fingerprint(self):
        principal = self.guard.principal(TOKEN)
        self.assertTrue(principal.startswith("tok-"))
        self.assertNotIn(TOKEN, principal)
        self.assertEqual(principal, self.guard.principal(TOKEN))
        self.assertEqual(self.guard.principal("wrong-token-0123456789"), "anonymous")


class ThrottleTest(unittest.TestCase):
    def setUp(self):
        self.now = [1000.0]
        self.throttle = FailureThrottle(
            limit=3, window_seconds=60, clock=lambda: self.now[0]
        )

    def test_blocks_after_limit_and_expires(self):
        for _ in range(3):
            self.assertFalse(self.throttle.blocked("10.0.0.1"))
            self.throttle.fail("10.0.0.1")
        self.assertTrue(self.throttle.blocked("10.0.0.1"))
        self.assertFalse(self.throttle.blocked("10.0.0.2"))

        self.now[0] += 61
        self.assertFalse(self.throttle.blocked("10.0.0.1"), "窗口外应解除")

    def test_reset_clears_failures(self):
        for _ in range(3):
            self.throttle.fail("10.0.0.1")
        self.throttle.reset("10.0.0.1")
        self.assertFalse(self.throttle.blocked("10.0.0.1"))

    def test_tracked_sources_are_bounded(self):
        throttle = FailureThrottle(
            limit=100,
            window_seconds=60,
            max_keys=16,
            clock=lambda: self.now[0],
        )
        for index in range(50):
            throttle.fail(f"10.0.0.{index}")
        self.assertLessEqual(throttle.tracked, 16)


if __name__ == "__main__":
    unittest.main()
