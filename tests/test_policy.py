"""权限与策略层单测：授权范围、注册表、工具白名单、策略门三级分级。

对应 AGENTS.md「权限与策略」行：工具白名单、授权范围、只读/非破坏/利用分级。
本层不改动任何既有 provider/casework 行为，只补"声明之后谁来校验"。
"""
from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from engine.audit import AuditLogger
from engine.policy import (
    AuthorizationRegistry,
    AuthorizationScope,
    PolicyGate,
    PolicyRequest,
    ScopeError,
    ToolWhitelist,
    WhitelistError,
)

NOW = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)


def _scope(**overrides) -> AuthorizationScope:
    base = dict(
        scope_id="scope-1",
        asset_ids=("host-1",),
        side_effects=("active",),
        granted_by="佛山网信办",
        valid_from="2026-12-01T00:00:00Z",
        valid_until="2026-12-31T00:00:00Z",
    )
    base.update(overrides)
    return AuthorizationScope(**base)


class AuthorizationScopeTest(unittest.TestCase):
    def test_valid_scope(self):
        scope = _scope()
        self.assertEqual(scope.asset_ids, ("host-1",))

    def test_rejects_empty_asset_ids(self):
        with self.assertRaises(ScopeError):
            _scope(asset_ids=())

    def test_rejects_empty_asset_id_value(self):
        with self.assertRaises(ScopeError):
            _scope(asset_ids=("",))

    def test_rejects_empty_side_effects(self):
        with self.assertRaises(ScopeError):
            _scope(side_effects=())

    def test_rejects_write_effect(self):
        with self.assertRaises(ScopeError):
            _scope(side_effects=("write",))

    def test_rejects_unknown_effect(self):
        with self.assertRaises(ScopeError):
            _scope(side_effects=("exploit",))

    def test_requires_granted_by(self):
        with self.assertRaises(ScopeError):
            _scope(granted_by="")

    def test_rejects_inverted_window(self):
        with self.assertRaises(ScopeError):
            _scope(valid_from="2026-12-31T00:00:00Z", valid_until="2026-12-01T00:00:00Z")

    def test_rejects_bad_timestamp(self):
        with self.assertRaises(ScopeError):
            _scope(valid_from="not-a-time")

    def test_covers_matches_asset_effect_and_window(self):
        scope = _scope()
        self.assertTrue(scope.covers(asset_id="host-1", side_effect="active", at=NOW))
        self.assertFalse(scope.covers(asset_id="host-2", side_effect="active", at=NOW))
        self.assertFalse(scope.covers(asset_id="host-1", side_effect="read-only", at=NOW))

    def test_covers_respects_window_boundary(self):
        scope = _scope()
        before = datetime(2026, 11, 30, tzinfo=timezone.utc)
        after = datetime(2027, 1, 1, tzinfo=timezone.utc)
        self.assertFalse(scope.covers(asset_id="host-1", side_effect="active", at=before))
        self.assertFalse(scope.covers(asset_id="host-1", side_effect="active", at=after))

    def test_covers_normalizes_naive_datetime(self):
        scope = _scope()
        naive = datetime(2026, 12, 20, 12, 0, 0)
        self.assertTrue(scope.covers(asset_id="host-1", side_effect="active", at=naive))


class AuthorizationRegistryTest(unittest.TestCase):
    def setUp(self):
        self.registry = AuthorizationRegistry()

    def test_register_and_is_authorized(self):
        self.registry.register(_scope())
        self.assertTrue(
            self.registry.is_authorized(asset_id="host-1", side_effect="active", at=NOW)
        )
        self.assertFalse(
            self.registry.is_authorized(asset_id="host-2", side_effect="active", at=NOW)
        )

    def test_rejects_duplicate_scope_id(self):
        self.registry.register(_scope())
        with self.assertRaises(ValueError):
            self.registry.register(_scope())

    def test_revoke_stops_coverage(self):
        self.registry.register(_scope())
        self.registry.revoke("scope-1")
        self.assertFalse(
            self.registry.is_authorized(asset_id="host-1", side_effect="active", at=NOW)
        )

    def test_revoke_unknown_scope_raises(self):
        with self.assertRaises(ValueError):
            self.registry.revoke("no-such-scope")

    def test_list_excludes_revoked(self):
        self.registry.register(_scope())
        self.registry.register(_scope(scope_id="scope-2", asset_ids=("host-2",)))
        self.registry.revoke("scope-1")
        ids = [scope.scope_id for scope in self.registry.list()]
        self.assertEqual(ids, ["scope-2"])

    def test_is_authorized_without_at_uses_now(self):
        far_future = _scope(
            scope_id="scope-future",
            valid_from="2000-01-01T00:00:00Z",
            valid_until="2999-01-01T00:00:00Z",
            asset_ids=("host-9",),
        )
        self.registry.register(far_future)
        self.assertTrue(self.registry.is_authorized(asset_id="host-9", side_effect="active"))


class ToolWhitelistTest(unittest.TestCase):
    def test_check_membership(self):
        wl = ToolWhitelist(
            name="case-readonly", allowed_tools=("get_alert_context", "get_detection")
        )
        self.assertTrue(wl.check("get_detection"))
        self.assertFalse(wl.check("drop_table"))

    def test_rejects_empty_whitelist(self):
        with self.assertRaises(WhitelistError):
            ToolWhitelist(name="x", allowed_tools=())

    def test_rejects_missing_name(self):
        with self.assertRaises(WhitelistError):
            ToolWhitelist(name="", allowed_tools=("a",))

    def test_rejects_duplicate_tools(self):
        with self.assertRaises(WhitelistError):
            ToolWhitelist(name="x", allowed_tools=("a", "a"))


class PolicyGateTest(unittest.TestCase):
    def setUp(self):
        self.registry = AuthorizationRegistry()
        self.registry.register(_scope())
        self.gate = PolicyGate(self.registry)

    def test_write_always_denied(self):
        decision = self.gate.check(
            PolicyRequest(asset_id="host-1", side_effect="write", tier="read-only")
        )
        self.assertFalse(decision.allowed)

    def test_unknown_tier_denied(self):
        decision = self.gate.check(
            PolicyRequest(asset_id="host-1", side_effect="read-only", tier="bogus")
        )
        self.assertFalse(decision.allowed)

    def test_read_only_allowed_without_authorization(self):
        decision = self.gate.check(
            PolicyRequest(
                asset_id="unauthorized-host", side_effect="read-only", tier="read-only"
            )
        )
        self.assertTrue(decision.allowed)

    def test_active_without_scope_denied(self):
        decision = self.gate.check(
            PolicyRequest(
                asset_id="unauthorized-host",
                side_effect="active",
                tier="active-non-destructive",
            )
        )
        self.assertFalse(decision.allowed)

    def test_active_with_scope_allowed(self):
        decision = self.gate.check(
            PolicyRequest(
                asset_id="host-1", side_effect="active", tier="active-non-destructive"
            )
        )
        self.assertTrue(decision.allowed)

    def test_exploitation_requires_isolated_environment(self):
        decision = self.gate.check(
            PolicyRequest(
                asset_id="host-1",
                side_effect="active",
                tier="exploitation",
                isolated_environment=False,
            )
        )
        self.assertFalse(decision.allowed)

    def test_exploitation_with_isolated_environment_and_scope_allowed(self):
        decision = self.gate.check(
            PolicyRequest(
                asset_id="host-1",
                side_effect="active",
                tier="exploitation",
                isolated_environment=True,
            )
        )
        self.assertTrue(decision.allowed)

    def test_exploitation_without_scope_denied_even_if_isolated(self):
        decision = self.gate.check(
            PolicyRequest(
                asset_id="unauthorized-host",
                side_effect="active",
                tier="exploitation",
                isolated_environment=True,
            )
        )
        self.assertFalse(decision.allowed)

    def test_check_records_metadata_only_audit(self):
        with tempfile.TemporaryDirectory() as td:
            logger = AuditLogger(Path(td) / "audit")
            gate = PolicyGate(AuthorizationRegistry(), audit=logger)
            gate.check(PolicyRequest(
                asset_id="host-1", side_effect="read-only", tier="read-only"
            ))
            gate.check(PolicyRequest(
                asset_id="host-1",
                side_effect="active",
                tier="active-non-destructive",
            ))
            files = list((Path(td) / "audit").glob("audit-*.jsonl"))
            self.assertEqual(len(files), 1)
            rows = [
                json.loads(line)
                for line in files[0].read_text(encoding="utf-8").splitlines()
            ]
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(row["event"] == "policy_check" for row in rows))
        self.assertEqual(rows[0]["outcome"], "allowed")
        self.assertEqual(rows[0]["tier"], "read-only")
        self.assertEqual(rows[0]["side_effect"], "read-only")
        self.assertEqual(rows[0]["target"], "host-1")
        self.assertEqual(rows[1]["outcome"], "denied")
        self.assertEqual(rows[1]["tier"], "active-non-destructive")
        self.assertEqual(rows[1]["side_effect"], "active")


if __name__ == "__main__":
    unittest.main()
