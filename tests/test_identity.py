"""身份/账号快照单测：provider、IdentitySnapshot schema、connector、平台装配与 CLI。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.composition import build_platform
from engine.connectors import (
    ConnectorError,
    IDENTITY_SCHEMA_VERSION,
    IdentityPolicy,
    IdentitySnapshot,
    IdentitySnapshotConnector,
)
from engine.providers import IdentitySnapshotProvider, ProviderError


def _snapshot(**overrides) -> dict:
    base = {
        "schema_version": IDENTITY_SCHEMA_VERSION,
        "source": "iam-export",
        "observed_at": "2026-12-20T08:00:00Z",
        "domain": "hospital.example",
        "idp": "LDAP",
        "users": [
            {"name": "nurse01", "role": "USER", "enabled": True, "mfa": True,
             "password_age_days": 30, "last_login_days": 0},
            {"name": "admin", "role": "admin", "enabled": True, "mfa": False,
             "password_age_days": 180},
        ],
        "policy": {
            "min_password_length": 6, "lockout_threshold": 0,
            "mfa_required": False, "password_max_age_days": 0,
        },
    }
    base.update(overrides)
    return base


class IdentityProviderTest(unittest.TestCase):
    def test_health_states(self):
        self.assertEqual(IdentitySnapshotProvider().health().status, "unconfigured")
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "nope.jsonl"
            self.assertEqual(
                IdentitySnapshotProvider(missing).health().status, "unavailable")
            path = Path(td) / "identity.jsonl"
            path.write_text("{}\n", encoding="utf-8")
            self.assertEqual(IdentitySnapshotProvider(path).health().status, "ready")

    def test_read_is_bounded_and_declares_capability(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "identity.jsonl"
            path.write_text("a\nb\nc\n", encoding="utf-8")
            provider = IdentitySnapshotProvider(path, max_lines=2)
            self.assertEqual(provider.read(), ["a", "b"])
            cap = provider.capabilities()[0]
            self.assertEqual(cap.id, "identity.snapshot")
            self.assertEqual(cap.side_effect, "read-only")
            self.assertEqual(cap.domains, ("身份/账号",))

    def test_read_unconfigured_raises(self):
        with self.assertRaises(ProviderError):
            IdentitySnapshotProvider().read()


class IdentitySnapshotTest(unittest.TestCase):
    def test_valid_snapshot_derives_key_and_normalizes(self):
        snap = IdentitySnapshot.from_dict(_snapshot())
        self.assertTrue(snap.identity_key.startswith("idn-"))
        self.assertEqual(len(snap.identity_key), 20)
        self.assertEqual(snap.idp, "LDAP")
        self.assertEqual([user.name for user in snap.users], ["admin", "nurse01"])
        self.assertEqual(snap.users[1].role, "user")
        self.assertEqual(snap.users[0].password_age_days, 180)
        self.assertIsNone(snap.users[0].last_login_days)
        self.assertEqual(snap.policy.min_password_length, 6)
        again = IdentitySnapshot.from_dict(_snapshot())
        self.assertEqual(snap.identity_key, again.identity_key)
        data = snap.to_dict()
        self.assertEqual(IdentitySnapshot.from_dict(data).identity_key,
                         snap.identity_key)

    def test_optional_fields_default(self):
        minimal = {
            "schema_version": IDENTITY_SCHEMA_VERSION,
            "source": "iam-export",
            "observed_at": "2026-12-20T08:00:00Z",
            "domain": "edge.example",
        }
        snap = IdentitySnapshot.from_dict(minimal)
        self.assertEqual((snap.idp, snap.users), ("", ()))
        self.assertEqual(snap.policy, IdentityPolicy())
        self.assertEqual(snap.to_dict()["policy"], {
            "min_password_length": 0, "lockout_threshold": 0,
            "mfa_required": False, "password_max_age_days": 0,
        })

    def test_unknown_missing_and_version_rejected(self):
        with self.assertRaises(ConnectorError):
            IdentitySnapshot.from_dict(_snapshot(extra=1))
        missing = _snapshot()
        missing.pop("domain")
        with self.assertRaises(ConnectorError):
            IdentitySnapshot.from_dict(missing)
        with self.assertRaises(ConnectorError):
            IdentitySnapshot.from_dict(_snapshot(schema_version="9.9"))

    def test_bad_values_rejected(self):
        bad_cases = [
            {"source": ""},
            {"source": "x" * 200},
            {"domain": ""},
            {"domain": "x" * 300},
            {"idp": 1},
            {"users": "admin"},
            {"users": [{"name": "a", "role": "admin", "enabled": True}]},
            {"users": [{"name": "a", "role": "root", "enabled": True, "mfa": True}]},
            {"users": [{"name": "a", "role": "admin", "enabled": "yes", "mfa": True}]},
            {"users": [{"name": "a", "role": "admin", "enabled": True, "mfa": 1}]},
            {"users": [{"name": "a", "role": "admin", "enabled": True, "mfa": True,
                        "password_age_days": -1}]},
            {"users": [{"name": "a", "role": "admin", "enabled": True, "mfa": True,
                        "password_age_days": True}]},
            {"users": [{"name": "a", "role": "admin", "enabled": True, "mfa": True,
                        "extra": 1}]},
            {"users": [
                {"name": "a", "role": "admin", "enabled": True, "mfa": True},
                {"name": "a", "role": "user", "enabled": True, "mfa": True},
            ]},
            {"policy": "strict"},
            {"policy": {"min_password_length": 999}},
            {"policy": {"lockout_threshold": -1}},
            {"policy": {"mfa_required": "yes"}},
            {"policy": {"password_max_age_days": True}},
            {"policy": {"extra": 1}},
        ]
        for overrides in bad_cases:
            with self.subTest(overrides=overrides):
                with self.assertRaises(ConnectorError):
                    IdentitySnapshot.from_dict(_snapshot(**overrides))

    def test_identity_key_mismatch_rejected(self):
        with self.assertRaises(ConnectorError):
            IdentitySnapshot.from_dict(
                _snapshot(identity_key="idn-0000000000000000"))


class IdentityConnectorTest(unittest.TestCase):
    def test_connector_reads_records_and_skips_blank(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "identity.jsonl"
            path.write_text(
                json.dumps(_snapshot()) + "\n\n"
                + json.dumps(_snapshot(domain="lab.example")) + "\n",
                encoding="utf-8")
            records = IdentitySnapshotConnector(path).records()
        self.assertEqual(len(records), 2)
        self.assertEqual(records[1].domain, "lab.example")

    def test_connector_error_has_line_number_without_raw(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "identity.jsonl"
            path.write_text(json.dumps(_snapshot()) + "\n{not json secret=abc\n",
                             encoding="utf-8")
            with self.assertRaises(ConnectorError) as ctx:
                IdentitySnapshotConnector(path).records()
        self.assertIn("line 2", str(ctx.exception))
        self.assertNotIn("secret=abc", str(ctx.exception))


class IdentityPlatformTest(unittest.TestCase):
    def test_doctor_probes_identity_connector(self):
        platform = build_platform(identity_file="examples/identity-snapshots.jsonl")
        try:
            report = platform.doctor()
        finally:
            platform.close()
        entry = next(p for p in report["providers"] if p["name"] == "identity")
        self.assertEqual(entry["status"], "ready")
        self.assertTrue(entry["connector"]["ok"])
        self.assertEqual(entry["connector"]["checked"], 2)
        self.assertEqual(entry["connector"]["schema_version"], "1.0")
        pack = next(p for p in report["packs"] if p["id"] == "enterprise")
        self.assertEqual(pack["status"], "partial")
        self.assertIn("identity", pack["providers"])
        self.assertIn("身份/账号", pack["domains"])

    def test_doctor_reports_invalid_identity_as_issue(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "identity.jsonl"
            path.write_text("{broken\n", encoding="utf-8")
            platform = build_platform(identity_file=path)
            try:
                report = platform.doctor()
            finally:
                platform.close()
        self.assertFalse(report["ready"])
        self.assertTrue(any("identity" in issue for issue in report["issues"]))

    def test_doctor_and_capabilities_with_identity_file(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run([
                "doctor", "--identity-file", "examples/identity-snapshots.jsonl"])
        self.assertEqual(code, 0, err.getvalue())
        self.assertIn("identity: ready", out.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = engine_main.run([
                "capabilities", "--identity-file",
                "examples/identity-snapshots.jsonl", "--json",
            ])
        self.assertEqual(code, 0)
        report = json.loads(out.getvalue())
        self.assertIn("identity.snapshot", json.dumps(report))


if __name__ == "__main__":
    unittest.main()
