"""书面授权范围文件加载单测：格式失败关闭、通配拒绝、CLI 接入。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from engine import main as engine_main
from engine.policy import (
    AUTH_SCHEMA_VERSION,
    AuthorizationLoadError,
    load_authorizations,
)


def _scope(**overrides) -> dict:
    base = {
        "scope_id": "s1",
        "asset_ids": ["asset-1"],
        "side_effects": ["active"],
        "granted_by": "设备科",
        "valid_from": "2026-01-01T00:00:00Z",
        "valid_until": "2027-01-01T00:00:00Z",
        "note": "书面授权记录",
    }
    base.update(overrides)
    return base


def _doc(scopes=None, **overrides) -> dict:
    base = {
        "schema_version": AUTH_SCHEMA_VERSION,
        "scopes": [_scope()] if scopes is None else scopes,
    }
    base.update(overrides)
    return base


class LoadAuthorizationsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def _write(self, data, name="auth.json") -> Path:
        path = self.dir / name
        if isinstance(data, str):
            path.write_text(data, encoding="utf-8")
        else:
            path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        return path

    def test_valid_file_registers_scope(self):
        registry = load_authorizations(self._write(_doc()))
        self.assertEqual(registry.names(), ("s1",))
        moment = datetime(2026, 6, 1, tzinfo=timezone.utc)
        self.assertTrue(registry.is_authorized(
            asset_id="asset-1", side_effect="active", at=moment))
        self.assertFalse(registry.is_authorized(
            asset_id="asset-2", side_effect="active", at=moment))
        self.assertFalse(registry.is_authorized(
            asset_id="asset-1", side_effect="read-only", at=moment))
        self.assertFalse(registry.is_authorized(
            asset_id="asset-1", side_effect="active",
            at=datetime(2027, 2, 1, tzinfo=timezone.utc)))

    def test_note_is_optional(self):
        scope = _scope()
        scope.pop("note")
        registry = load_authorizations(self._write(_doc(scopes=[scope])))
        self.assertEqual(registry.list()[0].note, "")

    def test_unknown_and_missing_fields_rejected(self):
        bad_docs = [
            _doc(extra=1),
            _doc(scopes=[_scope(force=True)]),
            _doc(scopes=[{k: v for k, v in _scope().items() if k != "granted_by"}]),
            _doc(scopes=[_scope(scope_id="")]),
            _doc(scopes=[_scope(asset_ids=[])]),
            _doc(scopes=[_scope(side_effects=[])]),
            _doc(scopes=[_scope(note=1)]),
        ]
        for index, doc in enumerate(bad_docs):
            with self.subTest(index=index):
                with self.assertRaises(AuthorizationLoadError):
                    load_authorizations(self._write(doc, f"bad{index}.json"))

    def test_schema_and_shape_rejected(self):
        bad_docs = [
            _doc(schema_version="2.0"),
            _doc(scopes="nope"),
            _doc(scopes=[1]),
            _doc(scopes=[_scope(asset_ids="asset-1")]),
            _doc(scopes=[_scope(side_effects="active")]),
            _doc(scopes=[_scope(valid_until="2025-01-01T00:00:00Z")]),
            _doc(scopes=[_scope(valid_from="not-a-time")]),
            [],
        ]
        for index, doc in enumerate(bad_docs):
            with self.subTest(index=index):
                with self.assertRaises(AuthorizationLoadError):
                    load_authorizations(self._write(doc, f"shape{index}.json"))

    def test_write_and_wildcard_assets_rejected(self):
        for assets in (["*"], ["10.0.0.*"], ["asset-1", "*"]):
            with self.subTest(assets=assets):
                with self.assertRaises(AuthorizationLoadError):
                    load_authorizations(
                        self._write(_doc(scopes=[_scope(asset_ids=assets)])))
        with self.assertRaises(AuthorizationLoadError):
            load_authorizations(
                self._write(_doc(scopes=[_scope(side_effects=["write"])])))

    def test_duplicate_scope_rejected(self):
        with self.assertRaises(AuthorizationLoadError):
            load_authorizations(self._write(_doc(scopes=[_scope(), _scope()])))

    def test_invalid_json_and_missing_file(self):
        with self.assertRaises(AuthorizationLoadError):
            load_authorizations(self._write("{not json"))
        with self.assertRaises(AuthorizationLoadError):
            load_authorizations(self.dir / "missing.json")


class AuthorizationCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def _write(self, tmp, data) -> Path:
        path = Path(tmp) / "auth.json"
        path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        return path

    def test_capabilities_reports_loaded_scopes(self):
        with tempfile.TemporaryDirectory() as td:
            path = self._write(td, _doc())
            code, out, _ = self._run(
                ["capabilities", "--authorizations", str(path), "--json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(report["policy"]["authorization_scopes"], 1)

    def test_doctor_accepts_authorizations(self):
        with tempfile.TemporaryDirectory() as td:
            path = self._write(td, _doc())
            code, out, _ = self._run(
                ["doctor", "--authorizations", str(path)])
        self.assertEqual(code, 0)
        self.assertIn("授权范围 1 个", out)

    def test_invalid_authorizations_returns_usage(self):
        with tempfile.TemporaryDirectory() as td:
            path = self._write(td, _doc(schema_version="9.9"))
            code, _, err = self._run(
                ["doctor", "--authorizations", str(path)])
        self.assertEqual(code, 2)
        self.assertIn("授权范围加载失败", err)


if __name__ == "__main__":
    unittest.main()
