"""平台骨架单测：provider 协议、注册表、垂直包与 doctor/capabilities CLI。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.composition import build_platform
from engine.packs import BUILTIN_PACKS, DomainPack, PackError, PackRegistry
from engine.providers import (
    Capability,
    CodeTreeProvider,
    LogFileProvider,
    Provider,
    ProviderError,
    ProviderHealth,
    ProviderRegistry,
)


class FakeProvider(Provider):
    def __init__(self, name="fake", status="ready", caps=None, closed=None, fail_close=False):
        self.name = name
        self._status = status
        self._caps = caps if caps is not None else (
            Capability("fake.read", ("主机/端点",), description="fake"),
        )
        self._closed = closed
        self._fail_close = fail_close

    def capabilities(self):
        return self._caps

    def health(self):
        return ProviderHealth(self._status)

    def close(self):
        if self._closed is not None:
            self._closed.append(self.name)
        if self._fail_close:
            raise OSError("close failed")


class CapabilityTest(unittest.TestCase):
    def test_write_capability_is_rejected(self):
        with self.assertRaises(ValueError):
            Capability("x.write", ("主机/端点",), side_effect="write")

    def test_active_requires_authorization(self):
        with self.assertRaises(ValueError):
            Capability("x.active", ("OT/医疗设备",), side_effect="active")
        cap = Capability(
            "x.active", ("OT/医疗设备",), side_effect="active", requires_authorization=True
        )
        self.assertTrue(cap.requires_authorization)

    def test_missing_id_or_domain_is_rejected(self):
        with self.assertRaises(ValueError):
            Capability("", ("主机/端点",))
        with self.assertRaises(ValueError):
            Capability("x.read", ())

    def test_unknown_health_status_is_rejected(self):
        with self.assertRaises(ValueError):
            ProviderHealth("ok")


class ProviderRegistryTest(unittest.TestCase):
    def test_register_and_list(self):
        registry = ProviderRegistry()
        registry.register(FakeProvider("b"))
        registry.register(FakeProvider("a"))
        self.assertEqual(registry.names(), ("a", "b"))
        self.assertEqual([p.name for p in registry.list()], ["a", "b"])
        self.assertEqual(len(registry.capabilities()), 2)

    def test_duplicate_and_unknown_are_rejected(self):
        registry = ProviderRegistry()
        registry.register(FakeProvider("dup"))
        with self.assertRaises(ProviderError):
            registry.register(FakeProvider("dup"))
        with self.assertRaises(ProviderError):
            registry.get("missing")

    def test_provider_without_capabilities_is_rejected(self):
        registry = ProviderRegistry()
        with self.assertRaises(ProviderError):
            registry.register(FakeProvider("empty", caps=()))

    def test_close_runs_in_reverse_order(self):
        closed: list[str] = []
        registry = ProviderRegistry()
        registry.register(FakeProvider("a", closed=closed))
        registry.register(FakeProvider("b", closed=closed))
        registry.close()
        self.assertEqual(closed, ["b", "a"])

    def test_close_failure_is_reported_and_other_providers_still_close(self):
        closed: list[str] = []
        registry = ProviderRegistry()
        registry.register(FakeProvider("a", closed=closed))
        registry.register(FakeProvider("b", closed=closed, fail_close=True))
        with self.assertRaises(ProviderError):
            registry.close()
        self.assertIn("a", closed)


class LogFileProviderTest(unittest.TestCase):
    def test_unconfigured_and_missing(self):
        self.assertEqual(LogFileProvider().health().status, "unconfigured")
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "nope.log"
            self.assertEqual(LogFileProvider(missing).health().status, "unavailable")

    def test_read_is_bounded(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "alerts.log"
            path.write_text("\n".join(f"line-{i}" for i in range(10)), encoding="utf-8")
            provider = LogFileProvider(path, max_lines=3)
            self.assertEqual(provider.health().status, "ready")
            self.assertEqual(provider.read(), ["line-0", "line-1", "line-2"])

    def test_read_without_config_raises(self):
        with self.assertRaises(ProviderError):
            LogFileProvider().read()


class MainInputProviderTest(unittest.TestCase):
    def test_load_input_reads_file_via_provider(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "alerts.jsonl"
            path.write_text('{"message": "a"}\n{"message": "b"}\n', encoding="utf-8")
            self.assertEqual(
                engine_main._load_input(str(path)),
                '{"message": "a"}\n{"message": "b"}',
            )

    def test_load_input_missing_file_reports_error(self):
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "nope.jsonl"
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                with self.assertRaises(engine_main._InputError):
                    engine_main._load_input(str(missing))
            self.assertIn("文件不存在", err.getvalue())

    def test_load_input_warns_and_caps_at_provider_limit(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "big.log"
            path.write_text(
                "\n".join(f"line-{i}" for i in range(engine_main.MAX_INPUT_LINES + 2)),
                encoding="utf-8",
            )
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                payload = engine_main._load_input(str(path))
            self.assertEqual(len(payload.splitlines()), engine_main.MAX_INPUT_LINES)
            self.assertIn("仅读取前", err.getvalue())


class CodeTreeProviderTest(unittest.TestCase):
    def test_lists_supported_files_and_skips_hidden_dirs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "pkg").mkdir()
            (root / "pkg" / "a.py").write_text("x = 1\n", encoding="utf-8")
            (root / "b.js").write_text("let x = 1;\n", encoding="utf-8")
            (root / "notes.txt").write_text("x\n", encoding="utf-8")
            (root / ".git").mkdir()
            (root / ".git" / "hook.py").write_text("x = 1\n", encoding="utf-8")
            provider = CodeTreeProvider(root)
            self.assertEqual(provider.health().status, "ready")
            self.assertEqual(provider.read(), ["b.js", "pkg/a.py"])

    def test_health_and_read_errors(self):
        self.assertEqual(CodeTreeProvider().health().status, "unconfigured")
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "nope"
            self.assertEqual(CodeTreeProvider(missing).health().status, "unavailable")
        with self.assertRaises(ProviderError):
            CodeTreeProvider().read()

    def test_results_are_sorted_across_subdirectories(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "z.js").write_text("let z = 1;\n", encoding="utf-8")
            (root / "a").mkdir()
            (root / "a" / "a.py").write_text("x = 1\n", encoding="utf-8")
            self.assertEqual(CodeTreeProvider(root).read(), ["a/a.py", "z.js"])

    def test_scan_options_filter_and_count_skips(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "keep.py").write_text("x = 1\n", encoding="utf-8")
            (root / "other.js").write_text("let x = 1;\n", encoding="utf-8")
            (root / "big.py").write_text("x = 1\n" * 50, encoding="utf-8")
            (root / "build").mkdir()
            (root / "build" / "gen.py").write_text("x = 1\n", encoding="utf-8")
            (root / ".hidden").mkdir()
            (root / ".hidden" / "h.py").write_text("x = 1\n", encoding="utf-8")
            provider = CodeTreeProvider(
                root,
                extensions=(".py",),
                excluded_dirs=frozenset({"build"}),
                skip_symlinks=True,
                max_file_bytes=20,
            )
            scan = provider.scan()
            # 指定 excluded_dirs 后只按该集合排除，不再额外跳过所有隐藏目录。
            self.assertEqual(
                [f.relative for f in scan.files], [".hidden/h.py", "keep.py"]
            )
            self.assertEqual(scan.skipped.get("too_large"), 1)

    def test_scan_total_bytes_and_symlink_skip(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "a.py").write_text("x = 1\n", encoding="utf-8")
            (root / "b.py").write_text("x = 1\n", encoding="utf-8")
            target = root / "a.py"
            try:
                (root / "link.py").symlink_to(target)
            except OSError:
                self.skipTest("当前平台不支持创建符号链接")
            provider = CodeTreeProvider(
                root, extensions=(".py",), skip_symlinks=True, max_total_bytes=6
            )
            scan = provider.scan()
            self.assertEqual([f.relative for f in scan.files], ["a.py"])
            self.assertTrue(scan.truncated)
            self.assertEqual(scan.skipped.get("symlink"), 1)


class PackTest(unittest.TestCase):
    def test_available_pack_requires_provider(self):
        with self.assertRaises(PackError):
            DomainPack("x", "X", "s", ("主机/端点",), status="available")

    def test_validation_rejects_missing_provider_and_capability(self):
        registry = ProviderRegistry()
        registry.register(FakeProvider("logfile"))
        with self.assertRaises(PackError):
            DomainPack("x", "X", "s", ("主机/端点",), providers=("nope",), status="partial").validate(registry)
        with self.assertRaises(PackError):
            DomainPack(
                "x", "X", "s", ("主机/端点",), providers=("logfile",),
                required_capabilities=("missing.cap",), status="partial",
            ).validate(registry)

    def test_builtin_packs_reference_registered_providers(self):
        platform = build_platform()
        try:
            self.assertEqual(
                platform.packs.names(), ("code-security", "enterprise", "hospital-edge")
            )
        finally:
            platform.close()


class PlatformTest(unittest.TestCase):
    def test_doctor_reports_unconfigured_without_issue(self):
        platform = build_platform()
        try:
            report = platform.doctor()
        finally:
            platform.close()
        self.assertTrue(report["ready"])
        self.assertEqual(report["issues"], [])
        statuses = {p["name"]: p["status"] for p in report["providers"]}
        self.assertEqual(statuses, {
            "logfile": "unconfigured",
            "codetree": "unconfigured",
            "inventory": "unconfigured",
            "flow": "unconfigured",
            "cloud": "unconfigured",
            "web": "unconfigured",
            "host": "unconfigured",
            "identity": "unconfigured",
            "falco": "unconfigured",
        })

    def test_doctor_reports_unavailable_as_issue(self):
        with tempfile.TemporaryDirectory() as td:
            platform = build_platform(Path(td) / "missing.log", Path(td) / "missing")
            try:
                report = platform.doctor()
            finally:
                platform.close()
        self.assertFalse(report["ready"])
        self.assertEqual(len(report["issues"]), 2)

    def test_capabilities_lists_declared_ids(self):
        platform = build_platform()
        try:
            report = platform.capabilities()
        finally:
            platform.close()
        ids = {cap["id"] for caps in report["providers"].values() for cap in caps}
        self.assertEqual(ids, {"logs.file", "code.tree", "inventory.passive", "network.flow", "cloud.config", "web.log", "host.snapshot", "identity.snapshot", "runtime.falco"})
        self.assertTrue(all(cap["side_effect"] == "read-only" for caps in report["providers"].values() for cap in caps))

    def test_capabilities_reports_connector_schema(self):
        platform = build_platform()
        try:
            report = platform.capabilities()
        finally:
            platform.close()
        self.assertEqual(report["connector_schema"],
                         {"version": "1.0", "kinds": ["alert"]})

    def test_probe_log_connector_reports_failure(self):
        from engine.composition.platform import _probe_log_connector

        probe = _probe_log_connector(LogFileProvider(None))
        self.assertFalse(probe["ok"])
        self.assertEqual(probe["checked"], 0)

    def test_capabilities_reports_detector_rules(self):
        from engine.detect.detector import Detector

        platform = build_platform()
        try:
            report = platform.capabilities()
        finally:
            platform.close()
        detector = Detector()
        self.assertEqual(report["detector"]["rule_count"], detector.count)
        self.assertEqual(report["detector"]["rules_fingerprint"], detector.fingerprint)


class PolicyIntegrationTest(unittest.TestCase):
    def _active_platform(self, scopes=()):
        from engine.composition.platform import Platform
        from engine.policy import AuthorizationRegistry, PolicyGate

        auth = AuthorizationRegistry()
        for scope in scopes:
            auth.register(scope)
        registry = ProviderRegistry()
        registry.register(
            FakeProvider(
                "probe",
                caps=(
                    Capability(
                        "probe.active",
                        ("OT/医疗设备",),
                        side_effect="active",
                        requires_authorization=True,
                    ),
                ),
            )
        )
        return Platform(providers=registry, packs=PackRegistry(), policy=PolicyGate(auth))

    def _scope(self):
        from engine.policy import AuthorizationScope

        return AuthorizationScope(
            scope_id="scope-probe",
            asset_ids=("probe",),
            side_effects=("active",),
            granted_by="test",
            valid_from="2026-01-01T00:00:00Z",
            valid_until="2027-01-01T00:00:00Z",
        )

    def test_doctor_checks_policy_for_read_only_capabilities(self):
        platform = build_platform()
        try:
            report = platform.doctor()
        finally:
            platform.close()
        self.assertTrue(report["ready"])
        self.assertEqual(
            report["policy"]["tiers"],
            ["read-only", "active-non-destructive", "exploitation"],
        )
        self.assertEqual(report["policy"]["authorization_scopes"], 0)
        for entry in report["providers"]:
            self.assertTrue(entry["policy"])
            self.assertTrue(all(item["allowed"] for item in entry["policy"]))
            self.assertTrue(
                all(item["tier"] == "read-only" for item in entry["policy"])
            )

    def test_active_capability_without_authorization_is_issue(self):
        platform = self._active_platform()
        report = platform.doctor()
        self.assertFalse(report["ready"])
        self.assertTrue(any("策略拒绝" in issue for issue in report["issues"]))
        entry = report["providers"][0]
        self.assertFalse(entry["policy"][0]["allowed"])
        self.assertEqual(entry["policy"][0]["tier"], "active-non-destructive")

    def test_active_capability_with_authorization_passes(self):
        platform = self._active_platform([self._scope()])
        report = platform.doctor()
        self.assertTrue(report["ready"])
        self.assertEqual(report["policy"]["authorization_scopes"], 1)
        self.assertTrue(report["providers"][0]["policy"][0]["allowed"])

    def test_policy_check_exploitation_requires_isolated_environment(self):
        platform = self._active_platform([self._scope()])
        denied = platform.policy_check(
            asset_id="probe", side_effect="active", tier="exploitation"
        )
        self.assertFalse(denied.allowed)
        self.assertIn("隔离环境", denied.reason)
        allowed = platform.policy_check(
            asset_id="probe",
            side_effect="active",
            tier="exploitation",
            isolated_environment=True,
        )
        self.assertTrue(allowed.allowed)

    def test_capabilities_reports_policy_summary(self):
        platform = build_platform()
        try:
            report = platform.capabilities()
        finally:
            platform.close()
        self.assertEqual(report["policy"]["authorization_scopes"], 0)
        self.assertIn("exploitation", report["policy"]["tiers"])


class PlatformCliTest(unittest.TestCase):
    def _run(self, argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = engine_main.run(argv)
        return code, out.getvalue()

    def test_doctor_json(self):
        code, out = self._run(["doctor", "--json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertTrue(report["ready"])

    def test_doctor_with_paths(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "a.log"
            log.write_text("alert\n", encoding="utf-8")
            code, out = self._run(
                ["doctor", "--log-file", str(log), "--code-root", td]
            )
        self.assertEqual(code, 0)
        self.assertIn("logfile: ready", out)
        self.assertIn("codetree: ready", out)
        self.assertIn("connector schema 1.0 校验 1 条", out)
        self.assertIn("策略门：分级=read-only/active-non-destructive/exploitation", out)

    def test_doctor_probes_log_connector(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "a.jsonl"
            log.write_text(
                json.dumps({"source": "auth", "severity": "high",
                            "message": "failed login"}) + "\n",
                encoding="utf-8",
            )
            platform = build_platform(log, None)
            try:
                report = platform.doctor()
            finally:
                platform.close()
        entry = next(p for p in report["providers"] if p["name"] == "logfile")
        self.assertTrue(entry["connector"]["ok"])
        self.assertEqual(entry["connector"]["checked"], 1)
        self.assertEqual(entry["connector"]["schema_version"], "1.0")

    def test_doctor_missing_path_returns_findings(self):
        with tempfile.TemporaryDirectory() as td:
            code, out = self._run(["doctor", "--log-file", str(Path(td) / "nope")])
        self.assertEqual(code, 1)
        self.assertIn("问题：", out)

    def test_capabilities_json(self):
        code, out = self._run(["capabilities", "--json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertIn("logs.file", str(report))


if __name__ == "__main__":
    unittest.main()