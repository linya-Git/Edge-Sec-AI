"""离线依赖清单解析、确定性规则、固定集门禁与 deps 子命令单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from bench.deps_gate import run_gate
from engine import main as engine_main
from engine.detect.deps import (
    DEPENDENCY_RULES,
    DepsDetector,
    ManifestError,
    dependency_rules_fingerprint,
    parse_manifest,
    parse_package_json,
    parse_requirements,
    scan_manifests,
)


class ParseRequirementsTest(unittest.TestCase):
    def test_parses_exact_and_range_with_line_numbers(self):
        entries = parse_requirements(
            "# comment\n\nrequests==2.31.0\nflask>=2.0 ; python_version >= '3.8'\n"
            "PyYAML[x]  ==  6.0  # inline\n", "requirements.txt")
        self.assertEqual(
            [(e.ecosystem, e.name, e.spec, e.line) for e in entries],
            [("pypi", "requests", "==2.31.0", 3),
             ("pypi", "flask", ">=2.0", 4),
             ("pypi", "pyyaml", "==6.0", 5)],
        )
        self.assertTrue(all(e.kind == "package" for e in entries))

    def test_plaintext_index_url_records_host_only(self):
        entries = parse_requirements(
            "--index-url http://user:secret@mirror.example/simple?x=1\n"
            "-i https://pypi.org/simple\n--extra-index-url http://extra.example/simple\n",
            "requirements.txt")
        self.assertEqual(
            [(e.kind, e.name, e.line) for e in entries],
            [("index", "mirror.example", 1), ("index", "extra.example", 3)],
        )
        self.assertNotIn("secret", json.dumps(
            [e.to_dict() for e in entries], ensure_ascii=False))

    def test_include_options_are_not_expanded_and_garbage_skipped(self):
        entries = parse_requirements(
            "-r base.txt\n-c constraints.txt\n--hash=sha256:abc\n!!bad line\n",
            "requirements.txt")
        self.assertEqual(entries, ())

    def test_line_length_is_bounded(self):
        long_line = "requests==" + "1" * 10000
        entries = parse_requirements(long_line + "\n", "requirements.txt")
        self.assertEqual(entries, ())


class ParsePackageJsonTest(unittest.TestCase):
    def test_parses_sections_sorted(self):
        text = json.dumps({
            "dependencies": {"zod": "3.22.4", "express": "4.18.2"},
            "devDependencies": {"eslint": "8.56.0"},
            "optionalDependencies": {"fsevents": "^2.3.0"},
            "name": "demo",
        })
        entries = parse_package_json(text, "web/package.json")
        self.assertEqual(
            [(e.ecosystem, e.name, e.spec, e.line) for e in entries],
            [("npm", "express", "4.18.2", 0), ("npm", "zod", "3.22.4", 0),
             ("npm", "eslint", "8.56.0", 0), ("npm", "fsevents", "^2.3.0", 0)],
        )

    def test_bad_json_and_bad_sections_rejected_without_raw(self):
        with self.assertRaises(ManifestError) as ctx:
            parse_package_json("{broken secret=abc", "package.json")
        self.assertIn("package.json", str(ctx.exception))
        self.assertNotIn("secret", str(ctx.exception))
        with self.assertRaises(ManifestError):
            parse_package_json("[]", "package.json")
        with self.assertRaises(ManifestError):
            parse_package_json('{"dependencies": []}', "package.json")
        with self.assertRaises(ManifestError):
            parse_package_json('{"dependencies": {"a": 1}}', "package.json")


class ParsePyprojectTomlTest(unittest.TestCase):
    def test_parses_project_optional_and_groups(self):
        from engine.detect.deps import parse_pyproject_toml

        entries = parse_pyproject_toml(
            '[project]\n'
            'name = "demo"\n'
            'dependencies = ["requests==2.31.0", "flask>=2.0 ; python_version >= \'3.8\'"]\n'
            '[project.optional-dependencies]\n'
            'dev = ["pytest>=7.0"]\n'
            'docs = ["PyYAML"]\n'
            '[dependency-groups]\n'
            'test = ["ruff", {include-group = "dev"}]\n',
            "pyproject.toml")
        self.assertEqual(
            [(e.ecosystem, e.name, e.spec, e.line, e.kind) for e in entries],
            [("pypi", "requests", "==2.31.0", 0, "package"),
             ("pypi", "flask", ">=2.0", 0, "package"),
             ("pypi", "pytest", ">=7.0", 0, "package"),
             ("pypi", "pyyaml", "", 0, "package"),
             ("pypi", "ruff", "", 0, "package")],
        )

    def test_bad_toml_and_bad_fields_rejected_without_raw(self):
        from engine.detect.deps import parse_pyproject_toml

        for text in (
            "[[[ secret-token",
            '[project]\ndependencies = "requests==2.31.0"\n',
            '[project]\ndependencies = [1]\n',
            '[project]\noptional-dependencies = ["x"]\n',
            '[dependency-groups]\ntest = "ruff"\n',
            'project = "x"\n',
        ):
            with self.subTest(text=text):
                with self.assertRaises(ManifestError) as ctx:
                    parse_pyproject_toml(text, "pyproject.toml")
                self.assertNotIn("secret-token", str(ctx.exception))

    def test_parses_poetry_tables_dev_and_groups(self):
        from engine.detect.deps import parse_pyproject_toml

        entries = parse_pyproject_toml(
            '[tool.poetry.dependencies]\n'
            'python = "^3.11"\n'
            'requests = "2.31.0"\n'
            'click = { version = ">=8.0, <9.0", optional = true }\n'
            'localpkg = { path = "../local" }\n'
            '[tool.poetry.dev-dependencies]\n'
            'pytest = "^8.0"\n'
            '[tool.poetry.group.docs.dependencies]\n'
            'sphinx = "*"\n',
            "pyproject.toml")
        self.assertEqual(
            [(e.name, e.spec) for e in entries],
            [("click", ">=8.0, <9.0"), ("localpkg", ""),
             ("requests", "==2.31.0"), ("pytest", "^8.0"),
             ("sphinx", "*")],
        )

    def test_poetry_bad_values_rejected_without_raw(self):
        from engine.detect.deps import parse_pyproject_toml

        for text in (
            '[tool.poetry]\ndependencies = ["secret-token"]\n',
            '[tool.poetry.dependencies]\nrequests = 1\n',
            '[tool.poetry.dependencies]\nrequests = { version = 1 }\n',
            '[tool.poetry]\ngroup = "secret-token"\n',
            '[tool.poetry.group.dev]\ndependencies = "secret-token"\n',
            'tool = "secret-token"\n',
        ):
            with self.subTest(text=text):
                with self.assertRaises(ManifestError) as ctx:
                    parse_pyproject_toml(text, "pyproject.toml")
                self.assertNotIn("secret-token", str(ctx.exception))

    def test_poetry_rules_clean_and_dirty(self):
        from engine.detect.deps import parse_pyproject_toml

        clean = parse_pyproject_toml(
            '[tool.poetry.dependencies]\npython = "^3.11"\nrequests = "2.31.0"\n',
            "pyproject.toml")
        self.assertEqual(DepsDetector().detect(clean), ())
        dirty = parse_pyproject_toml(
            '[tool.poetry.dependencies]\nflask = "^2.0"\nlocalpkg = { path = "../local" }\n',
            "pyproject.toml")
        self.assertEqual([f.rule_id for f in DepsDetector().detect(dirty)],
                         ["wildcard_dependency", "unpinned_dependency"])

    def test_pyproject_is_discovered_and_detected(self):
        with tempfile.TemporaryDirectory() as td:
            Path(td, "pyproject.toml").write_text(
                '[project]\ndependencies = ["requests==2.31.0", "flask>=2.0"]\n',
                encoding="utf-8")
            scan = scan_manifests(td)
            self.assertEqual(scan.manifest_count, 1)
            findings = DepsDetector().detect(scan.entries)
            self.assertEqual([f.rule_id for f in findings],
                             ["unpinned_dependency"])
            self.assertEqual(findings[0].source, "pyproject.toml")
            self.assertEqual(findings[0].evidence,
                             "flask 版本声明 >=2.0（pyproject.toml）")

    def test_invalid_pyproject_raises_manifest_error(self):
        with tempfile.TemporaryDirectory() as td:
            Path(td, "pyproject.toml").write_text("[[[", encoding="utf-8")
            with self.assertRaises(ManifestError):
                scan_manifests(td)


class ParseLockfilesTest(unittest.TestCase):
    def test_package_lock_v3_packages_and_scoped_names(self):
        from engine.detect.deps import parse_package_lock

        entries = parse_package_lock(json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "demo"},
                "node_modules/express": {"version": "4.18.2"},
                "node_modules/@scope/pkg": {"version": "1.0.0"},
                "node_modules/link": {"link": True},
                "packages/other": {"version": "9.9.9"},
            },
        }), "package-lock.json")
        self.assertEqual(
            [(e.ecosystem, e.name, e.spec, e.line) for e in entries],
            [("npm", "@scope/pkg", "1.0.0", 0),
             ("npm", "express", "4.18.2", 0)],
        )

    def test_package_lock_v1_nested_dependencies(self):
        from engine.detect.deps import parse_package_lock

        entries = parse_package_lock(json.dumps({
            "lockfileVersion": 1,
            "dependencies": {
                "express": {"version": "4.18.2", "dependencies": {
                    "ms": {"version": "2.0.0"}}},
            },
        }), "package-lock.json")
        self.assertEqual(
            [(e.name, e.spec) for e in entries],
            [("express", "4.18.2"), ("ms", "2.0.0")],
        )

    def test_package_lock_bad_inputs_rejected_without_raw(self):
        from engine.detect.deps import parse_package_lock

        for text in (
            "{broken secret-token",
            json.dumps([]),
            json.dumps({"packages": {"node_modules/x": "1.0.0"}}),
            json.dumps({"packages": {"node_modules/x": {"version": "latest"}}}),
            json.dumps({"dependencies": {"x": {"version": "file:../secret-token"}}}),
            json.dumps({"dependencies": {"x": {}}}),
            json.dumps({"dependencies": "x"}),
        ):
            with self.subTest(text=text):
                with self.assertRaises(ManifestError) as ctx:
                    parse_package_lock(text, "package-lock.json")
                self.assertNotIn("secret-token", str(ctx.exception))

    def test_poetry_lock_parses_pinned_versions(self):
        from engine.detect.deps import parse_poetry_lock

        entries = parse_poetry_lock(
            '[[package]]\nname = "requests"\nversion = "2.31.0"\n'
            '[[package]]\nname = "PyYAML"\nversion = "v6.0.1"\n',
            "poetry.lock")
        self.assertEqual(
            [(e.ecosystem, e.name, e.spec) for e in entries],
            [("pypi", "requests", "==2.31.0"),
             ("pypi", "pyyaml", "==6.0.1")],
        )
        self.assertEqual(parse_poetry_lock("[metadata]\nlock-version = \"2.0\"\n",
                                           "poetry.lock"), ())

    def test_poetry_lock_bad_inputs_rejected_without_raw(self):
        from engine.detect.deps import parse_poetry_lock

        for text in (
            "[[[ secret-token",
            'package = "x"\n',
            '[[package]]\nname = "x"\n',
            '[[package]]\nname = "x"\nversion = "latest-secret-token"\n',
            '[[package]]\nversion = "1.0.0"\n',
            '[[package]]\nname = "x"\nversion = 1\n',
        ):
            with self.subTest(text=text):
                with self.assertRaises(ManifestError) as ctx:
                    parse_poetry_lock(text, "poetry.lock")
                self.assertNotIn("secret-token", str(ctx.exception))

    def test_lockfiles_discovered_and_fed_to_rules(self):
        with tempfile.TemporaryDirectory() as td:
            Path(td, "poetry.lock").write_text(
                '[[package]]\nname = "requests"\nversion = "2.31.0"\n',
                encoding="utf-8")
            Path(td, "package-lock.json").write_text(json.dumps({
                "lockfileVersion": 1,
                "dependencies": {
                    "express": {"version": "4.18.2", "dependencies": {
                        "express": {"version": "4.17.0"}}},
                },
            }), encoding="utf-8")
            scan = scan_manifests(td)
            self.assertEqual(scan.manifest_count, 2)
            findings = DepsDetector().detect(scan.entries)
            self.assertEqual(
                [(f.rule_id, f.source) for f in findings],
                [("duplicate_dependency", "package-lock.json")])


class ParseGoModTest(unittest.TestCase):
    def test_requires_in_block_and_single_line(self):
        entries = parse_manifest("go.mod", (
            "module example.com/app\n\ngo 1.23\n\n"
            "require (\n"
            "\tgithub.com/gin-gonic/gin v1.10.0 // indirect\n"
            "\tgolang.org/x/net v0.33.0\n"
            ")\n\n"
            "require example.com/single v1.0.0\n\n"
            "replace example.com/old => ../local\n"
            "exclude example.com/bad v1.0.0\n"
            "retract v1.0.0\n"
        ))
        self.assertEqual(
            [(e.ecosystem, e.name, e.spec, e.line) for e in entries],
            [("golang", "github.com/gin-gonic/gin", "v1.10.0", 6),
             ("golang", "golang.org/x/net", "v0.33.0", 7),
             ("golang", "example.com/single", "v1.0.0", 10)])
        self.assertEqual(DepsDetector().detect(entries), ())

    def test_pseudo_version_accepted_and_bad_inputs_rejected(self):
        entries = parse_manifest(
            "go.mod",
            "require (\n\tgithub.com/x/y v0.0.0-20240101000000-abcdef123456\n)\n")
        self.assertEqual(entries[0].spec,
                         "v0.0.0-20240101000000-abcdef123456")
        entries = parse_manifest("go.mod", "require github.com/x/y v1.2.3\n")
        self.assertEqual(entries[0].name, "github.com/x/y")
        for text in (
            "require (\n\tgithub.com/x/y latest-secret-token\n)\n",
            "require (\n\tgithub.com/x/y\n)\n",
            "require github.com/x/y v1.2.3 v1.2.4\n",
        ):
            with self.subTest(text=text):
                with self.assertRaises(ManifestError) as ctx:
                    parse_manifest("go.mod", text)
                self.assertNotIn("secret-token", str(ctx.exception))


class ParseCargoTomlTest(unittest.TestCase):
    def test_sections_and_target_tables_normalized(self):
        entries = parse_manifest("Cargo.toml", (
            "[dependencies]\n"
            'serde = "1.0.210"\n'
            'tokio = "=1.2.3"\n'
            'anyhow = "*"\n'
            'localpkg = { path = "../local" }\n\n'
            "[target.'cfg(unix)'.dependencies]\n"
            'libc = "~0.2"\n\n'
            "[dev-dependencies]\n"
            'tempfile = "3.10.0"\n'
        ))
        self.assertEqual(
            [(e.ecosystem, e.name, e.spec) for e in entries],
            [("cargo", "anyhow", "*"),
             ("cargo", "localpkg", ""),
             ("cargo", "serde", "^1.0.210"),
             ("cargo", "tokio", "1.2.3"),
             ("cargo", "tempfile", "^3.10.0"),
             ("cargo", "libc", "~0.2")],
        )
        findings = DepsDetector().detect(entries)
        self.assertEqual(
            [(f.rule_id, f.name) for f in findings],
            [("wildcard_dependency", "anyhow"),
             ("wildcard_dependency", "localpkg"),
             ("unpinned_dependency", "serde"),
             ("unpinned_dependency", "tempfile"),
             ("unpinned_dependency", "libc")],
        )

    def test_bad_inputs_rejected_without_raw(self):
        for text in (
            "[dependencies secret-token",
            'dependencies = "secret-token"\n',
            '[dependencies]\nserde = { version = 1 }\n',
            '[dependencies]\nserde = true\n',
            '[target]\nunix = "secret-token"\n',
        ):
            with self.subTest(text=text):
                with self.assertRaises(ManifestError) as ctx:
                    parse_manifest("Cargo.toml", text)
                self.assertNotIn("secret-token", str(ctx.exception))

    def test_go_mod_and_cargo_toml_discovered(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "go.mod").write_text(
                "module example.com/app\nrequire example.com/x v1.0.0\n",
                encoding="utf-8")
            (root / "Cargo.toml").write_text(
                '[dependencies]\nserde = "=1.0.210"\n', encoding="utf-8")
            scan = scan_manifests(root)
        self.assertEqual(scan.manifest_count, 2)
        self.assertEqual(sorted(e.source for e in scan.entries),
                         ["Cargo.toml", "go.mod"])


class ParseCargoLockTest(unittest.TestCase):
    def test_external_pinned_parsed_and_workspace_skipped(self):
        from engine.detect.deps import parse_cargo_lock

        entries = parse_cargo_lock(
            'version = 3\n\n'
            '[[package]]\nname = "demo"\nversion = "0.1.0"\n\n'
            '[[package]]\nname = "serde"\nversion = "1.0.210"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n\n'
            '[[package]]\nname = "MyCrate"\nversion = "2.0.0-rc.1"\n'
            'source = "git+https://example.invalid/repo"\n',
            "Cargo.lock")
        self.assertEqual(
            [(e.ecosystem, e.name, e.spec) for e in entries],
            [("cargo", "serde", "1.0.210"),
             ("cargo", "mycrate", "2.0.0-rc.1")])
        self.assertEqual(DepsDetector().detect(entries), ())

    def test_bad_inputs_rejected_without_raw(self):
        from engine.detect.deps import parse_cargo_lock

        for text in (
            "[[[ secret-token",
            'package = "x"\n',
            '[package]\nname = "x"\nversion = "1.0.0"\n',
            '[[package]]\nsource = "s"\nname = "x"\n'
            'version = "latest-secret-token"\n',
            '[[package]]\nsource = "s"\nversion = "1.0.0"\n',
            '[[package]]\nsource = "s"\nname = "x"\nversion = 1\n',
        ):
            with self.subTest(text=text):
                with self.assertRaises(ManifestError) as ctx:
                    parse_cargo_lock(text, "Cargo.lock")
                self.assertNotIn("secret-token", str(ctx.exception))


class ScanManifestsTest(unittest.TestCase):
    def test_scan_skips_excluded_dirs_and_reports_counts(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
            sub = root / "svc"
            sub.mkdir()
            (sub / "package.json").write_text(
                json.dumps({"dependencies": {"express": "4.18.2"}}), encoding="utf-8")
            node_modules = root / "node_modules" / "x"
            node_modules.mkdir(parents=True)
            (node_modules / "package.json").write_text("{}", encoding="utf-8")
            hidden = root / ".hidden"
            hidden.mkdir()
            (hidden / "requirements-dev.txt").write_text("a==1.0\n", encoding="utf-8")
            scan = scan_manifests(root)
        self.assertEqual(scan.manifest_count, 2)
        self.assertEqual(scan.skipped, 0)
        self.assertEqual(sorted(e.source for e in scan.entries),
                         ["requirements.txt", "svc/package.json"])

    def test_missing_dir_raises(self):
        with self.assertRaises(ManifestError):
            scan_manifests("/nonexistent/path/for/deps")


class DepsRuleTest(unittest.TestCase):
    def _detect(self, relative, text):
        detector = DepsDetector()
        return detector.detect(parse_manifest(relative, text))

    def test_rule_table_and_fingerprint_stable(self):
        self.assertEqual(len(DEPENDENCY_RULES), 4)
        self.assertEqual(dependency_rules_fingerprint(), "2a997e0f4845813a")
        self.assertEqual(DepsDetector().fingerprint, "2a997e0f4845813a")

    def test_exact_pins_clean(self):
        self.assertEqual(self._detect(
            "requirements.txt", "requests==2.31.0\nflask==3.0.0\n"), ())
        self.assertEqual(self._detect(
            "package.json", json.dumps({"dependencies": {"express": "4.18.2"}})), ())

    def test_wildcard_and_empty(self):
        findings = self._detect("requirements.txt", "pyyaml\n")
        self.assertEqual([f.rule_id for f in findings], ["wildcard_dependency"])
        self.assertEqual(findings[0].evidence,
                         "pyyaml 版本声明为空（requirements.txt:1）")
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[0].verification_status, "UNCONFIRMED")
        self.assertTrue(findings[0].finding_id.startswith("df-"))

    def test_unpinned_range(self):
        findings = self._detect("requirements.txt", "flask>=2.0\n")
        self.assertEqual([f.rule_id for f in findings], ["unpinned_dependency"])
        self.assertEqual(findings[0].evidence,
                         "flask 版本声明 >=2.0（requirements.txt:1）")

    def test_plaintext_source_aggregates_hosts(self):
        findings = self._detect(
            "requirements.txt",
            "--index-url http://a.example/simple\n--extra-index-url http://b.example/s\n"
            "requests==2.31.0\n")
        self.assertEqual([f.rule_id for f in findings], ["plaintext_source"])
        self.assertEqual(findings[0].evidence,
                         "明文依赖源 a.example、b.example（requirements.txt:1）")
        self.assertEqual(findings[0].source, "requirements.txt")

    def test_duplicate_dependency_distinct_specs(self):
        findings = self._detect(
            "requirements.txt", "requests==2.31.0\nRequests==2.30.0\nrequests==2.31.0\n")
        self.assertEqual([f.rule_id for f in findings], ["duplicate_dependency"])
        self.assertIn("requests：==2.31.0、==2.30.0", findings[0].evidence)

    def test_finding_id_stable_and_source_scoped(self):
        detector = DepsDetector()
        a = detector.detect(parse_requirements("pyyaml\n", "a/requirements.txt"))
        b = detector.detect(parse_requirements("pyyaml\n", "a/requirements.txt"))
        c = detector.detect(parse_requirements("pyyaml\n", "b/requirements.txt"))
        self.assertEqual(a[0].finding_id, b[0].finding_id)
        self.assertNotEqual(a[0].finding_id, c[0].finding_id)

    def test_detector_rule_order_follows_table(self):
        findings = self._detect(
            "requirements.txt",
            "--index-url http://mirror.example/simple\nflask\nrequests==2.31.0\nrequests>=2.0\n")
        self.assertEqual([f.rule_id for f in findings],
                         ["plaintext_source", "wildcard_dependency",
                          "unpinned_dependency", "duplicate_dependency"])


class DepsGateTest(unittest.TestCase):
    def test_fixed_set_gate_passes(self):
        result = run_gate()
        self.assertTrue(result["ok"], result["mismatches"])
        self.assertEqual(result["fingerprint"], "2a997e0f4845813a")
        self.assertEqual(result["rule_count"], 4)
        self.assertEqual(result["case_count"], 35)
        self.assertEqual(result["passed"], 35)


class DepsCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_deps_example_text_and_json(self):
        code, out, err = self._run([
            "deps", "examples/supply-chain", "--json"])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        self.assertEqual(report["detector"]["rule_count"], 4)
        self.assertEqual(report["detector"]["rules_fingerprint"],
                         "2a997e0f4845813a")
        self.assertEqual(report["summary"]["manifests"], 2)
        self.assertEqual(report["summary"]["dependencies"], 6)
        self.assertEqual(report["summary"]["findings"], 6)
        self.assertEqual(report["summary"]["by_rule"], {
            "duplicate_dependency": 1, "plaintext_source": 1,
            "unpinned_dependency": 2, "wildcard_dependency": 2,
        })
        self.assertTrue(all(f["verification_status"] == "UNCONFIRMED"
                            for f in report["findings"]))
        code, out, _ = self._run(["deps", "examples/supply-chain"])
        self.assertEqual(code, 1)
        self.assertIn("明文依赖源", out)
        self.assertIn("清单 2 个 · 依赖 6 条 · 发现 6 条 · 规则 4 条", out)

    def test_deps_clean_dir_exits_ok(self):
        with tempfile.TemporaryDirectory() as td:
            Path(td, "requirements.txt").write_text(
                "requests==2.31.0\n", encoding="utf-8")
            code, out, _ = self._run(["deps", td])
        self.assertEqual(code, 0)
        self.assertIn("发现 0 条", out)

    def test_deps_usage_errors_and_bad_manifest(self):
        code, _, err = self._run(["deps"])
        self.assertEqual(code, 2)
        self.assertIn("需要指定代码/项目目录", err)
        code, _, err = self._run(["deps", "examples/supply-chain", "--max-files", "0"])
        self.assertEqual(code, 2)
        self.assertIn("必须为正", err)
        with tempfile.TemporaryDirectory() as td:
            Path(td, "package.json").write_text("{broken secret=x", encoding="utf-8")
            code, _, err = self._run(["deps", td])
        self.assertEqual(code, 2)
        self.assertIn("清单不可用", err)
        self.assertNotIn("secret=x", err)

    def test_deps_max_files_limits_manifests(self):
        code, out, _ = self._run([
            "deps", "examples/supply-chain", "--max-files", "1", "--json"])
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertEqual(report["summary"]["manifests"], 1)
        self.assertTrue(all(f["source"] == "package.json"
                            for f in report["findings"]))


if __name__ == "__main__":
    unittest.main()
