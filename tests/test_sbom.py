"""CycloneDX SBOM 解析、清单发现、CLI 接入与门禁单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from engine import main as engine_main
from engine.detect.deps import (
    DepsDetector,
    ManifestError,
    _parse_purl,
    load_sbom,
    parse_cyclonedx,
    parse_manifest,
    scan_manifests,
)


def _sbom(components, *, spec="1.5", **extra):
    data = {
        "bomFormat": "CycloneDX",
        "specVersion": spec,
        "version": 1,
        "components": components,
    }
    data.update(extra)
    return json.dumps(data)


class PurlParseTest(unittest.TestCase):
    def test_supported_purl_shapes(self):
        self.assertEqual(_parse_purl("pkg:pypi/requests@2.31.0"),
                         ("pypi", "requests", "2.31.0"))
        self.assertEqual(
            _parse_purl("pkg:npm/%40angular/animation@12.3.1"),
            ("npm", "@angular/animation", "12.3.1"))
        self.assertEqual(
            _parse_purl(
                "pkg:golang/github.com/gin-gonic/gin@v1.10.0?goos=linux"),
            ("golang", "github.com/gin-gonic/gin", "v1.10.0"))
        self.assertEqual(_parse_purl("pkg:cargo/serde"),
                         ("cargo", "serde", ""))
        self.assertEqual(_parse_purl("pkg:maven/org.example/lib@1.2.3"),
                         ("maven", "org.example/lib", "1.2.3"))

    def test_malformed_purl_rejected(self):
        for raw in (
            "", "not-a-purl", "pkg:", "pkg:npm", "pkg:npm/",
            "pkg:pypi/requests@", "pkg:../bad@1.0.0",
            "pkg:pypi/" + "x" * 215 + "@1.0.0",
            "pkg:pypi/requests@" + "1" * 129,
        ):
            self.assertIsNone(_parse_purl(raw), raw)


class CyclonedxParseTest(unittest.TestCase):
    def test_example_entries_metadata_ignored_bad_skipped(self):
        text = Path("examples/sbom.cdx.json").read_text(encoding="utf-8")
        entries = parse_cyclonedx(text, "sbom.cdx.json")
        self.assertEqual(
            [(e.ecosystem, e.name, e.spec, e.source, e.line)
             for e in entries],
            [("cargo", "serde", "1.0.210", "sbom.cdx.json", 0),
             ("golang", "github.com/gin-gonic/gin", "v1.10.0",
              "sbom.cdx.json", 0),
             ("npm", "express", "4.18.2", "sbom.cdx.json", 0),
             ("npm", "lodash", "4.17.21", "sbom.cdx.json", 0),
             ("pypi", "requests", "==2.31.0", "sbom.cdx.json", 0)])
        names = {e.name for e in entries}
        self.assertNotIn("demo-app", names)   # metadata.component ignored
        self.assertNotIn("badver", names)     # unpinned version skipped
        self.assertNotIn("ignored-no-purl", names)

    def test_spec_versions_and_pypi_normalization(self):
        for spec in ("1.4", "1.5", "1.6"):
            text = _sbom([{
                "type": "library",
                "name": "My_Pkg.Name",
                "purl": "pkg:pypi/My_Pkg.Name@1.0.0",
            }], spec=spec)
            entries = parse_cyclonedx(text, "x.cdx.json")
            self.assertEqual([(e.ecosystem, e.name, e.spec) for e in entries],
                             [("pypi", "my-pkg-name", "==1.0.0")], spec)

    def test_nested_components_and_duplicate_versions(self):
        text = _sbom([{
            "type": "library", "name": "lodash",
            "purl": "pkg:npm/lodash@4.17.20",
            "components": [{
                "type": "library", "name": "lodash",
                "purl": "pkg:npm/lodash@4.17.21",
            }],
        }])
        entries = parse_cyclonedx(text, "x.cdx.json")
        findings = DepsDetector().detect(entries)
        self.assertEqual([f.rule_id for f in findings],
                         ["duplicate_dependency"])

    def test_structural_errors_fail_closed_without_raw(self):
        bad_texts = [
            '{"bomFormat": "CycloneDX", "specVersion": "1.5", '
            '"components": [{"name": "secret-token"',
            '["secret-token"]',
            json.dumps({"bomFormat": "SPDX", "specVersion": "1.5",
                        "components": "secret-token"}),
            json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.3",
                        "components": []}),
            json.dumps({"bomFormat": "CycloneDX",
                        "components": []}),
            json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5",
                        "components": "secret-token"}),
            json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5",
                        "components": ["secret-token"]}),
            json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5",
                        "components": [{"name": "a", "purl": "pkg:pypi/a@1",
                                        "components": "secret-token"}]}),
        ]
        for text in bad_texts:
            with self.subTest(text=text):
                with self.assertRaises(ManifestError) as ctx:
                    parse_cyclonedx(text, "x.cdx.json")
                self.assertNotIn("secret-token", str(ctx.exception))

    def test_depth_and_component_count_caps(self):
        deep = {"name": "leaf", "purl": "pkg:pypi/leaf@1.0.0"}
        for _ in range(3):
            deep = {"name": "mid", "components": [deep]}
        text = _sbom([deep])
        with mock.patch("engine.detect.deps.MAX_SBOM_DEPTH", 2):
            with self.assertRaises(ManifestError) as ctx:
                parse_cyclonedx(text, "x.cdx.json")
            self.assertIn("嵌套", str(ctx.exception))
        many = _sbom([
            {"name": f"p{i}", "purl": f"pkg:pypi/p{i}@1.0.0"}
            for i in range(3)])
        with mock.patch("engine.detect.deps.MAX_SBOM_COMPONENTS", 2):
            with self.assertRaises(ManifestError) as ctx:
                parse_cyclonedx(many, "x.cdx.json")
            self.assertIn("组件数量", str(ctx.exception))


class DiscoveryAndLoadTest(unittest.TestCase):
    def test_scan_discovers_cdx_and_bom_json(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "requirements.txt").write_text(
                "requests==2.31.0\n", encoding="utf-8")
            (root / "app.cdx.json").write_text(
                _sbom([{"name": "lodash",
                        "purl": "pkg:npm/lodash@4.17.21"}]),
                encoding="utf-8")
            (root / "sub").mkdir()
            (root / "sub" / "bom.json").write_text(
                _sbom([{"name": "serde", "version": "1.0.210",
                        "purl": "pkg:cargo/serde"}]),
                encoding="utf-8")
            (root / "node_modules").mkdir()
            (root / "node_modules" / "skip.cdx.json").write_text(
                _sbom([{"name": "x", "purl": "pkg:npm/x@1.0.0"}]),
                encoding="utf-8")
            scan = scan_manifests(root)
            self.assertEqual(scan.manifest_count, 3)
            self.assertEqual(
                [(e.source, e.name) for e in scan.entries],
                [("app.cdx.json", "lodash"),
                 ("requirements.txt", "requests"),
                 ("sub/bom.json", "serde")])

    def test_non_cyclonedx_bom_json_ignored(self):
        self.assertEqual(parse_manifest("bom.json", '{"name": "other"}'), ())
        with self.assertRaises(ManifestError):
            parse_manifest("x.cdx.json", '{"bomFormat": "SPDX"}')

    def test_load_sbom_explicit_name_and_errors(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            custom = root / "export.json"
            custom.write_text(
                _sbom([{"name": "requests",
                        "purl": "pkg:pypi/requests@2.31.0"}]),
                encoding="utf-8")
            entries = load_sbom(custom)
            self.assertEqual(entries[0].source, "export.json")
            self.assertEqual(entries[0].spec, "==2.31.0")
            with self.assertRaises(ManifestError):
                load_sbom(root / "missing.json")
            bad_utf8 = root / "bad.json"
            bad_utf8.write_bytes(b"\xff\xfe")
            with self.assertRaises(ManifestError):
                load_sbom(bad_utf8)
            big = root / "big.json"
            big.write_text("{}", encoding="utf-8")
            with mock.patch("engine.detect.deps.MAX_MANIFEST_BYTES", 1):
                with self.assertRaises(ManifestError) as ctx:
                    load_sbom(big)
                self.assertIn("大小上限", str(ctx.exception))


class SbomCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_deps_sbom_only_json_and_text(self):
        code, out, err = self._run([
            "deps", "--sbom", "examples/sbom.cdx.json", "--json"])
        self.assertEqual(code, 0, err)
        summary = json.loads(out)["summary"]
        self.assertEqual(
            (summary["manifests"], summary["sboms"],
             summary["sbom_components"], summary["dependencies"],
             summary["findings"]),
            (0, 1, 5, 5, 0))
        code, out, err = self._run([
            "deps", "--sbom", "examples/sbom.cdx.json"])
        self.assertEqual(code, 0, err)
        self.assertIn("SBOM 1 个（组件 5 条）", out)
        code, _, err = self._run(["deps"])
        self.assertEqual(code, 2)
        self.assertIn("--sbom", err)

    def test_deps_merges_sbom_with_directory_and_advisories(self):
        code, out, err = self._run([
            "deps", "examples/supply-chain",
            "--sbom", "examples/sbom.cdx.json",
            "--advisories", "examples/osv-advisories.json", "--json"])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        summary = report["summary"]
        self.assertEqual(
            (summary["manifests"], summary["sboms"],
             summary["sbom_components"], summary["dependencies"],
             summary["findings"], summary["advisory_matches"]),
            (2, 1, 5, 11, 6, 4))
        matches = report["advisory_matches"]
        self.assertEqual(
            sorted((m["advisory_id"], m["source"]) for m in matches),
            [("OSV-DEMO-0001", "requirements.txt"),
             ("OSV-DEMO-0001", "sbom.cdx.json"),
             ("OSV-DEMO-0002", "package.json"),
             ("OSV-DEMO-0002", "sbom.cdx.json")])
        self.assertEqual(len({m["finding_id"] for m in matches}), 4)
        self.assertTrue(all(m["verification_status"] == "UNCONFIRMED"
                            for m in matches))

    def test_bad_sbom_cli_fails_without_raw(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.json"
            bad.write_text('{"bomFormat": "CycloneDX", '
                           '"specVersion": "1.5", '
                           '"components": [{"name": "secret-token"',
                           encoding="utf-8")
            code, out, err = self._run(["deps", "--sbom", str(bad)])
            self.assertEqual(code, 2)
            self.assertNotIn("secret-token", err)
            self.assertNotIn("secret-token", out)
            code, out, err = self._run([
                "overview", "--deps", "examples/supply-chain",
                "--sbom", str(bad)])
            self.assertEqual(code, 2)
            self.assertNotIn("secret-token", err)
            self.assertNotIn("secret-token", out)

    def test_overview_and_runpack_accept_sbom(self):
        code, out, err = self._run([
            "overview", "--deps", "examples/supply-chain",
            "--sbom", "examples/sbom.cdx.json",
            "--advisories", "examples/osv-advisories.json", "--json"])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        deps = next(d for d in report["domains"] if d["domain"] == "deps")
        self.assertEqual((len(deps["rows"]), deps["items"]), (10, 2))
        code, out, err = self._run([
            "runpack", "code-security",
            "--deps", "examples/supply-chain",
            "--sbom", "examples/sbom.cdx.json",
            "--advisories", "examples/osv-advisories.json", "--json"])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        self.assertEqual(report["summary"]["findings"], 10)
        code, _, err = self._run([
            "overview", "--log", "examples/sample-alerts.jsonl",
            "--sbom", "examples/sbom.cdx.json"])
        self.assertEqual(code, 2)
        self.assertIn("--sbom 需要同时指定 --deps", err)
        code, _, err = self._run([
            "runpack", "code-security", "--code", "examples/vulnerable",
            "--sbom", "examples/sbom.cdx.json"])
        self.assertEqual(code, 2)
        self.assertIn("--sbom 需要同时指定 --deps", err)

    def test_deps_gate_includes_sbom_cases(self):
        from bench.deps_gate import run_gate

        result = run_gate()
        self.assertTrue(result["ok"], result["mismatches"])
        self.assertEqual(result["case_count"], 35)
        self.assertEqual(result["passed"], 35)


if __name__ == "__main__":
    unittest.main()
