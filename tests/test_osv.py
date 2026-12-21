"""OSV 离线通告导入、格式识别、CLI 接入与门禁单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.connectors import ConnectorError
from engine.connectors.advisory_loader import load_advisories, sniff_format
from engine.connectors.osv import (
    OSVConnector,
    cvss_v3_base_score,
    osv_entry_to_advisories,
    osv_severity,
)
from engine.detect.deps import match_advisories, parse_manifest


def _entry(**kw):
    data = {
        "schema_version": "1.6.0",
        "id": "OSV-TEST-1",
        "modified": "2026-12-20T01:02:03Z",
        "published": "2026-12-19T00:00:00Z",
        "summary": "synthetic advisory",
        "database_specific": {"severity": "HIGH"},
        "affected": [{
            "package": {"ecosystem": "PyPI", "name": "requests"},
            "ranges": [{
                "type": "ECOSYSTEM",
                "events": [{"introduced": "2.0.0"}, {"fixed": "2.32.0"}],
            }],
        }],
    }
    data.update(kw)
    return data


class CvssSeverityTest(unittest.TestCase):
    def test_cvss_v3_base_score_known_vectors(self):
        self.assertEqual(
            cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            9.8)
        self.assertEqual(
            cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
            7.5)
        self.assertEqual(
            cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
            0.0)
        self.assertEqual(
            cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"),
            9.9)
        self.assertIsNone(cvss_v3_base_score("not-a-vector"))
        self.assertIsNone(cvss_v3_base_score("CVSS:3.1/AV:N/AC:L"))
        self.assertIsNone(cvss_v3_base_score("CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P"))

    def test_severity_precedence_and_fallbacks(self):
        self.assertEqual(osv_severity(_entry()), "high")
        self.assertEqual(
            osv_severity(_entry(database_specific={"severity": "MODERATE"})),
            "medium")
        numeric = _entry(database_specific={},
                         severity=[{"type": "CVSS_V3", "score": "9.1"}])
        self.assertEqual(osv_severity(numeric), "critical")
        vector = _entry(
            database_specific={},
            severity=[{"type": "CVSS_V3",
                       "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"}])
        self.assertEqual(osv_severity(vector), "low")
        self.assertIsNone(osv_severity(_entry(
            database_specific={}, severity=[{"type": "CVSS_V4", "score": "x"}])))


class OsvConvertTest(unittest.TestCase):
    def test_single_range_converted_to_internal_advisory(self):
        advisories = osv_entry_to_advisories(_entry())
        self.assertEqual(len(advisories), 1)
        adv = advisories[0]
        self.assertEqual(adv.schema_version, "1.0")
        self.assertEqual(adv.source, "osv")
        self.assertEqual(adv.advisory_id, "OSV-TEST-1")
        self.assertEqual((adv.ecosystem, adv.package), ("pypi", "requests"))
        self.assertEqual(adv.affected, ">=2.0.0,<2.32.0")
        self.assertEqual(adv.fixed_version, "2.32.0")
        self.assertEqual(adv.severity, "high")
        self.assertEqual(adv.observed_at, "2026-12-20T01:02:03Z")

    def test_ecosystem_mapping_and_package_normalization(self):
        cases = [
            ("PyPI", "My_Pkg.Name", "pypi", "my-pkg-name"),
            ("npm", "@Scope/Pkg", "npm", "@scope/pkg"),
            ("Go", "github.com/Gin-Gonic/Gin", "golang",
             "github.com/gin-gonic/gin"),
            ("crates.io", "Serde", "cargo", "serde"),
        ]
        for eco, name, want_eco, want_name in cases:
            item = _entry(affected=[{
                "package": {"ecosystem": eco, "name": name},
                "ranges": [{"type": "ECOSYSTEM", "events": [
                    {"introduced": "0"}, {"fixed": "9.9.9"}]}],
            }])
            advisories = osv_entry_to_advisories(item)
            self.assertEqual(len(advisories), 1, eco)
            self.assertEqual((advisories[0].ecosystem, advisories[0].package),
                             (want_eco, want_name))
            self.assertEqual(advisories[0].affected, ">=0.0.0,<9.9.9")

    def test_multi_range_expansion_ids_and_events(self):
        item = _entry(affected=[{
            "package": {"ecosystem": "PyPI", "name": "foo"},
            "ranges": [{
                "type": "ECOSYSTEM",
                "events": [
                    {"introduced": "0"}, {"fixed": "1.2.0"},
                    {"introduced": "2.0.0"}, {"last_affected": "2.0.5"},
                    {"introduced": "3.0.0"}, {"limit": "3.1.0"},
                ],
            }],
        }])
        advisories = osv_entry_to_advisories(item)
        self.assertEqual(
            [(a.advisory_id, a.affected, a.fixed_version) for a in advisories],
            [("OSV-TEST-1#1", ">=0.0.0,<1.2.0", "1.2.0"),
             ("OSV-TEST-1#2", ">=2.0.0,<=2.0.5", ""),
             ("OSV-TEST-1#3", ">=3.0.0,<3.1.0", "")])

    def test_open_introduced_and_versions_fallback(self):
        open_item = _entry(affected=[{
            "package": {"ecosystem": "npm", "name": "leftpad"},
            "ranges": [{"type": "SEMVER", "events": [
                {"introduced": "1.2.3"}]}],
        }])
        self.assertEqual(osv_entry_to_advisories(open_item)[0].affected,
                         ">=1.2.3")
        versions_item = _entry(affected=[{
            "package": {"ecosystem": "crates.io", "name": "serde"},
            "versions": ["1.0.1", "1.0.2"],
        }])
        advisories = osv_entry_to_advisories(versions_item)
        self.assertEqual(
            [(a.advisory_id, a.affected) for a in advisories],
            [("OSV-TEST-1#1", "==1.0.1"), ("OSV-TEST-1#2", "==1.0.2")])

    def test_unsupported_cases_skipped_not_guessed(self):
        unsupported_eco = _entry(affected=[{
            "package": {"ecosystem": "Maven", "name": "org.example:lib"},
            "ranges": [{"type": "ECOSYSTEM", "events": [
                {"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}],
        }])
        self.assertEqual(osv_entry_to_advisories(unsupported_eco), ())
        git_range = _entry(affected=[{
            "package": {"ecosystem": "PyPI", "name": "requests"},
            "ranges": [{"type": "GIT", "events": [
                {"introduced": "0"}, {"fixed": "abcdef"}]}],
        }])
        self.assertEqual(osv_entry_to_advisories(git_range), ())
        prerelease = _entry(affected=[{
            "package": {"ecosystem": "PyPI", "name": "requests"},
            "ranges": [{"type": "ECOSYSTEM", "events": [
                {"introduced": "2.0.0rc1"}, {"fixed": "2.32.0"}]}],
        }])
        self.assertEqual(osv_entry_to_advisories(prerelease), ())
        no_severity = _entry(database_specific={}, severity=[])
        self.assertEqual(osv_entry_to_advisories(no_severity), ())

    def test_structural_errors_rejected_without_raw(self):
        bad_cases = [
            "not-a-dict secret-token",
            _entry(id=""),
            _entry(id="x" * 111),
            _entry(affected="secret-token"),
            _entry(affected=[{"package": "secret-token"}]),
            _entry(affected=[{"package": {"ecosystem": "PyPI"},
                              "ranges": []}]),
            _entry(affected=[{"package": {"ecosystem": "PyPI", "name": "requests"},
                              "ranges": [{"type": "ECOSYSTEM",
                                          "events": [{"fixed": "1.0.0"}]}]}]),
            _entry(modified="", published=""),
            _entry(summary=123),
        ]
        for raw in bad_cases:
            with self.subTest(raw=raw):
                with self.assertRaises(ConnectorError) as ctx:
                    osv_entry_to_advisories(raw, where="entry 1")
                self.assertNotIn("secret-token", str(ctx.exception))


class OsvConnectorTest(unittest.TestCase):
    def test_loads_example_json_array(self):
        advisories = OSVConnector("examples/osv-advisories.json").records()
        self.assertEqual(
            [(a.advisory_id, a.ecosystem, a.package, a.severity, a.affected)
             for a in advisories],
            [("OSV-DEMO-0001", "pypi", "requests", "high",
              ">=2.0.0,<2.32.0"),
             ("OSV-DEMO-0002", "npm", "express", "medium",
              ">=0.0.0,<=4.18.2")])

    def test_single_object_and_jsonl_and_skip_counters(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            single = root / "single.json"
            single.write_text(json.dumps(_entry()), encoding="utf-8")
            self.assertEqual(len(OSVConnector(single).records()), 1)
            lines = root / "lines.jsonl"
            skipped_eco = _entry(
                id="OSV-SKIP-1",
                affected=[{"package": {"ecosystem": "Maven", "name": "x"},
                           "ranges": [{"type": "ECOSYSTEM", "events": [
                               {"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}]}])
            lines.write_text(
                json.dumps(_entry()) + "\n\n" + json.dumps(skipped_eco) + "\n",
                encoding="utf-8")
            connector = OSVConnector(lines)
            records = connector.records()
            self.assertEqual(len(records), 1)
            self.assertEqual(connector.skipped, {"unsupported_ecosystem": 1})

    def test_duplicate_and_bad_json_and_max_records(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dup = root / "dup.json"
            dup.write_text(json.dumps([_entry(), _entry()]), encoding="utf-8")
            with self.assertRaises(ConnectorError) as ctx:
                OSVConnector(dup).records()
            self.assertIn("通告重复", str(ctx.exception))
            bad = root / "bad.json"
            bad.write_text('{"id": "secret-token"\n', encoding="utf-8")
            with self.assertRaises(ConnectorError) as ctx:
                OSVConnector(bad).records()
            self.assertNotIn("secret-token", str(ctx.exception))
            two = root / "two.json"
            two.write_text(json.dumps([
                _entry(), _entry(id="OSV-TEST-2")]), encoding="utf-8")
            with self.assertRaises(ConnectorError):
                OSVConnector(two, max_records=1).records()
            with self.assertRaises(ConnectorError):
                OSVConnector(root / "missing.json").records()
            with self.assertRaises(ConnectorError):
                OSVConnector().records()

    def test_empty_file_returns_empty(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "empty.json"
            path.write_text("\n\n", encoding="utf-8")
            self.assertEqual(OSVConnector(path).records(), [])


class AdvisoryLoaderTest(unittest.TestCase):
    def test_sniff_format_variants(self):
        self.assertEqual(sniff_format(""), "schema1")
        self.assertEqual(
            sniff_format(Path("examples/advisories.jsonl").read_text(
                encoding="utf-8")), "schema1")
        self.assertEqual(sniff_format(json.dumps(_entry())), "osv")
        self.assertEqual(sniff_format(json.dumps([_entry()])), "osv")
        self.assertEqual(sniff_format(json.dumps(_entry()) + "\n"), "osv")

    def test_load_advisories_dispatches_both_formats(self):
        schema1 = load_advisories("examples/advisories.jsonl")
        self.assertEqual(
            [a.advisory_id for a in schema1],
            ["ADV-DEMO-0001", "ADV-DEMO-0002"])
        osv = load_advisories("examples/osv-advisories.json")
        self.assertEqual(
            [a.advisory_id for a in osv],
            ["OSV-DEMO-0001", "OSV-DEMO-0002"])
        self.assertTrue(all(a.source == "osv" for a in osv))

    def test_mixed_format_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "mixed.jsonl"
            line1 = json.dumps(_entry())
            line2 = json.dumps({
                "schema_version": "1.0", "source": "x",
                "observed_at": "2026-12-20T00:00:00Z",
                "advisory_id": "ADV-X", "ecosystem": "pypi",
                "package": "requests", "affected": ">=1.0.0",
                "severity": "low"})
            path.write_text(line1 + "\n" + line2 + "\n", encoding="utf-8")
            with self.assertRaises(ConnectorError):
                load_advisories(path)


class OsvMatchAndCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_osv_advisories_feed_existing_matcher(self):
        advisories = OSVConnector("examples/osv-advisories.json").records()
        entries = parse_manifest("requirements.txt", "requests==2.31.0\n")
        matches = match_advisories(entries, advisories)
        self.assertEqual(len(matches), 1)
        self.assertEqual(
            (matches[0].advisory_id, matches[0].name, matches[0].version,
             matches[0].verification_status),
            ("OSV-DEMO-0001", "requests", "2.31.0", "UNCONFIRMED"))
        fixed_entries = parse_manifest(
            "requirements.txt", "requests==2.32.0\n")
        self.assertEqual(match_advisories(fixed_entries, advisories), ())

    def test_cli_deps_accepts_osv_snapshot(self):
        code, out, err = self._run([
            "deps", "examples/supply-chain",
            "--advisories", "examples/osv-advisories.json", "--json"])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        self.assertEqual(report["summary"]["advisories"], 2)
        self.assertEqual(report["summary"]["advisory_matches"], 2)
        self.assertEqual(
            sorted((m["advisory_id"], m["verification_status"])
                   for m in report["advisory_matches"]),
            [("OSV-DEMO-0001", "UNCONFIRMED"),
             ("OSV-DEMO-0002", "UNCONFIRMED")])

    def test_cli_overview_accepts_osv_snapshot_and_rejects_bad(self):
        code, out, err = self._run([
            "overview", "--deps", "examples/supply-chain",
            "--advisories", "examples/osv-advisories.json", "--json"])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        deps = next(d for d in report["domains"] if d["domain"] == "deps")
        self.assertEqual(len(deps["rows"]), 8)
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.json"
            bad.write_text(json.dumps([_entry(affected="secret-token")]),
                           encoding="utf-8")
            code, out, err = self._run([
                "overview", "--deps", "examples/supply-chain",
                "--advisories", str(bad)])
            self.assertNotEqual(code, 0)
            self.assertNotIn("secret-token", err)
            self.assertNotIn("secret-token", out)


class OsvGateTest(unittest.TestCase):
    def test_advisory_gate_includes_osv_cases(self):
        from bench.advisory_gate import run_gate

        result = run_gate()
        self.assertTrue(result["ok"], result["mismatches"])
        self.assertEqual(result["case_count"], 25)
        self.assertEqual(result["failed"], 0)


if __name__ == "__main__":
    unittest.main()
