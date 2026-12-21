"""离线漏洞通告快照连接器、版本区间匹配、deps --advisories 与门禁单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.connectors import ConnectorError
from engine.connectors.advisories import (
    Advisory,
    AdvisoryConnector,
    parse_affected,
    version_matches,
)
from engine.detect.deps import match_advisories, parse_manifest

BASE = {
    "schema_version": "1.0",
    "source": "test-export",
    "observed_at": "2026-12-20T00:00:00Z",
}


def _adv(**kw):
    data = dict(BASE, advisory_id="ADV-1", ecosystem="pypi",
                package="requests", affected=">=2.0.0,<2.32.0", severity="high")
    data.update(kw)
    return data


class AdvisoryConnectorTest(unittest.TestCase):
    def test_loads_example_snapshot(self):
        advisories = AdvisoryConnector("examples/advisories.jsonl").records()
        self.assertEqual(len(advisories), 2)
        self.assertEqual(
            [(a.advisory_id, a.ecosystem, a.package) for a in advisories],
            [("ADV-DEMO-0001", "pypi", "requests"),
             ("ADV-DEMO-0002", "npm", "express")],
        )

    def test_version_matches_boundaries_and_suffixes(self):
        self.assertTrue(version_matches("2.31.0", ">=2.0.0,<2.32.0"))
        self.assertFalse(version_matches("2.32.0", ">=2.0.0,<2.32.0"))
        self.assertTrue(version_matches("2.0", ">=2.0.0,<=2.0"))
        self.assertTrue(version_matches("2.31.0rc1", "==2.31.0"))
        self.assertTrue(version_matches("v2.31.0+build", ">=2.31.0"))
        self.assertFalse(version_matches("not-a-version", "<2.32.0"))
        self.assertFalse(version_matches("2.31.0", "~2.31.0"))

    def test_parse_affected_rejects_empty_or_wildcards(self):
        with self.assertRaises(ValueError):
            parse_affected("")
        with self.assertRaises(ValueError):
            parse_affected(">=2.0.0,^1.0")
        with self.assertRaises(ValueError):
            parse_affected(">=2.*")

    def test_rejects_bad_records_without_leaking_values(self):
        cases = [
            {},
            {**_adv(), "extra": 1},
            {**_adv(), "schema_version": "2.0"},
            {**_adv(), "severity": "urgent"},
            {**_adv(), "ecosystem": "maven"},
            {**_adv(), "affected": "~1.0"},
            {**_adv(), "fixed_version": "latest"},
            {**_adv(), "package": "x" * 129},
            {**_adv(), "summary": 123},
            {**_adv(), "advisory_id": "   "},
        ]
        for raw in cases:
            with self.subTest(raw=raw):
                with self.assertRaises(ConnectorError):
                    Advisory.from_dict(raw, where="line 1")
        try:
            Advisory.from_dict({"package": "secret-value"}, where="line 1")
        except ConnectorError as exc:
            self.assertNotIn("secret-value", str(exc))

    def test_pypi_package_normalized_and_lowercased(self):
        advisory = Advisory.from_dict(_adv(package="PyYAML", ecosystem="PYPI"))
        self.assertEqual((advisory.ecosystem, advisory.package), ("pypi", "pyyaml"))

    def test_duplicate_and_max_records(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "adv.jsonl"
            line = json.dumps(_adv())
            path.write_text(line + "\n" + line + "\n", encoding="utf-8")
            with self.assertRaises(ConnectorError):
                AdvisoryConnector(path).records()
            path.write_text(line + "\n" + json.dumps(_adv(advisory_id="ADV-2")) + "\n",
                            encoding="utf-8")
            with self.assertRaises(ConnectorError):
                AdvisoryConnector(path, max_records=1).records()

    def test_bad_json_and_missing_file(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "adv.jsonl"
            path.write_text("{oops secret=1\n", encoding="utf-8")
            with self.assertRaises(ConnectorError) as ctx:
                AdvisoryConnector(path).records()
            self.assertNotIn("secret=1", str(ctx.exception))
            with self.assertRaises(ConnectorError):
                AdvisoryConnector(Path(td) / "missing.jsonl").records()
        with self.assertRaises(ConnectorError):
            AdvisoryConnector().records()


class AdvisoryMatchTest(unittest.TestCase):
    def _entries(self, files):
        entries = []
        for relative in sorted(files):
            entries.extend(parse_manifest(relative, files[relative]))
        return entries

    def test_exact_pypi_match_carries_advisory_evidence(self):
        entries = self._entries({
            "requirements.txt": "requests==2.31.0\nflask>=2.0\npyyaml\n"})
        advisories = [Advisory.from_dict(_adv(fixed_version="2.32.0"))]
        matches = match_advisories(entries, advisories)
        self.assertEqual(len(matches), 1)
        match = matches[0]
        self.assertRegex(match.finding_id, r"^af-[0-9a-f]{16}$")
        self.assertEqual(
            match.finding_id,
            match_advisories(entries, advisories)[0].finding_id)
        self.assertEqual(match.verification_status, "UNCONFIRMED")
        self.assertEqual((match.advisory_id, match.version, match.source),
                         ("ADV-1", "2.31.0", "requirements.txt"))
        self.assertIn("ADV-1 命中 pypi/requests 2.31.0", match.evidence)
        self.assertIn(">=2.0.0,<2.32.0", match.evidence)
        self.assertIn("test-export", match.evidence)
        self.assertIn("2026-12-20T00:00:00Z", match.evidence)
        self.assertIn("2.32.0", match.recommendation)
        self.assertIn("UNCONFIRMED", match.verification_status)

    def test_unpinned_and_ecosystem_mismatch_are_skipped(self):
        entries = self._entries({
            "package.json": json.dumps(
                {"dependencies": {"requests": "^2.31.0", "requests2": "2.31.0"}})})
        advisories = [Advisory.from_dict(_adv())]
        self.assertEqual(match_advisories(entries, advisories), ())
        entries = self._entries({"requirements.txt": "requests>=2.0.0\n"})
        self.assertEqual(match_advisories(entries, advisories), ())

    def test_npm_exact_match_and_recommendation_without_fixed(self):
        entries = self._entries({
            "package.json": json.dumps({"dependencies": {"express": "4.18.2"}})})
        advisory = Advisory.from_dict(_adv(
            advisory_id="ADV-9", ecosystem="npm", package="express",
            affected="==4.18.2", severity="medium"))
        matches = match_advisories(entries, [advisory])
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].severity, "medium")
        self.assertIn("升级或替换依赖", matches[0].recommendation)
        self.assertEqual(matches[0].to_dict()["advisory_source"], "test-export")

    def test_multiple_advisories_sorted_and_ids_stable(self):
        entries = self._entries({"requirements.txt": "requests==2.31.0\n"})
        advisories = [
            Advisory.from_dict(_adv(advisory_id="ADV-B")),
            Advisory.from_dict(_adv(advisory_id="ADV-A")),
        ]
        first = match_advisories(entries, advisories)
        again = match_advisories(entries, list(reversed(advisories)))
        self.assertEqual([m.advisory_id for m in first], ["ADV-A", "ADV-B"])
        self.assertEqual([m.to_dict() for m in first],
                         [m.to_dict() for m in again])
        self.assertNotEqual(first[0].finding_id, first[1].finding_id)

    def test_same_entry_in_two_manifests_gets_distinct_ids(self):
        entries = self._entries({
            "a/requirements.txt": "requests==2.31.0\n",
            "b/requirements.txt": "requests==2.31.0\n",
        })
        matches = match_advisories(entries, [Advisory.from_dict(_adv())])
        self.assertEqual([m.source for m in matches],
                         ["a/requirements.txt", "b/requirements.txt"])
        self.assertNotEqual(matches[0].finding_id, matches[1].finding_id)


class AdvisoryCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_deps_with_advisories_example_text_and_json(self):
        code, out, err = self._run([
            "deps", "examples/supply-chain",
            "--advisories", "examples/advisories.jsonl", "--json"])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        self.assertEqual(report["summary"]["advisories"], 2)
        self.assertEqual(report["summary"]["advisory_matches"], 2)
        self.assertEqual(len(report["advisory_matches"]), 2)
        self.assertTrue(all(m["verification_status"] == "UNCONFIRMED"
                            for m in report["advisory_matches"]))
        self.assertEqual(
            [m["advisory_id"] for m in report["advisory_matches"]],
            ["ADV-DEMO-0001", "ADV-DEMO-0002"])
        code, out, _ = self._run([
            "deps", "examples/supply-chain",
            "--advisories", "examples/advisories.jsonl"])
        self.assertEqual(code, 1)
        self.assertIn("已知漏洞通告命中", out)
        self.assertIn("通告 2 条 · 通告命中 2 条", out)

    def test_clean_dir_with_advisory_no_match_exits_ok(self):
        with tempfile.TemporaryDirectory() as td:
            Path(td, "requirements.txt").write_text(
                "requests==2.32.0\n", encoding="utf-8")
            code, out, _ = self._run([
                "deps", td, "--advisories", "examples/advisories.jsonl"])
        self.assertEqual(code, 0)
        self.assertIn("通告命中 0 条", out)
        self.assertNotIn("已知漏洞通告命中", out)

    def test_bad_advisory_file_is_usage_error_without_raw_text(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "bad.jsonl"
            path.write_text('{"advisory_id": "secret-token"}\n', encoding="utf-8")
            code, _, err = self._run([
                "deps", "examples/supply-chain", "--advisories", str(path)])
            self.assertEqual(code, 2)
            self.assertIn("通告快照不可用", err)
            self.assertNotIn("secret-token", err)
        code, _, err = self._run([
            "deps", "examples/supply-chain", "--advisories", "/tmp/nope-adv.jsonl"])
        self.assertEqual(code, 2)
        self.assertIn("通告快照不可用", err)


class AdvisoryGateTest(unittest.TestCase):
    def test_fixed_gate_passes(self):
        from bench.advisory_gate import run_gate

        result = run_gate()
        self.assertTrue(result["ok"], result["mismatches"])
        self.assertEqual(result["case_count"], 13)
        self.assertEqual(result["failed"], 0)


if __name__ == "__main__":
    unittest.main()
