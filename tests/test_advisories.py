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

    def test_poetry_lock_pinned_entries_match_advisory(self):
        from engine.detect.deps import parse_poetry_lock

        entries = parse_poetry_lock(
            '[[package]]\nname = "requests"\nversion = "2.31.0"\n',
            "poetry.lock")
        matches = match_advisories(
            entries, [Advisory.from_dict(_adv(fixed_version="2.32.0"))])
        self.assertEqual(len(matches), 1)
        self.assertEqual((matches[0].name, matches[0].version, matches[0].source),
                         ("requests", "2.31.0", "poetry.lock"))
        self.assertEqual(matches[0].verification_status, "UNCONFIRMED")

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

    def test_golang_and_cargo_exact_entries_match(self):
        entries = self._entries({
            "go.mod": "module example.com/app\n\nrequire (\n"
                      "\tgithub.com/gin-gonic/gin v1.10.0\n)\n",
            "Cargo.lock": '[[package]]\nname = "serde"\nversion = "1.0.210"\n'
                          'source = "registry+https://example.invalid"\n',
        })
        advisories = [
            Advisory.from_dict(_adv(
                advisory_id="ADV-GO", ecosystem="golang",
                package="github.com/gin-gonic/gin",
                affected=">=1.9.0,<1.10.1")),
            Advisory.from_dict(_adv(
                advisory_id="ADV-CARGO", ecosystem="cargo", package="serde",
                affected=">=1.0.0,<1.0.211")),
        ]
        matches = match_advisories(entries, advisories)
        self.assertEqual(
            [(m.advisory_id, m.ecosystem, m.name, m.version, m.source)
             for m in matches],
            [("ADV-CARGO", "cargo", "serde", "1.0.210", "Cargo.lock"),
             ("ADV-GO", "golang", "github.com/gin-gonic/gin", "1.10.0",
              "go.mod")])

    def test_cargo_toml_bare_range_and_go_pseudo_version_skipped(self):
        entries = self._entries({
            "Cargo.toml": '[dependencies]\nserde = "1.0.210"\n',
            "go.mod": "require github.com/x/y v0.0.0-20240101000000-abcdef\n",
        })
        advisories = [
            Advisory.from_dict(_adv(
                advisory_id="ADV-CARGO", ecosystem="cargo", package="serde",
                affected=">=1.0.0,<2.0.0")),
            Advisory.from_dict(_adv(
                advisory_id="ADV-GO", ecosystem="golang",
                package="github.com/x/y", affected=">=0.0.0")),
        ]
        self.assertEqual(match_advisories(entries, advisories), ())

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
        for row in report["advisory_matches"]:
            self.assertEqual(row["rule_id"], "advisory_match")
            self.assertEqual(row["category"], "已知漏洞通告命中")
            bundle = row["contracts"]
            self.assertEqual(bundle["finding"]["verification_status"], "UNCONFIRMED")
            self.assertEqual(bundle["finding"]["cve"], "")
            self.assertEqual(
                [ev["kind"] for ev in bundle["evidence"]],
                ["dependency_manifest", "dependency_advisory_match"])
        self.assertEqual(
            report["compliance"]["controls"]["8.1.4.4 入侵防范"]["count"], 8)
        self.assertEqual(report["summary"]["by_severity"],
                         {"high": 4, "medium": 4})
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

    def test_trace_includes_advisory_cases_and_replays(self):
        with tempfile.TemporaryDirectory() as td:
            trace = Path(td) / "trace.jsonl"
            code, _, _ = self._run([
                "deps", "examples/supply-chain",
                "--advisories", "examples/advisories.jsonl",
                "--trace", str(trace),
            ])
            self.assertEqual(code, 1)
            records = [json.loads(line) for line in
                       trace.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(records), 8)
            rules = [r["case"]["detection"]["rule"] for r in records]
            self.assertEqual(rules.count("advisory_match"), 2)
            advisory_record = records[rules.index("advisory_match")]
            self.assertEqual(
                advisory_record["case"]["adjudication"]["backend"],
                "advisory-match")
            self.assertEqual(
                advisory_record["case"]["contracts"]["finding"]["verification_status"],
                "UNCONFIRMED")
            code, out, _ = self._run(["case", "--replay", str(trace)])
            self.assertEqual(code, 0)
            self.assertIn("检查 8 条，匹配 8 条", out)
            code, out, _ = self._run(["deps", "--replay", str(trace), "--json"])
            self.assertEqual(code, 0)
            report = json.loads(out)
            self.assertEqual((report["checked"], report["matched"]), (8, 8))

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


class AdvisoryContractsTest(unittest.TestCase):
    def _match(self):
        entries = parse_manifest("requirements.txt", "requests==2.31.0\n")
        adv = Advisory.from_dict(_adv(fixed_version="2.32.0"))
        return entries, match_advisories(entries, [adv])[0]

    def test_contracts_bundle_shape_and_evidence(self):
        from engine.contracts.deps import advisory_deps_contracts

        entries, match = self._match()
        bundle = advisory_deps_contracts(match, source_entries=entries)
        self.assertEqual(bundle["asset"]["name"], "requirements.txt")
        self.assertEqual(bundle["asset"]["kind"], "manifest")
        kinds = [ev["kind"] for ev in bundle["evidence"]]
        self.assertEqual(kinds, ["dependency_manifest", "dependency_advisory_match"])
        advisory_ev = bundle["evidence"][1]
        self.assertEqual(advisory_ev["tool"], "advisories")
        self.assertIn("ADV-1", advisory_ev["summary"])
        self.assertIn("2.31.0", advisory_ev["summary"])
        self.assertIn("test-export", advisory_ev["summary"])
        self.assertEqual(advisory_ev["verification_status"], "UNKNOWN")
        finding = bundle["finding"]
        self.assertEqual(finding["verification_status"], "UNCONFIRMED")
        self.assertEqual(finding["category"], "已知漏洞通告命中")
        self.assertEqual(finding["cve"], "")
        self.assertEqual(finding["confidence"], "low")
        self.assertEqual(finding["evidence"], [ev["evidence_id"] for ev in bundle["evidence"]])
        plan = bundle["plan"]
        self.assertEqual(plan["approval_level"], "L1")
        self.assertTrue(all(a["requires_approval"] for a in plan["actions"]))
        self.assertTrue(all(a["command_text"] == "" for a in plan["actions"]))
        self.assertIn("非漏洞确认", bundle["verdict"]["reason"])
        text = json.dumps(bundle, ensure_ascii=False)
        self.assertNotIn("requests==2.31.0", text)

    def test_contracts_ids_are_deterministic(self):
        from engine.contracts.deps import advisory_deps_contracts

        entries, match = self._match()
        first = advisory_deps_contracts(match, source_entries=entries)
        second = advisory_deps_contracts(match, source_entries=entries)
        self.assertEqual(first, second)


class AdvisoryReportTest(unittest.TestCase):
    def _report(self):
        from engine.reporting.compliance import build_deps_compliance

        match = {
            "finding_id": "af-1", "ecosystem": "pypi", "name": "requests",
            "version": "2.31.0", "advisory_id": "ADV-1",
            "rule_id": "advisory_match", "category": "已知漏洞通告命中",
            "severity": "high",
            "reason": "离线通告快照的受影响区间包含当前精确锁定版本",
            "evidence": "ADV-1 命中 pypi/requests 2.31.0（requirements.txt:1）",
            "source": "requirements.txt",
            "recommendation": "人工核对",
            "verification_status": "UNCONFIRMED",
        }
        return {
            "schema_version": "1.0",
            "generated_at": "2026-12-20T08:00:00+0000",
            "detector": {"rule_count": 4, "rules_fingerprint": "fp"},
            "summary": {
                "manifests": 1, "dependencies": 1, "findings": 0,
                "advisories": 1, "advisory_matches": 1,
                "by_severity": {"high": 1},
            },
            "compliance": build_deps_compliance([match]),
            "findings": [],
            "advisory_matches": [match],
        }

    def test_html_and_markdown_render_advisory_section(self):
        from engine.reporting.deps import render_deps_html, render_deps_markdown

        html_page = render_deps_html(self._report())
        self.assertIn("离线通告命中（候选，UNCONFIRMED）", html_page)
        self.assertIn("ADV-1", html_page)
        self.assertIn("pypi/requests 2.31.0", html_page)
        self.assertIn("af-1", html_page)
        self.assertIn("已知漏洞通告命中", html_page)
        self.assertNotIn("http://", html_page)
        self.assertNotIn("https://", html_page)
        md_page = render_deps_markdown(self._report())
        self.assertIn("## 离线通告命中（候选，UNCONFIRMED）", md_page)
        self.assertIn("| 级别 | 通告 ID | 类别 | 理由 | 依据 | 目标 | 发现 ID | 验证状态 |", md_page)
        self.assertIn("ADV-1", md_page)
        self.assertIn("- 通告命中：1 条", md_page)
        self.assertIn("已知漏洞通告命中", md_page)

    def test_advisory_report_escapes_and_marks_unconfirmed(self):
        from engine.reporting.deps import render_deps_html, render_deps_markdown

        report = self._report()
        report["advisory_matches"][0]["evidence"] = "<script>x</script>|y"
        report["advisory_matches"][0]["advisory_id"] = "ADV-<1>"
        html_page = render_deps_html(report)
        self.assertNotIn("<script>x</script>", html_page)
        self.assertIn("&lt;script&gt;x&lt;/script&gt;", html_page)
        self.assertIn("ADV-&lt;1&gt;", html_page)
        md_page = render_deps_markdown(report)
        self.assertIn("&lt;script&gt;x&lt;/script&gt;\\|y", md_page)
        self.assertIn("UNCONFIRMED", md_page)


class _DenyGate:
    def __init__(self):
        self.requests = []

    def check(self, request):
        from engine.policy import PolicyDecision

        self.requests.append(request)
        return PolicyDecision(False, "测试拒绝")


class AdvisoryCaseTest(unittest.TestCase):
    def _match(self):
        entries = parse_manifest("requirements.txt", "requests==2.31.0\n")
        adv = Advisory.from_dict(_adv(fixed_version="2.32.0"))
        return entries, match_advisories(entries, [adv])[0]

    def test_case_is_metadata_only_and_replayable(self):
        from engine.casework.deps_case import ADVISORY_BACKEND, run_advisory_case
        from engine.casework.trace import build_trace, replay_record

        entries, match = self._match()
        case = run_advisory_case(match, source_entries=entries)
        payload = case.payload()
        text = json.dumps(payload, ensure_ascii=False)
        self.assertEqual(payload["alert"]["source"], "deps")
        self.assertEqual(payload["detection"]["rule"], "advisory_match")
        self.assertEqual(payload["detection"]["category"], "已知漏洞通告命中")
        self.assertEqual(payload["adjudication"]["backend"], ADVISORY_BACKEND)
        self.assertEqual(payload["adjudication"]["verdict"], "attack")
        self.assertEqual(payload["adjudication"]["confidence"], "low")
        self.assertTrue(payload["plan"]["dry_run"])
        self.assertTrue(payload["plan"]["requires_approval"])
        self.assertEqual(payload["plan"]["level"], "L1")
        self.assertEqual(payload["plan"]["target"], "requirements.txt")
        self.assertEqual(payload["contracts"]["finding"]["verification_status"],
                         "UNCONFIRMED")
        self.assertEqual(payload["contracts"]["finding"]["cve"], "")
        self.assertEqual(len(payload["evidence"]), 2)
        self.assertEqual(case.tool_calls[0].name, "advisory_match")
        self.assertIn("ADV-1", case.alert_preview)
        self.assertIn("不确认漏洞", case.summary.text)
        self.assertNotIn("requests==2.31.0", text)
        self.assertEqual(case.failures, ())
        status, _ = replay_record(build_trace(case))
        self.assertEqual(status, "match")

    def test_case_id_stable_and_index_varies(self):
        from engine.casework.deps_case import run_advisory_case

        entries, match = self._match()
        first = run_advisory_case(match, source_entries=entries, index=0)
        again = run_advisory_case(match, source_entries=entries, index=0)
        other = run_advisory_case(match, source_entries=entries, index=1)
        self.assertEqual(first.case_id, again.case_id)
        self.assertNotEqual(first.case_id, other.case_id)

    def test_policy_denied_drops_evidence_and_records_failure(self):
        from engine.casework.deps_case import run_advisory_case
        from engine.casework.trace import build_trace, replay_record

        entries, match = self._match()
        gate = _DenyGate()
        case = run_advisory_case(
            match, source_entries=entries, policy=gate)
        self.assertEqual(len(gate.requests), 1)
        self.assertEqual(gate.requests[0].asset_id, "requirements.txt")
        self.assertEqual(gate.requests[0].side_effect, "read-only")
        self.assertEqual(case.evidence, ())
        self.assertEqual(case.failures, ("advisory_match:policy_denied",))
        self.assertEqual(case.tool_calls[0].ok, False)
        self.assertIn("工具失败", case.summary.text)
        status, _ = replay_record(build_trace(case))
        self.assertEqual(status, "match")


class AdvisoryGateTest(unittest.TestCase):
    def test_fixed_gate_passes(self):
        from bench.advisory_gate import run_gate

        result = run_gate()
        self.assertTrue(result["ok"], result["mismatches"])
        self.assertEqual(result["case_count"], 18)
        self.assertEqual(result["failed"], 0)


if __name__ == "__main__":
    unittest.main()
