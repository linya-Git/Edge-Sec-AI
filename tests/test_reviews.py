"""人工评审记录连接器、评审覆盖汇总与 review 子命令单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.connectors import ConnectorError
from engine.connectors.reviews import ReviewConnector, ReviewRecord
from engine.reporting.review import build_review_summary, render_review_markdown


def _mapping(**kw):
    data = {
        "schema_version": "1.0", "kind": "mapping_review",
        "reviewer": "reviewer-a", "reviewed_at": "2026-12-20T09:00:00Z",
        "control_id": "8.1.4.4", "decision": "approved",
    }
    data.update(kw)
    return data


def _finding(**kw):
    data = {
        "schema_version": "1.0", "kind": "finding_review",
        "reviewer": "reviewer-a", "reviewed_at": "2026-12-20T09:05:00Z",
        "finding_id": "df-1", "decision": "confirmed",
    }
    data.update(kw)
    return data


class ReviewConnectorTest(unittest.TestCase):
    def test_loads_example_records(self):
        records = ReviewConnector("examples/reviews.jsonl").records()
        self.assertEqual(len(records), 2)
        self.assertEqual([r.kind for r in records],
                         ["mapping_review", "finding_review"])
        self.assertEqual(records[0].to_dict()["control_id"], "8.1.4.4")
        self.assertEqual(records[1].to_dict()["finding_id"],
                         "df-7b86bdd484bf1160")

    def test_rejects_bad_records_without_leaking_values(self):
        cases = [
            {},
            {**_mapping(), "extra": 1},
            {**_mapping(), "schema_version": "2.0"},
            {**_mapping(), "kind": "other"},
            {**_mapping(), "reviewer": "   "},
            {**_mapping(), "reviewed_at": "yesterday"},
            {**_mapping(), "control_id": "8.*"},
            {**_mapping(), "decision": "confirmed"},
            {**_mapping(), "finding_id": "df-1"},
            {**_mapping(), "standard": 1},
            {**_finding(), "decision": "approved"},
            {**_finding(), "finding_id": "bad id secret-token"},
            {**_finding(), "control_id": "8.1.4.4"},
            {**_finding(), "note": 123},
            {**_finding(), "note": "x" * 257},
            {**_finding(), "reviewer": "x" * 65},
        ]
        for raw in cases:
            with self.subTest(raw=raw):
                with self.assertRaises(ConnectorError) as ctx:
                    ReviewRecord.from_dict(raw, where="line 1")
                self.assertNotIn("secret-token", str(ctx.exception))

    def test_duplicate_and_max_records(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "rev.jsonl"
            line = json.dumps(_mapping())
            path.write_text(line + "\n" + line + "\n", encoding="utf-8")
            with self.assertRaises(ConnectorError):
                ReviewConnector(path).records()
            path.write_text(
                line + "\n" + json.dumps(_finding()) + "\n", encoding="utf-8")
            with self.assertRaises(ConnectorError):
                ReviewConnector(path, max_records=1).records()

    def test_bad_json_and_missing_file(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "rev.jsonl"
            path.write_text("{oops secret-token\n", encoding="utf-8")
            with self.assertRaises(ConnectorError) as ctx:
                ReviewConnector(path).records()
            self.assertNotIn("secret-token", str(ctx.exception))
            with self.assertRaises(ConnectorError):
                ReviewConnector(Path(td) / "missing.jsonl").records()
        with self.assertRaises(ConnectorError):
            ReviewConnector().records()


class ReviewSummaryTest(unittest.TestCase):
    def _report(self):
        return {
            "findings": [{"finding_id": "df-1"}, {"finding_id": "df-2"}],
            "advisory_matches": [{"finding_id": "af-1"}],
            "compliance": {"controls": {
                "8.1.4.4 入侵防范": {"count": 3},
                "8.1.4.1 身份鉴别": {"count": 1},
            }},
        }

    def test_summary_counts_sorted_and_no_report(self):
        records = [
            ReviewRecord.from_dict(_finding(finding_id="df-2",
                                            decision="false_positive")),
            ReviewRecord.from_dict(_mapping()),
        ]
        result = build_review_summary(records)
        self.assertEqual(result["summary"], {
            "records": 2, "mapping_reviews": 1, "finding_reviews": 1,
            "by_decision": {"approved": 1, "false_positive": 1},
        })
        self.assertNotIn("review_coverage", result)
        self.assertIn("不改写", result["note"])

    def test_coverage_counts_unknown_and_controls(self):
        records = [
            ReviewRecord.from_dict(_mapping()),
            ReviewRecord.from_dict(_finding(finding_id="df-1")),
            ReviewRecord.from_dict(_finding(finding_id="df-zzz",
                                            decision="needs_info")),
        ]
        result = build_review_summary(records, self._report())
        coverage = result["review_coverage"]
        self.assertEqual(coverage["findings_total"], 3)
        self.assertEqual(coverage["reviewed"], 1)
        self.assertEqual(coverage["unreviewed"], 2)
        self.assertEqual(coverage["finding_decisions"], {"confirmed": 1})
        self.assertEqual(coverage["unknown_finding_ids"], ["df-zzz"])
        self.assertEqual(coverage["compliance_controls"], {
            "total": 2,
            "approved": ["8.1.4.4"],
            "unapproved": ["8.1.4.1"],
        })

    def test_coverage_reads_unified_domain_rows(self):
        report = {"domains": [
            {"domain": "deps", "rows": [{"finding_id": "df-1"}]},
            {"domain": "code", "rows": [{"finding_id": "cs-1"}]},
        ]}
        result = build_review_summary(
            [ReviewRecord.from_dict(_finding(finding_id="cs-1"))], report)
        coverage = result["review_coverage"]
        self.assertEqual((coverage["findings_total"], coverage["reviewed"],
                          coverage["unreviewed"]), (2, 1, 1))

    def test_markdown_escapes_and_lists_records(self):
        records = [
            ReviewRecord.from_dict(_mapping(note="<b>x</b>|y")),
            ReviewRecord.from_dict(_finding()),
        ]
        page = render_review_markdown(
            build_review_summary(records, self._report()))
        self.assertIn("# Sec-AI 人工评审记录汇总", page)
        self.assertIn("- 评审记录：2 条", page)
        self.assertIn("## 评审覆盖", page)
        self.assertIn("已批准 1/2", page)
        self.assertNotIn("<b>x</b>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;\\|y", page)


class _DenyGate:
    def __init__(self):
        self.requests = []

    def check(self, request):
        from engine.policy import PolicyDecision

        self.requests.append(request)
        return PolicyDecision(False, "测试拒绝")


class ReviewCaseTest(unittest.TestCase):
    def test_case_is_metadata_only_and_replayable(self):
        from engine.casework.review_case import REVIEW_BACKEND, run_review_case
        from engine.casework.trace import build_trace, replay_record

        record = ReviewRecord.from_dict(_finding(note="secret-note-token"))
        case = run_review_case(record)
        payload = case.payload()
        text = json.dumps(payload, ensure_ascii=False)
        self.assertEqual(payload["alert"]["source"], "review")
        self.assertEqual(payload["alert"]["timestamp"], record.reviewed_at)
        self.assertEqual(payload["detection"]["rule"], "finding_review")
        self.assertEqual(payload["adjudication"]["verdict"], "unknown")
        self.assertEqual(payload["adjudication"]["backend"], REVIEW_BACKEND)
        self.assertEqual(payload["plan"]["action"], "none")
        self.assertEqual(payload["plan"]["level"], "L0")
        self.assertTrue(payload["plan"]["dry_run"])
        self.assertFalse(payload["plan"]["requires_approval"])
        self.assertEqual(payload["plan"]["target"], "df-1")
        self.assertEqual(len(payload["evidence"]), 1)
        ev = payload["evidence"][0]
        self.assertTrue(ev["evidence_id"].startswith("ev-"))
        self.assertEqual(ev["data"]["decision"], "confirmed")
        self.assertEqual(ev["data"]["finding_id"], "df-1")
        self.assertNotIn("note", ev["data"])
        self.assertNotIn("secret-note-token", text)
        self.assertEqual(case.failures, ())
        status, _ = replay_record(build_trace(case))
        self.assertEqual(status, "match")

    def test_mapping_review_target_and_stable_id(self):
        from engine.casework.review_case import run_review_case

        record = ReviewRecord.from_dict(_mapping())
        first = run_review_case(record, index=0)
        again = run_review_case(record, index=0)
        other = run_review_case(record, index=1)
        self.assertEqual(first.case_id, again.case_id)
        self.assertNotEqual(first.case_id, other.case_id)
        self.assertEqual(first.plan["target"], "8.1.4.4")
        self.assertIn("控制项 8.1.4.4", first.alert_preview)

    def test_policy_denied_drops_evidence(self):
        from engine.casework.review_case import run_review_case
        from engine.casework.trace import build_trace, replay_record

        record = ReviewRecord.from_dict(_finding())
        gate = _DenyGate()
        case = run_review_case(record, policy=gate)
        self.assertEqual(len(gate.requests), 1)
        self.assertEqual(gate.requests[0].asset_id, "df-1")
        self.assertEqual(gate.requests[0].side_effect, "read-only")
        self.assertEqual(case.evidence, ())
        self.assertEqual(case.failures, ("review_record:policy_denied",))
        self.assertIn("工具失败", case.summary.text)
        status, _ = replay_record(build_trace(case))
        self.assertEqual(status, "match")


class ReviewCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_review_text_json_and_markdown(self):
        with tempfile.TemporaryDirectory() as td:
            report_path = Path(td) / "deps.json"
            code, out, _ = self._run(["deps", "examples/supply-chain", "--json"])
            self.assertEqual(code, 1)
            report_path.write_text(out, encoding="utf-8")
            md = Path(td) / "review.md"
            code, out, err = self._run([
                "review", "examples/reviews.jsonl",
                "--report", str(report_path), "--out-md", str(md),
            ])
            self.assertEqual(code, 0, err)
            self.assertIn("评审记录 2 条", out)
            self.assertIn("发现评审覆盖：1/6", out)
            self.assertIn("合规控制项已批准 1/1", out)
            self.assertIn("人工评审记录汇总", md.read_text(encoding="utf-8"))
            code, out, _ = self._run([
                "review", "examples/reviews.jsonl",
                "--report", str(report_path), "--json",
            ])
            data = json.loads(out)
            self.assertEqual(data["review_coverage"]["unknown_finding_ids"], [])
            self.assertEqual(data["review_coverage"]["reviewed"], 1)

    def test_trace_and_replay_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            trace = Path(td) / "trace.jsonl"
            code, _, err = self._run([
                "review", "examples/reviews.jsonl", "--trace", str(trace)])
            self.assertEqual(code, 0, err)
            lines = trace.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            record = json.loads(lines[0])
            self.assertEqual(record["trace_version"], "case-trace/1")
            self.assertEqual(record["case"]["alert"]["source"], "review")
            code, out, _ = self._run(["case", "--replay", str(trace)])
            self.assertEqual(code, 0)
            self.assertIn("回放通过", out)
            code, out, _ = self._run([
                "review", "--replay", str(trace), "--json"])
            self.assertEqual(code, 0)
            report = json.loads(out)
            self.assertEqual((report["checked"], report["matched"]), (2, 2))
            tampered = Path(td) / "tampered.jsonl"
            bad = json.loads(lines[0])
            bad["summary"]["text"] = "tampered"
            tampered.write_text(
                json.dumps(bad, ensure_ascii=False) + "\n", encoding="utf-8")
            code, out, _ = self._run(["review", "--replay", str(tampered)])
            self.assertEqual(code, 1)
            self.assertIn("不一致", out)
            code, _, err = self._run([
                "review", "examples/reviews.jsonl", "--replay", str(trace)])
            self.assertEqual(code, 2)
            self.assertIn("--replay 不接受 input 参数", err)

    def test_review_usage_errors_and_bad_inputs(self):
        code, _, err = self._run(["review"])
        self.assertEqual(code, 2)
        self.assertIn("需要指定人工评审记录文件", err)
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.jsonl"
            bad.write_text('{"reviewer": "secret-token"}\n', encoding="utf-8")
            code, _, err = self._run(["review", str(bad)])
            self.assertEqual(code, 2)
            self.assertIn("评审记录不可用", err)
            self.assertNotIn("secret-token", err)
            rep = Path(td) / "bad.json"
            rep.write_text("{oops secret-token", encoding="utf-8")
            code, _, err = self._run([
                "review", "examples/reviews.jsonl", "--report", str(rep)])
            self.assertEqual(code, 2)
            self.assertIn("报告不可用", err)
            self.assertNotIn("secret-token", err)
            rep.write_text("[]", encoding="utf-8")
            code, _, err = self._run([
                "review", "examples/reviews.jsonl", "--report", str(rep)])
            self.assertEqual(code, 2)
            self.assertIn("顶层必须是对象", err)


if __name__ == "__main__":
    unittest.main()
