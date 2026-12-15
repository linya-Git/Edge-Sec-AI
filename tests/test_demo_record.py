"""展示平台适配器与首份逐题记录的纯函数单测（合成管线，不跑真实扫描）。"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from bench.demo.adapters import case_results, metrics_from_result, run_manifest, suite_sha256
from bench.demo.contracts import CaseResult, derive_run_id
from bench.demo.record import record, subset

VULN = {"vulnerable": True, "vuln_type": "SQL注入", "line": 2}
SAFE = {"vulnerable": False}


def payload():
    return {
        "cases": [
            {"id": "case-v", "title": "v", "difficulty": "基础", "code": "BAD", "expected": VULN},
            {"id": "case-s", "title": "s", "difficulty": "基础", "code": "SAFE", "expected": SAFE},
            {"id": "case-fp", "title": "f", "difficulty": "基础", "code": "BAD-ish", "expected": SAFE},
        ],
        "max_points": 17,
    }


def pipeline(code, explain=False):
    if code == "BAD":
        yield {"event": "finding", "finding": {"vuln_type": "SQL注入", "line": 2, "status": "confirmed"}}
    elif code == "BAD-ish":
        yield {"event": "finding", "finding": {"vuln_type": "SQL注入", "line": 2, "status": "confirmed"}}
    yield {"event": "summary", "scan_ms": 3, "total_ms": 4}


def events():
    return [
        {
            "id": "case-v",
            "outcome": "hit_line",
            "points": 12,
            "max_points": 12,
            "observed": {
                "findings": [{"vuln_type": "SQL注入", "line": 2, "status": "confirmed"}],
                "scan_ms": 3,
                "ttft_ms": None,
                "total_ms": 4,
            },
        },
        {"id": "case-s", "outcome": "safe", "points": 5, "max_points": 5, "observed": {"findings": []}},
        {
            "id": "case-fp",
            "outcome": "false_positive",
            "points": -5,
            "max_points": 5,
            "observed": {"findings": [{"vuln_type": "SQL注入", "line": 2, "status": "confirmed"}]},
        },
    ]


class CaseResultsTest(unittest.TestCase):
    def test_mapping(self):
        results = case_results("run-1", events())
        self.assertEqual(len(results), 3)
        self.assertEqual(results[0].outcome, "hit_line")
        self.assertEqual(results[0].points, 12)
        self.assertEqual(results[0].duration_ms, 4)
        self.assertEqual(results[0].observed[0].vuln_type, "SQL注入")
        self.assertEqual(results[1].observed, ())
        self.assertEqual(results[2].points, -5)

    def test_empty_vuln_type_is_skipped(self):
        event = {
            "id": "c",
            "outcome": "degraded",
            "points": 3,
            "max_points": 12,
            "observed": {"findings": [{"vuln_type": "", "line": 1, "status": "degraded"}]},
        }
        self.assertEqual(case_results("run-1", [event])[0].observed, ())

    def test_unknown_status_is_rejected(self):
        event = {
            "id": "c",
            "outcome": "degraded",
            "points": 3,
            "max_points": 12,
            "observed": {"findings": [{"vuln_type": "SQL注入", "line": 1, "status": "maybe"}]},
        }
        with self.assertRaises(ValueError):
            case_results("run-1", [event])


class ManifestTest(unittest.TestCase):
    def test_derived_id_and_whitelist(self):
        manifest = run_manifest(
            season_id="s1",
            suite="cases.json",
            player_id="rules",
            mode="builtin",
            backend="cpu",
            metrics=metrics_from_result({"score": 1, "team": "rules", "created_at": "x", "noise": 1}),
        )
        self.assertEqual(manifest.run_id, derive_run_id(
            season_id="s1", suite="cases.json", dataset_sha256="", commit="",
            player_id="rules", mode="builtin", backend="cpu", model="", rules="", seed=None,
        ))
        self.assertEqual(manifest.metrics, {"score": 1})
        self.assertEqual(manifest.evidence_level, "")

    def test_suite_hash_stable(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "cases.json"
            path.write_text("[]", encoding="utf-8")
            self.assertEqual(suite_sha256(path), suite_sha256(path))
            path.write_text("[1]", encoding="utf-8")
            self.assertEqual(len(suite_sha256(path)), 64)


class RecordTest(unittest.TestCase):
    def test_record_writes_manifest_and_cases_without_answers(self):
        with tempfile.TemporaryDirectory() as d:
            manifest, results = record(
                payload(),
                pipeline,
                player_id="rules",
                out_dir=d,
                generated_at="2026-12-15T10:00:00+08:00",
                evidence_level="E2",
            )
            path = Path(d) / f"{manifest.run_id}.ndjson"
            lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(lines[0]["type"], "manifest")
            self.assertEqual(lines[0]["evidence_level"], "E2")
            self.assertEqual([item["outcome"] for item in lines[1:]], ["hit_line", "safe", "false_positive"])
            self.assertEqual([item["points"] for item in lines[1:]], [12, 5, -5])
            text = path.read_text(encoding="utf-8")
            for leaked in ("expected", "rationale", '"code"'):
                self.assertNotIn(leaked, text)
            self.assertEqual(len(results), 3)
            self.assertTrue(all(item.run_id == manifest.run_id for item in results))

    def test_rerun_is_byte_identical_with_fixed_time(self):
        with tempfile.TemporaryDirectory() as d:
            a, _ = record(payload(), pipeline, player_id="rules", out_dir=d, generated_at="2026-12-15T10:00:00+08:00")
            first = (Path(d) / f"{a.run_id}.ndjson").read_bytes()
            b, _ = record(payload(), pipeline, player_id="rules", out_dir=d, generated_at="2026-12-15T10:00:00+08:00")
            self.assertEqual(a.run_id, b.run_id)
            self.assertEqual(first, (Path(d) / f"{b.run_id}.ndjson").read_bytes())

    def test_subset_recomputes_max_points(self):
        part = subset(payload(), 2)
        self.assertEqual(len(part["cases"]), 2)
        self.assertEqual(part["max_points"], 17)
        self.assertEqual(subset(payload(), 1)["max_points"], 12)
        whole = payload()
        self.assertIs(subset(whole, 0), whole)


if __name__ == "__main__":
    unittest.main()