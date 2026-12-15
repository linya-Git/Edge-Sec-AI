"""D1 静态站点构建器单测：契约校验、排序、转义、防泄漏、确定性、CLI 与子命令分派。"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from bench.demo import build as build_mod
from bench.demo.__main__ import main as demo_main
from bench.demo.record import record

VULN = {"vulnerable": True, "vuln_type": "SQL注入", "line": 2}
SAFE = {"vulnerable": False}


def payload():
    return {
        "cases": [
            {"id": "case-v", "title": "v", "difficulty": "基础", "code": "BAD", "expected": VULN},
            {"id": "case-s", "title": "s", "difficulty": "基础", "code": "SAFE", "expected": SAFE},
            {"id": "case-fp", "title": "f", "difficulty": "基础", "code": "BAD-ish", "expected": SAFE},
        ],
        "max_points": 22,  # 12（漏洞）+ 5（安全）+ 5（安全）
    }


def full_pipeline(code, explain=False):
    if code == "BAD":
        yield {"event": "finding", "finding": {"vuln_type": "SQL注入", "line": 2, "status": "confirmed"}}
    elif code == "BAD-ish":
        yield {"event": "finding", "finding": {"vuln_type": "SQL注入", "line": 2, "status": "confirmed"}}
    yield {"event": "summary", "scan_ms": 3, "total_ms": 4}


def empty_pipeline(code, explain=False):
    yield {"event": "summary", "scan_ms": 1, "total_ms": 1}


def write_run(directory, *, player="rules", pipeline=full_pipeline, evidence="E2", **kwargs):
    manifest, _ = record(
        payload(),
        pipeline,
        player_id=player,
        out_dir=directory,
        generated_at=kwargs.pop("generated_at", "2026-12-15T10:00:00+08:00"),
        evidence_level=evidence,
        **kwargs,
    )
    return Path(directory) / f"{manifest.run_id}.ndjson"


def read_lines(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines()]


def write_lines(path, docs):
    Path(path).write_text(
        "".join(json.dumps(doc, ensure_ascii=False) + "\n" for doc in docs), encoding="utf-8"
    )


class BuildSiteTest(unittest.TestCase):
    def test_writes_single_index_with_core_sections(self):
        with tempfile.TemporaryDirectory() as d:
            run = write_run(d)
            out = Path(d) / "site"
            target = build_mod.build([d], [], out_dir=out)
            self.assertEqual(target, out / "index.html")
            text = target.read_text(encoding="utf-8")
            manifest = read_lines(run)[0]
            for expected in ("考核榜", "论剑榜", "题库与逐题结果", "选手", "证据台账"):
                self.assertIn(expected, text)
            self.assertIn(manifest["run_id"], text)
            self.assertIn("rules", text)
            self.assertIn("E2", text)
            self.assertIn("12 / 22", text)  # 12 + 5 - 5 = 12，满分 12 + 5 + 5 = 22
            self.assertEqual(text.count("<html"), 1)

    def test_no_external_resources_or_scripts(self):
        with tempfile.TemporaryDirectory() as d:
            write_run(d)
            text = build_mod.build([d], [], out_dir=Path(d) / "site").read_text(encoding="utf-8")
            for forbidden in ("http://", "https://", "<script", "@import", "src="):
                self.assertNotIn(forbidden, text.lower())

    def test_leaderboard_sorts_best_first(self):
        with tempfile.TemporaryDirectory() as d:
            write_run(d, player="strong", pipeline=full_pipeline)
            write_run(d, player="weak", pipeline=empty_pipeline)
            text = build_mod.build([d], [], out_dir=Path(d) / "site").read_text(encoding="utf-8")
            board = text.split('<section id="arena">')[0]
            self.assertLess(board.index("strong"), board.index("weak"))

    def test_metadata_is_html_escaped(self):
        with tempfile.TemporaryDirectory() as d:
            write_run(d, player="<b>evil</b>")
            text = build_mod.build([d], [], out_dir=Path(d) / "site").read_text(encoding="utf-8")
            self.assertIn("&lt;b&gt;evil&lt;/b&gt;", text)
            self.assertNotIn("<b>evil</b>", text)

    def test_build_is_deterministic(self):
        with tempfile.TemporaryDirectory() as d:
            write_run(d)
            a = build_mod.build([d], [], out_dir=Path(d) / "a").read_bytes()
            b = build_mod.build([d], [], out_dir=Path(d) / "b").read_bytes()
            self.assertEqual(a, b)


class ValidationTest(unittest.TestCase):
    def _run(self, d):
        return write_run(d)

    def test_metrics_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            path = self._run(d)
            docs = read_lines(path)
            docs[0]["metrics"]["score"] = 9999
            bad = Path(d) / "run-bad.ndjson"
            write_lines(bad, docs)
            with self.assertRaises(build_mod.BuildError) as ctx:
                build_mod.load_run_file(bad)
            self.assertIn("metrics", str(ctx.exception))

    def test_missing_manifest_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            docs = read_lines(self._run(d))[1:]
            bad = Path(d) / "run-nomanifest.ndjson"
            write_lines(bad, docs)
            with self.assertRaises(build_mod.BuildError):
                build_mod.load_run_file(bad)

    def test_case_run_id_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            docs = read_lines(self._run(d))
            docs[1]["run_id"] = "run-0000000000000000"
            bad = Path(d) / "run-mismatch.ndjson"
            write_lines(bad, docs)
            with self.assertRaises(build_mod.BuildError):
                build_mod.load_run_file(bad)

    def test_duplicate_case_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            docs = read_lines(self._run(d))
            docs.append(dict(docs[1]))
            bad = Path(d) / "run-dup.ndjson"
            write_lines(bad, docs)
            with self.assertRaises(build_mod.BuildError):
                build_mod.load_run_file(bad)

    def test_unknown_record_type_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            docs = read_lines(self._run(d))
            docs.append({"type": "mystery"})
            bad = Path(d) / "run-unknown.ndjson"
            write_lines(bad, docs)
            with self.assertRaises(build_mod.BuildError):
                build_mod.load_run_file(bad)

    def test_empty_directory_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(build_mod.BuildError):
                build_mod.collect_runs([d], [])

    def test_no_input_rejected(self):
        with self.assertRaises(build_mod.BuildError):
            build_mod.collect_runs([], [])

    def test_duplicate_run_id_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            path = self._run(d)
            with self.assertRaises(build_mod.BuildError):
                build_mod.collect_runs([], [str(path), str(path)])


class CliTest(unittest.TestCase):
    def test_build_cli_writes_index(self):
        with tempfile.TemporaryDirectory() as d:
            path = write_run(d)
            out = Path(d) / "site"
            code = build_mod.main(["--run", str(path), "--out", str(out)])
            self.assertEqual(code, 0)
            self.assertTrue((out / "index.html").exists())

    def test_build_cli_usage_error_returns_two(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(build_mod.main(["--out", str(Path(d) / "site")]), 2)

    def test_module_entry_dispatches_build(self):
        with tempfile.TemporaryDirectory() as d:
            path = write_run(d)
            out = Path(d) / "site"
            code = demo_main(["build", "--run", str(path), "--out", str(out)])
            self.assertEqual(code, 0)
            self.assertTrue((out / "index.html").exists())

    def test_module_entry_rejects_unknown_subcommand(self):
        self.assertEqual(demo_main(["nope"]), 2)
        self.assertEqual(demo_main([]), 2)


if __name__ == "__main__":
    unittest.main()