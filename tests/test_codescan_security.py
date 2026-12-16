"""安全边界单测：排行榜条目收敛、评测端点地址策略、同线多类型去重。"""
from __future__ import annotations

import json
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bench.leaderboard import Leaderboard
from bench.runner import BenchError, run_bench, validate_endpoint
from codescan.scanner import Finding, merge_findings


def _finding(rule_id: str, vuln_type: str, line: int, engine: str = "semgrep") -> Finding:
    return Finding(
        rule_id=rule_id,
        engine=engine,
        vuln_type=vuln_type,
        line=line,
        end_line=line,
        severity="WARNING" if engine == "bandit" else "ERROR",
        message="m",
        snippet="s",
    )


class LeaderboardHygieneTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "board.json"

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, entries):
        self.path.write_text(
            json.dumps({"version": 1, "entries": entries}), encoding="utf-8"
        )

    def test_tampered_entries_are_coerced_or_dropped(self):
        self._write(
            [
                {
                    "team": "  good  ",
                    "mode": "evil",
                    "score": 999,
                    "max_points": 2050,
                    "percent": 100,
                    "recall": 1,
                    "precision": 1,
                    "fpr": 0,
                    "degraded_rate": 0,
                    "created_at": "2026-11-30",
                },
                {"team": "x", "score": -5},
                {"team": "str", "score": "999"},
                {"team": "", "score": 10},
                {"team": "y"},
                "not-an-object",
            ]
        )
        entries = Leaderboard(self.path).list()
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual(entry["team"], "good")
        self.assertEqual(entry["mode"], "builtin")
        self.assertIsInstance(entry["score"], int)
        self.assertFalse(
            {"__proto__", "constructor", "className"} & set(entry),
            "只允许固定字段",
        )

    def test_invalid_result_is_not_written(self):
        board = Leaderboard(self.path)
        rank, best, entries = board.submit({"team": "a", "score": "bad"})
        self.assertIsNone(rank)
        self.assertFalse(best)
        self.assertEqual(entries, [])
        self.assertFalse(self.path.exists())

    def test_file_is_not_world_writable(self):
        board = Leaderboard(self.path)
        board.submit({"team": "a", "score": 10, "max_points": 2050})
        mode = stat.S_IMODE(self.path.stat().st_mode)
        self.assertEqual(mode & 0o022, 0, f"榜单文件权限过宽：{oct(mode)}")


class EndpointPolicyTest(unittest.TestCase):
    def test_loopback_and_private_are_rejected_by_default(self):
        with mock.patch("bench.runner.ALLOW_PRIVATE_ENDPOINTS", False):
            for endpoint in (
                "http://127.0.0.1:8000/scan",
                "http://localhost:8000/scan",
                "http://10.0.0.5/scan",
                "http://192.168.1.10/scan",
                "http://[::1]:8000/scan",
            ):
                with self.subTest(endpoint=endpoint):
                    with self.assertRaises(BenchError):
                        validate_endpoint(endpoint)

    def test_link_local_is_rejected_even_when_private_allowed(self):
        with mock.patch("bench.runner.ALLOW_PRIVATE_ENDPOINTS", True):
            for endpoint in (
                "http://169.254.169.254/latest/meta-data",
                "http://[::ffff:169.254.169.254]/latest/meta-data",
            ):
                with self.subTest(endpoint=endpoint):
                    with self.assertRaises(BenchError):
                        validate_endpoint(endpoint)

    def test_credentials_and_bad_scheme_are_rejected(self):
        with self.assertRaises(BenchError):
            validate_endpoint("ftp://8.8.8.8/x")
        with self.assertRaises(BenchError):
            validate_endpoint("http://user@8.8.8.8/x")

    def test_public_and_explicitly_allowed_intranet_pass(self):
        with mock.patch("bench.runner.ALLOW_PRIVATE_ENDPOINTS", False):
            self.assertEqual(
                validate_endpoint("https://8.8.8.8/scan"), "https://8.8.8.8/scan"
            )
        with mock.patch("bench.runner.ALLOW_PRIVATE_ENDPOINTS", True):
            self.assertEqual(
                validate_endpoint("http://10.1.2.3:9000/scan"),
                "http://10.1.2.3:9000/scan",
            )

    def test_validate_request_returns_pinned_ip(self):
        from bench.runner import validate_request

        with mock.patch("bench.runner._resolve_addresses", return_value=["93.184.216.34"]):
            team, mode, endpoint, pinned = validate_request(
                "team-a", "endpoint", "http://example.com/scan"
            )
        self.assertEqual((team, mode, endpoint), ("team-a", "endpoint", "http://example.com/scan"))
        self.assertEqual(pinned, "93.184.216.34")

    def test_pin_resolution_forces_validated_ip_and_restores(self):
        import socket

        from bench.runner import _pin_resolution

        original = socket.getaddrinfo
        with _pin_resolution("example.com", ["93.184.216.34"]):
            infos = socket.getaddrinfo("example.com", 80, type=socket.SOCK_STREAM)
            self.assertEqual({info[4][0] for info in infos}, {"93.184.216.34"})
        self.assertIs(socket.getaddrinfo, original)


class BenchEventLeakTest(unittest.TestCase):
    def test_case_result_does_not_carry_expected_answer(self):
        case = {
            "id": "case-x",
            "title": "t",
            "difficulty": "easy",
            "code": "x = 1\n",
            "expected": {"vulnerable": False},
        }
        payload = {"cases": [case], "max_points": 5, "seed": 1}

        def pipeline(_code, explain=False):
            yield {"event": "summary", "scan_ms": 1, "ttft_ms": 1, "total_ms": 1}

        events = list(run_bench(payload, pipeline, "tester", "builtin"))
        results = [e for e in events if e["event"] == "case_result"]
        self.assertEqual(len(results), 1)
        for leaked in ("expected", "detail", "matched_type", "line_error"):
            self.assertNotIn(leaked, results[0])
        self.assertIsNone(
            next((e for e in events if e["event"] == "bench_end"), {}).get("expected")
        )


class MergeSameLineTest(unittest.TestCase):
    def test_different_canonical_types_on_one_line_are_kept(self):
        merged = merge_findings(
            [
                _finding("py-sql-injection", "SQL注入", 7),
                _finding("B605", "命令注入", 7, engine="bandit"),
            ]
        )
        self.assertEqual(len(merged), 2)


if __name__ == "__main__":
    unittest.main()
