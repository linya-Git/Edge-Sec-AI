"""跨域统一报告 CLI（overview）：多域快照汇总、退出码与错误处理单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main

_ALL_ARGS = [
    "--inventory", "examples/passive-devices.jsonl",
    "--flow", "examples/network-flows.jsonl",
    "--cloud", "examples/cloud-resources.jsonl",
    "--web", "examples/web-access.jsonl",
]


class OverviewCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_overview_all_examples_json_and_text(self):
        code, out, err = self._run(["overview", *_ALL_ARGS, "--json"])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        self.assertEqual([d["domain"] for d in report["domains"]],
                         ["inventory", "flow", "cloud", "web"])
        self.assertEqual(report["summary"]["domains"], 4)
        self.assertEqual(report["summary"]["findings"], 11)
        self.assertEqual(report["summary"]["by_domain"],
                         {"inventory": 4, "flow": 2, "cloud": 3, "web": 2})
        self.assertIn("8.1.4.4 入侵防范", report["compliance"]["controls"])
        code, out, _ = self._run(["overview", *_ALL_ARGS])
        self.assertEqual(code, 1)
        self.assertIn("域 4 个 · 发现 11 条", out)
        self.assertIn("Web 访问日志检测", out)
        self.assertIn("UNCONFIRMED", out)

    def test_overview_includes_log_domain(self):
        code, out, err = self._run([
            "overview", "--log", "examples/sample-alerts.jsonl",
            "--web", "examples/web-access.jsonl", "--json",
        ])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        self.assertEqual([d["domain"] for d in report["domains"]],
                         ["logs", "web"])
        self.assertEqual(report["summary"]["by_domain"],
                         {"logs": 4, "web": 2})
        self.assertEqual(report["domains"][0]["items"], 6)
        self.assertEqual(report["domains"][0]["rules_fingerprint"],
                         "a0481a4f5580968b")
        row = report["domains"][0]["rows"][0]
        self.assertEqual(row["verification_status"], "UNCONFIRMED")
        self.assertTrue(row["finding_id"].startswith("finding-"))

    def test_overview_includes_host_domain(self):
        code, out, err = self._run([
            "overview", "--host", "examples/host-snapshots.jsonl", "--json",
        ])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        self.assertEqual([d["domain"] for d in report["domains"]], ["host"])
        entry = report["domains"][0]
        self.assertEqual(entry["label"], "主机快照检测")
        self.assertEqual(entry["items"], 2)
        self.assertEqual(entry["findings"], 2)
        self.assertEqual(entry["rules_fingerprint"], "587b752a7cb46de0")
        self.assertEqual(entry["rows"][0]["target"], "nurse-station-02.example（linux）")
        self.assertEqual(report["compliance"]["controls"]["8.1.4.4 入侵防范"]["count"], 2)
        code, out, _ = self._run([
            "overview", "--host", "examples/host-snapshots.jsonl",
        ])
        self.assertEqual(code, 1)
        self.assertIn("域 主机快照检测：条目 2 · 发现 2", out)

    def test_overview_includes_identity_domain(self):
        code, out, err = self._run([
            "overview", "--identity", "examples/identity-snapshots.jsonl",
            "--json",
        ])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        self.assertEqual([d["domain"] for d in report["domains"]], ["identity"])
        entry = report["domains"][0]
        self.assertEqual(entry["label"], "身份/账号快照检测")
        self.assertEqual(entry["items"], 2)
        self.assertEqual(entry["findings"], 4)
        self.assertEqual(entry["rules_fingerprint"], "49cb0a912f20e6d0")
        self.assertEqual(entry["rows"][0]["target"], "hospital.example（ldap）")
        self.assertEqual(
            report["compliance"]["controls"]["8.1.4.1 身份鉴别"]["count"], 4)
        code, out, _ = self._run([
            "overview", "--identity", "examples/identity-snapshots.jsonl",
        ])
        self.assertEqual(code, 1)
        self.assertIn("域 身份/账号快照检测：条目 2 · 发现 4", out)

    def test_overview_includes_code_domain(self):
        code, out, err = self._run(["overview", "--code", "examples/vulnerable", "--json"])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        self.assertEqual([d["domain"] for d in report["domains"]], ["code"])
        entry = report["domains"][0]
        self.assertEqual(entry["label"], "代码/供应链（SAST）")
        self.assertEqual(entry["items"], 4)
        self.assertEqual(entry["findings"], 2)
        self.assertEqual(entry["rules_fingerprint"], "1532c30295900fbd")
        self.assertEqual(report["summary"]["by_severity"], {"high": 2})
        rows = {row["category"]: row for row in entry["rows"]}
        self.assertEqual(rows["命令注入"]["target"], "command_injection.py:9")
        self.assertTrue(rows["SQL注入"]["finding_id"].startswith("cs-"))
        self.assertEqual(rows["SQL注入"]["verification_status"], "UNCONFIRMED")
        self.assertEqual(
            report["compliance"]["controls"]["8.1.4.4 入侵防范"]["count"], 2)
        # 统一报告只含元数据，不落源码片段
        self.assertNotIn("os.system", out)
        self.assertNotIn("conn.execute", out)
        code, out, _ = self._run(["overview", "--code", "examples/vulnerable"])
        self.assertEqual(code, 1)
        self.assertIn("域 代码/供应链（SAST）：条目 4 · 发现 2", out)

    def test_overview_includes_deps_domain(self):
        code, out, err = self._run([
            "overview", "--deps", "examples/supply-chain", "--json"])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        self.assertEqual([d["domain"] for d in report["domains"]], ["deps"])
        entry = report["domains"][0]
        self.assertEqual(entry["label"], "依赖清单检测")
        self.assertEqual(entry["items"], 2)
        self.assertEqual(entry["findings"], 6)
        self.assertEqual(entry["rules_fingerprint"], "2a997e0f4845813a")
        self.assertIn(entry["rows"][0]["target"], {
            "npm/lodash", "requirements.txt", "pypi/pyyaml"})
        self.assertEqual(
            report["compliance"]["controls"]["8.1.4.4 入侵防范"]["count"], 6)
        code, out, _ = self._run(["overview", "--deps", "examples/supply-chain"])
        self.assertEqual(code, 1)
        self.assertIn("域 依赖清单检测：条目 2 · 发现 6", out)

    def test_overview_deps_with_advisories_includes_matches(self):
        code, out, err = self._run([
            "overview", "--deps", "examples/supply-chain",
            "--advisories", "examples/advisories.jsonl", "--json"])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        entry = report["domains"][0]
        self.assertEqual(entry["findings"], 8)
        self.assertEqual(entry["by_severity"], {"high": 4, "medium": 4})
        targets = [row["target"] for row in entry["rows"]]
        self.assertIn("pypi/requests 2.31.0", targets)
        self.assertIn("npm/express 4.18.2", targets)
        self.assertEqual(
            report["compliance"]["controls"]["8.1.4.4 入侵防范"]["count"], 8)
        self.assertEqual(
            report["summary"]["by_severity"], {"high": 4, "medium": 4})
        code, out, _ = self._run([
            "overview", "--deps", "examples/supply-chain",
            "--advisories", "examples/advisories.jsonl"])
        self.assertEqual(code, 1)
        self.assertIn("已知漏洞通告命中", out)
        self.assertIn("域 依赖清单检测：条目 2 · 发现 8", out)

    def test_overview_advisories_requires_deps_and_reports_bad_file(self):
        code, _, err = self._run([
            "overview", "--code", "examples/vulnerable",
            "--advisories", "examples/advisories.jsonl"])
        self.assertEqual(code, 2)
        self.assertIn("--advisories 需要同时指定 --deps", err)
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.jsonl"
            bad.write_text('{"advisory_id": "secret-token"}\n', encoding="utf-8")
            code, _, err = self._run([
                "overview", "--deps", "examples/supply-chain",
                "--advisories", str(bad)])
        self.assertEqual(code, 2)
        self.assertIn("deps 输入不可用", err)
        self.assertNotIn("secret-token", err)

    def test_overview_with_review_attaches_coverage(self):
        with tempfile.TemporaryDirectory() as tmp:
            md = Path(tmp) / "ov.md"
            code, out, err = self._run([
                "overview", "--deps", "examples/supply-chain",
                "--advisories", "examples/advisories.jsonl",
                "--review", "examples/reviews.jsonl",
                "--out-md", str(md), "--json",
            ])
            self.assertEqual(code, 1, err)
            report = json.loads(out)
            review = report["review"]
            self.assertEqual(review["summary"]["records"], 2)
            coverage = review["review_coverage"]
            self.assertEqual(
                (coverage["findings_total"], coverage["reviewed"],
                 coverage["unreviewed"], coverage["unknown_finding_ids"]),
                (8, 1, 7, []))
            self.assertEqual(coverage["compliance_controls"], {
                "total": 1, "approved": ["8.1.4.4"], "unapproved": []})
            self.assertTrue(all(
                row["verification_status"] == "UNCONFIRMED"
                for row in report["domains"][0]["rows"]))
            md_text = md.read_text(encoding="utf-8")
            self.assertIn("## 人工评审覆盖", md_text)
            self.assertIn("发现评审覆盖：1/8", md_text)
        code, out, _ = self._run([
            "overview", "--deps", "examples/supply-chain",
            "--review", "examples/reviews.jsonl",
        ])
        self.assertEqual(code, 1)
        self.assertIn("人工评审：记录 2 条 · 发现评审覆盖 1/6", out)

    def test_overview_bad_review_returns_usage_without_raw(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.jsonl"
            bad.write_text('{"reviewer": "secret-token"}\n', encoding="utf-8")
            code, _, err = self._run([
                "overview", "--deps", "examples/supply-chain",
                "--review", str(bad)])
        self.assertEqual(code, 2)
        self.assertIn("评审记录不可用", err)
        self.assertNotIn("secret-token", err)

    def test_overview_deps_missing_dir_returns_usage(self):
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "nope"
            code, _, err = self._run(["overview", "--deps", str(missing)])
        self.assertEqual(code, 2)
        self.assertIn("deps 输入不可用", err)

    def test_overview_code_missing_dir_returns_usage(self):
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "nope"
            code, _, err = self._run(["overview", "--code", str(missing)])
        self.assertEqual(code, 2)
        self.assertIn("code 输入不可用", err)

    def test_overview_all_domains_with_host_identity_and_code(self):
        code, out, err = self._run([
            "overview", "--log", "examples/sample-alerts.jsonl",
            "--host", "examples/host-snapshots.jsonl",
            "--identity", "examples/identity-snapshots.jsonl",
            *_ALL_ARGS, "--code", "examples/vulnerable",
            "--deps", "examples/supply-chain", "--json",
        ])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        self.assertEqual([d["domain"] for d in report["domains"]],
                         ["logs", "host", "identity", "inventory", "flow",
                          "cloud", "web", "code", "deps"])
        self.assertEqual(report["summary"]["domains"], 9)
        self.assertEqual(report["summary"]["findings"], 29)
        self.assertEqual(report["summary"]["by_domain"]["host"], 2)
        self.assertEqual(report["summary"]["by_domain"]["identity"], 4)
        self.assertEqual(report["summary"]["by_domain"]["code"], 2)
        self.assertEqual(report["summary"]["by_domain"]["deps"], 6)

    def test_overview_bad_log_input_returns_usage(self):
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "nope.jsonl"
            code, _, err = self._run(["overview", "--log", str(missing)])
        self.assertEqual(code, 2)
        self.assertIn("logs 输入不可用", err)

    def test_overview_writes_html_and_markdown(self):
        with tempfile.TemporaryDirectory() as td:
            html_path = Path(td) / "overview.html"
            md_path = Path(td) / "overview.md"
            code, _, _ = self._run([
                "overview", *_ALL_ARGS,
                "--out-html", str(html_path), "--out-md", str(md_path),
            ])
            self.assertEqual(code, 1)
            page = html_path.read_text(encoding="utf-8")
            self.assertIn("Sec-AI 跨域统一检测报告", page)
            self.assertIn("被动设备发现（OT/医疗设备）", page)
            self.assertNotIn("http://", page)
            md = md_path.read_text(encoding="utf-8")
            self.assertIn("# Sec-AI 跨域统一检测报告", md)
            self.assertIn("## 合规参考映射", md)
            self.assertIn("非合规结论", md)

    def test_overview_single_clean_domain_exits_ok(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "web.jsonl"
            path.write_text(json.dumps({
                "schema_version": "1.0", "source": "nginx-export",
                "observed_at": "2026-12-20T08:00:00Z", "src_ip": "192.0.2.1",
                "method": "GET", "host": "portal.example", "path": "/",
                "status": 200, "user_agent": "Mozilla/5.0", "resp_bytes": 10,
            }) + "\n", encoding="utf-8")
            code, out, _ = self._run(["overview", "--web", str(path)])
        self.assertEqual(code, 0)
        self.assertIn("域 1 个 · 发现 0 条", out)

    def test_overview_requires_input_and_positive_max_records(self):
        code, _, err = self._run(["overview"])
        self.assertEqual(code, 2)
        self.assertIn("至少需要一个域的输入", err)
        code, _, err = self._run([
            "overview", "--web", "examples/web-access.jsonl",
            "--max-records", "0",
        ])
        self.assertEqual(code, 2)
        self.assertIn("必须为正", err)

    def test_overview_bad_snapshot_names_domain_and_hides_raw(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "flow.jsonl"
            path.write_text("{broken secret=abc\n", encoding="utf-8")
            code, _, err = self._run([
                "overview", "--web", "examples/web-access.jsonl",
                "--flow", str(path),
            ])
        self.assertEqual(code, 2)
        self.assertIn("flow 快照不可用", err)
        self.assertIn("line 1", err)
        self.assertNotIn("secret=abc", err)

    def test_overview_bad_report_path_returns_usage(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "missing-dir" / "overview.html"
            code, _, err = self._run([
                "overview", "--web", "examples/web-access.jsonl",
                "--out-html", str(bad),
            ])
        self.assertEqual(code, 2)
        self.assertIn("报告写入失败", err)

    def test_overview_max_records_is_bounded(self):
        code, out, _ = self._run([
            "overview", "--flow", "examples/network-flows.jsonl",
            "--max-records", "1", "--json",
        ])
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertEqual(report["domains"][0]["items"], 1)


if __name__ == "__main__":
    unittest.main()
