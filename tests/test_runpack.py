"""包级统一运行子命令（runpack）：包校验、域白名单、报告与错误处理单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main


class RunpackCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_hospital_edge_runs_allowed_domains(self):
        code, out, err = self._run([
            "runpack", "hospital-edge",
            "--log", "examples/sample-alerts.jsonl",
            "--host", "examples/host-snapshots.jsonl",
            "--inventory", "examples/passive-devices.jsonl",
            "--flow", "examples/network-flows.jsonl",
            "--web", "examples/web-access.jsonl",
            "--code", "examples/vulnerable", "--json",
        ])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        self.assertEqual(report["pack"]["id"], "hospital-edge")
        self.assertEqual(report["pack"]["status"], "partial")
        self.assertEqual([d["domain"] for d in report["domains"]],
                         ["logs", "host", "inventory", "flow", "web", "code"])
        self.assertEqual(report["summary"]["domains"], 6)
        self.assertEqual(report["summary"]["findings"], 16)
        code, out, _ = self._run([
            "runpack", "hospital-edge",
            "--web", "examples/web-access.jsonl",
        ])
        self.assertEqual(code, 1)
        self.assertIn("包 医院边缘包（hospital-edge）· 域 1 个 · 发现 2 条", out)

    def test_enterprise_runs_identity_cloud_flow(self):
        code, out, err = self._run([
            "runpack", "enterprise",
            "--identity", "examples/identity-snapshots.jsonl",
            "--cloud", "examples/cloud-resources.jsonl",
            "--flow", "examples/network-flows.jsonl", "--json",
        ])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        self.assertEqual(report["pack"]["id"], "enterprise")
        self.assertEqual([d["domain"] for d in report["domains"]],
                         ["identity", "flow", "cloud"])
        self.assertEqual(report["summary"]["findings"], 9)
        self.assertEqual(report["summary"]["by_domain"],
                         {"identity": 4, "flow": 2, "cloud": 3})

    def test_code_security_runs_code_only(self):
        code, out, err = self._run([
            "runpack", "code-security", "--code", "examples/vulnerable",
            "--json",
        ])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        self.assertEqual([d["domain"] for d in report["domains"]], ["code"])
        self.assertEqual(report["pack"]["providers"], ["codetree"])

    def test_code_security_runs_code_and_deps(self):
        code, out, err = self._run([
            "runpack", "code-security",
            "--code", "examples/vulnerable",
            "--deps", "examples/supply-chain", "--json",
        ])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        self.assertEqual([d["domain"] for d in report["domains"]],
                         ["code", "deps"])
        self.assertEqual(report["summary"]["findings"], 8)
        self.assertEqual(report["summary"]["by_domain"]["deps"], 6)

    def test_code_security_deps_with_advisories(self):
        code, out, err = self._run([
            "runpack", "code-security",
            "--code", "examples/vulnerable",
            "--deps", "examples/supply-chain",
            "--advisories", "examples/advisories.jsonl", "--json",
        ])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        self.assertEqual(report["summary"]["by_domain"],
                         {"code": 2, "deps": 8})
        self.assertEqual(report["summary"]["findings"], 10)
        deps_rows = report["domains"][1]["rows"]
        self.assertEqual(
            sum(1 for row in deps_rows
                if row["category"] == "已知漏洞通告命中"), 2)

    def test_runpack_advisories_requires_deps(self):
        code, _, err = self._run([
            "runpack", "code-security", "--code", "examples/vulnerable",
            "--advisories", "examples/advisories.jsonl",
        ])
        self.assertEqual(code, 2)
        self.assertIn("--advisories 需要同时指定 --deps", err)

    def test_runpack_with_review_attaches_coverage(self):
        code, out, err = self._run([
            "runpack", "code-security",
            "--code", "examples/vulnerable",
            "--review", "examples/reviews.jsonl", "--json",
        ])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        coverage = report["review"]["review_coverage"]
        self.assertEqual(
            (coverage["findings_total"], coverage["reviewed"]), (2, 0))
        self.assertIn("8.1.4.4", coverage["compliance_controls"]["approved"])
        code, out, _ = self._run([
            "runpack", "code-security",
            "--code", "examples/vulnerable",
            "--review", "examples/reviews.jsonl",
        ])
        self.assertEqual(code, 1)
        self.assertIn("人工评审：记录 2 条 · 发现评审覆盖 0/2", out)
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.jsonl"
            bad.write_text('{"reviewer": "secret-token"}\n', encoding="utf-8")
            code, _, err = self._run([
                "runpack", "code-security", "--code", "examples/vulnerable",
                "--review", str(bad)])
        self.assertEqual(code, 2)
        self.assertIn("评审记录不可用", err)
        self.assertNotIn("secret-token", err)

    def test_deps_not_allowed_in_enterprise_pack(self):
        code, _, err = self._run([
            "runpack", "enterprise", "--deps", "examples/supply-chain",
        ])
        self.assertEqual(code, 2)
        self.assertIn("不属于包 通用企业包（enterprise）", err)

    def test_domain_outside_pack_is_rejected(self):
        code, _, err = self._run([
            "runpack", "hospital-edge",
            "--identity", "examples/identity-snapshots.jsonl",
        ])
        self.assertEqual(code, 2)
        self.assertIn("不属于包 医院边缘包（hospital-edge）", err)
        code, _, err = self._run([
            "runpack", "enterprise", "--host", "examples/host-snapshots.jsonl",
        ])
        self.assertEqual(code, 2)
        self.assertIn("不属于包 通用企业包（enterprise）", err)

    def test_unknown_pack_and_missing_pack_list_options(self):
        code, _, err = self._run(["runpack", "nope", "--log", "x"])
        self.assertEqual(code, 2)
        self.assertIn("未知垂直包：nope", err)
        self.assertIn("hospital-edge", err)
        code, _, err = self._run(["runpack"])
        self.assertEqual(code, 2)
        self.assertIn("需要指定垂直包 ID", err)

    def test_requires_at_least_one_input_for_pack(self):
        code, _, err = self._run(["runpack", "enterprise"])
        self.assertEqual(code, 2)
        self.assertIn("至少需要一个域的输入", err)
        self.assertIn("--identity/--flow/--cloud", err)
        code, _, err = self._run(["runpack", "hospital-edge"])
        self.assertEqual(code, 2)
        self.assertIn("--log/--host/--inventory/--flow/--web/--code", err)

    def test_bad_snapshot_names_domain_and_hides_raw(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "identity.jsonl"
            bad.write_text("{broken secret=abc\n", encoding="utf-8")
            code, _, err = self._run([
                "runpack", "enterprise", "--identity", str(bad),
            ])
        self.assertEqual(code, 2)
        self.assertIn("identity 快照不可用", err)
        self.assertIn("line 1", err)
        self.assertNotIn("secret=abc", err)

    def test_writes_html_and_markdown_with_pack_meta(self):
        with tempfile.TemporaryDirectory() as td:
            html_path = Path(td) / "pack.html"
            md_path = Path(td) / "pack.md"
            code, _, _ = self._run([
                "runpack", "enterprise",
                "--identity", "examples/identity-snapshots.jsonl",
                "--cloud", "examples/cloud-resources.jsonl",
                "--flow", "examples/network-flows.jsonl",
                "--out-html", str(html_path), "--out-md", str(md_path),
            ])
            self.assertEqual(code, 1)
            page = html_path.read_text(encoding="utf-8")
            self.assertIn("Sec-AI 跨域统一检测报告", page)
            self.assertIn("垂直包：通用企业包（enterprise）", page)
            self.assertIn("身份/账号快照检测", page)
            self.assertNotIn("http://", page)
            md = md_path.read_text(encoding="utf-8")
            self.assertIn("> 垂直包：通用企业包（enterprise）", md)
            self.assertIn("## 合规参考映射", md)

    def test_unified_report_without_pack_has_no_pack_line(self):
        from engine.reporting.unified import render_unified_markdown
        from engine.reporting.unified import build_unified_report

        md = render_unified_markdown(build_unified_report({}))
        self.assertNotIn("垂直包", md)

    def test_max_records_and_report_write_errors(self):
        code, _, err = self._run([
            "runpack", "enterprise",
            "--identity", "examples/identity-snapshots.jsonl",
            "--max-records", "0",
        ])
        self.assertEqual(code, 2)
        self.assertIn("必须为正", err)
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "missing-dir" / "pack.html"
            code, _, err = self._run([
                "runpack", "code-security", "--code", "examples/vulnerable",
                "--out-html", str(bad),
            ])
        self.assertEqual(code, 2)
        self.assertIn("报告写入失败", err)

    def test_clean_pack_run_exits_ok(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "lab.jsonl"
            path.write_text(json.dumps({
                "schema_version": "1.0", "source": "iam-export",
                "observed_at": "2026-12-20T08:00:00Z", "domain": "lab.example",
                "idp": "oidc",
                "users": [{"name": "researcher01", "role": "user",
                           "enabled": True, "mfa": True,
                           "password_age_days": 10, "last_login_days": 1}],
                "policy": {"min_password_length": 12, "lockout_threshold": 5,
                           "mfa_required": True,
                           "password_max_age_days": 90},
            }) + "\n", encoding="utf-8")
            code, out, _ = self._run([
                "runpack", "enterprise", "--identity", str(path),
            ])
        self.assertEqual(code, 0)
        self.assertIn("发现 0 条", out)


if __name__ == "__main__":
    unittest.main()
