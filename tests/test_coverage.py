"""覆盖评测台测试：纯数据聚合 + 无门禁 CLI 冒烟。"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from bench.coverage import (
    cic_domain,
    cloud_domain,
    deps_domain,
    code_domain,
    falco_domain,
    csic_domain,
    evaluate,
    flow_domain,
    gym_domain,
    host_domain,
    identity_domain,
    inventory_domain,
    main,
    render_md,
    web_domain,
)


class DomainTest(unittest.TestCase):
    def test_csic_takes_numbers_from_reports(self):
        rules = {
            "rule_count": 21,
            "rules_fingerprint": "abc",
            "evidence_level": "E3-",
            "summary": {
                "attack_signal_hit_rate": 0.36,
                "benign_false_positive_rate": 0.17,
            },
        }
        gbdt = {
            "dedup_no_generator_fingerprint": {
                "rule_only": {"recall": 0.31},
                "gbdt": {"recall": 0.74, "fpr": 0.045, "auc": 0.93},
                "val_selected": {"test": {"recall": 0.69, "fpr": 0.015}},
            }
        }
        d = csic_domain(rules, gbdt)
        self.assertEqual(d["rule_count"], 21)
        self.assertEqual(d["metrics"]["rule_signal_hit_rate"], 0.36)
        self.assertEqual(d["metrics"]["rule_benign_fpr"], 0.17)
        self.assertEqual(d["metrics"]["gbdt_recall"], 0.74)
        self.assertEqual(d["metrics"]["gbdt_val_selected_recall"], 0.69)
        self.assertEqual(d["evidence_level"], "E3-")

    def test_csic_missing_scenario_is_none(self):
        d = csic_domain({"rule_count": 1, "summary": {}}, {})
        self.assertIsNone(d["metrics"]["gbdt_recall"])

    def test_gym_reads_rule_and_hybrid(self):
        report = {
            "slice": {"n": 100},
            "rule": {"recall": 0.05, "false_positive_rate": 0.02},
            "summary": {"modes": {"hybrid": {"recall": 0.84, "fpr": 0.01}}},
        }
        d = gym_domain(report)
        self.assertEqual(d["metrics"]["rule_recall"], 0.05)
        self.assertEqual(d["metrics"]["gbdt_hybrid_recall"], 0.84)
        self.assertEqual(d["metrics"]["n_events"], 100)

    def test_cic_reads_test_metrics(self):
        report = {
            "evidence_level": "E3-",
            "metrics_test": {"recall": 0.48, "false_positive_rate": 0.03,
                             "accuracy": 0.89},
        }
        d = cic_domain(report)
        self.assertEqual(d["metrics"]["recall"], 0.48)
        self.assertEqual(d["metrics"]["fpr"], 0.03)

    def test_code_domain_without_gate(self):
        d = code_domain(None, True)
        self.assertIsNone(d["rule_count"])
        self.assertTrue(d["metrics"]["cve_report_present"])
        self.assertIsNone(d["metrics"]["gate_ok"])

    def test_code_domain_with_gate(self):
        gate = {"ok": True, "case_count": 27, "passed": 27,
                "rule_count": 19, "fingerprint": "f"}
        d = code_domain(gate, True)
        self.assertTrue(d["metrics"]["gate_ok"])
        self.assertEqual(d["rule_count"], 19)

    def test_inventory_domain_with_and_without_gate(self):
        d = inventory_domain(None)
        self.assertIsNone(d["rule_count"])
        self.assertIsNone(d["metrics"]["gate_ok"])
        gate = {"ok": True, "case_count": 15, "passed": 15,
                "rule_count": 9, "fingerprint": "fp"}
        d = inventory_domain(gate)
        self.assertTrue(d["metrics"]["gate_ok"])
        self.assertEqual(d["rule_count"], 9)
        self.assertEqual(d["metrics"]["gate_cases"], 15)
        self.assertEqual(d["evidence_level"], "E2（合成）")


    def test_flow_domain_with_and_without_gate(self):
        d = flow_domain(None)
        self.assertIsNone(d["rule_count"])
        self.assertIsNone(d["metrics"]["gate_ok"])
        gate = {"ok": True, "case_count": 13, "passed": 13,
                "rule_count": 9, "fingerprint": "fp"}
        d = flow_domain(gate)
        self.assertTrue(d["metrics"]["gate_ok"])
        self.assertEqual(d["rule_count"], 9)
        self.assertEqual(d["metrics"]["gate_cases"], 13)
        self.assertEqual(d["evidence_level"], "E2（合成）")


    def test_cloud_domain_with_and_without_gate(self):
        d = cloud_domain(None)
        self.assertIsNone(d["rule_count"])
        self.assertIsNone(d["metrics"]["gate_ok"])
        gate = {"ok": True, "case_count": 12, "passed": 12,
                "rule_count": 7, "fingerprint": "fp"}
        d = cloud_domain(gate)
        self.assertTrue(d["metrics"]["gate_ok"])
        self.assertEqual(d["rule_count"], 7)
        self.assertEqual(d["metrics"]["gate_cases"], 12)
        self.assertEqual(d["evidence_level"], "E2（合成）")


    def test_web_domain_with_and_without_gate(self):
        d = web_domain(None)
        self.assertIsNone(d["rule_count"])
        self.assertIsNone(d["metrics"]["gate_ok"])
        gate = {"ok": True, "case_count": 14, "passed": 14,
                "rule_count": 6, "fingerprint": "fp"}
        d = web_domain(gate)
        self.assertTrue(d["metrics"]["gate_ok"])
        self.assertEqual(d["rule_count"], 6)
        self.assertEqual(d["metrics"]["gate_cases"], 14)
        self.assertEqual(d["evidence_level"], "E2（合成）")


    def test_host_domain_with_and_without_gate(self):
        d = host_domain(None)
        self.assertIsNone(d["rule_count"])
        self.assertIsNone(d["metrics"]["gate_ok"])
        gate = {"ok": True, "case_count": 12, "passed": 12,
                "rule_count": 5, "fingerprint": "fp"}
        d = host_domain(gate)
        self.assertTrue(d["metrics"]["gate_ok"])
        self.assertEqual(d["rule_count"], 5)
        self.assertEqual(d["metrics"]["gate_cases"], 12)
        self.assertEqual(d["evidence_level"], "E2（合成）")


    def test_falco_domain_with_and_without_gate(self):
        d = falco_domain(None)
        self.assertIsNone(d["rule_count"])
        self.assertIsNone(d["metrics"]["gate_ok"])
        gate = {"ok": True, "case_count": 9, "passed": 9,
                "rule_count": 7, "fingerprint": "fp"}
        d = falco_domain(gate)
        self.assertTrue(d["metrics"]["gate_ok"])
        self.assertEqual(d["rule_count"], 7)
        self.assertEqual(d["metrics"]["gate_cases"], 9)
        self.assertEqual(d["evidence_level"], "E2（合成）")

    def test_identity_domain_with_and_without_gate(self):
        d = identity_domain(None)
        self.assertIsNone(d["rule_count"])
        self.assertIsNone(d["metrics"]["gate_ok"])
        gate = {"ok": True, "case_count": 13, "passed": 13,
                "rule_count": 6, "fingerprint": "fp"}
        d = identity_domain(gate)
        self.assertTrue(d["metrics"]["gate_ok"])
        self.assertEqual(d["rule_count"], 6)
        self.assertEqual(d["metrics"]["gate_cases"], 13)
        self.assertEqual(d["evidence_level"], "E2（合成）")


    def test_deps_domain_with_and_without_gate(self):
        d = deps_domain(None)
        self.assertIsNone(d["rule_count"])
        self.assertIsNone(d["metrics"]["gate_ok"])
        self.assertIsNone(d["metrics"]["advisory_gate_ok"])
        gate = {"ok": True, "case_count": 12, "passed": 12,
                "rule_count": 4, "fingerprint": "fp"}
        advisory = {"ok": True, "case_count": 13, "passed": 13}
        d = deps_domain(gate, advisory)
        self.assertTrue(d["metrics"]["gate_ok"])
        self.assertEqual(d["rule_count"], 4)
        self.assertEqual(d["metrics"]["gate_cases"], 12)
        self.assertTrue(d["metrics"]["advisory_gate_ok"])
        self.assertEqual(d["metrics"]["advisory_gate_cases"], 13)
        self.assertEqual(d["metrics"]["advisory_gate_passed"], 13)
        self.assertEqual(d["evidence_level"], "E2（合成）")
        self.assertIn("bench/advisory_gate.py", d["sources"])


class ReportTest(unittest.TestCase):
    def test_render_md_escapes_nothing_and_lists_domains(self):
        report = evaluate(with_gates=False)
        md = render_md(report)
        self.assertIn("Web/日志", md)
        self.assertIn("读表提示", md)
        self.assertIn("docs/能力覆盖矩阵.md", md)

    def test_evaluate_no_gates_skips_gate_results(self):
        report = evaluate(with_gates=False)
        self.assertIsNone(report["gates"]["detect_rules"])
        self.assertIsNone(report["gates"]["codescan_rules"])
        self.assertIsNone(report["gates"]["inventory_rules"])
        self.assertIsNone(report["gates"]["flow_rules"])
        self.assertIsNone(report["gates"]["cloud_rules"])
        self.assertIsNone(report["gates"]["web_rules"])
        self.assertIsNone(report["gates"]["host_rules"])
        self.assertIsNone(report["gates"]["falco_rules"])
        self.assertIsNone(report["gates"]["identity_rules"])
        self.assertIsNone(report["gates"]["deps_rules"])
        self.assertIsNone(report["gates"]["advisory_matches"])
        self.assertNotIn("OT/医疗设备（被动快照）",
                         [d["domain"] for d in report["domains"]])
        self.assertNotIn("网络（流快照规则）",
                         [d["domain"] for d in report["domains"]])
        self.assertNotIn("云/容器/K8s（配置快照规则）",
                         [d["domain"] for d in report["domains"]])
        self.assertNotIn("Web（访问日志快照规则）",
                         [d["domain"] for d in report["domains"]])
        self.assertNotIn("主机/端点（主机快照规则）",
                         [d["domain"] for d in report["domains"]])
        self.assertNotIn("身份/账号（身份快照规则）",
                         [d["domain"] for d in report["domains"]])
        self.assertNotIn("代码/供应链（依赖清单规则）",
                         [d["domain"] for d in report["domains"]])
        self.assertGreaterEqual(len(report["domains"]), 4)

    def test_evaluate_with_gates_includes_inventory(self):
        report = evaluate(with_gates=True)
        gate = report["gates"]["inventory_rules"]
        self.assertTrue(gate["ok"])
        self.assertEqual(gate["passed"], gate["case_count"])
        domains = [d["domain"] for d in report["domains"]]
        self.assertIn("OT/医疗设备（被动快照）", domains)
        md = render_md(report)
        self.assertIn("被动快照规则门禁", md)
        self.assertIn(gate["fingerprint"], md)
        flow = report["gates"]["flow_rules"]
        self.assertTrue(flow["ok"])
        self.assertEqual(flow["passed"], flow["case_count"])
        self.assertIn("网络（流快照规则）", domains)
        self.assertIn("网络流规则门禁", md)
        self.assertIn(flow["fingerprint"], md)
        cloud = report["gates"]["cloud_rules"]
        self.assertTrue(cloud["ok"])
        self.assertEqual(cloud["passed"], cloud["case_count"])
        self.assertIn("云/容器/K8s（配置快照规则）", domains)
        self.assertIn("云配置规则门禁", md)
        self.assertIn(cloud["fingerprint"], md)
        web = report["gates"]["web_rules"]
        self.assertTrue(web["ok"])
        self.assertEqual(web["passed"], web["case_count"])
        self.assertIn("Web（访问日志快照规则）", domains)
        self.assertIn("Web 访问日志规则门禁", md)
        self.assertIn(web["fingerprint"], md)
        host = report["gates"]["host_rules"]
        self.assertTrue(host["ok"])
        self.assertEqual(host["passed"], host["case_count"])
        self.assertIn("主机/端点（主机快照规则）", domains)
        self.assertIn("主机快照规则门禁", md)
        self.assertIn(host["fingerprint"], md)
        falco = report["gates"]["falco_rules"]
        self.assertTrue(falco["ok"])
        self.assertEqual(falco["passed"], falco["case_count"])
        self.assertIn("主机/端点（Falco 运行时告警归类）", domains)
        self.assertIn("Falco 运行时告警归类门禁", md)
        self.assertIn(falco["fingerprint"], md)
        identity = report["gates"]["identity_rules"]
        self.assertTrue(identity["ok"])
        self.assertEqual(identity["passed"], identity["case_count"])
        self.assertIn("身份/账号（身份快照规则）", domains)
        self.assertIn("身份快照规则门禁", md)
        self.assertIn(identity["fingerprint"], md)
        deps = report["gates"]["deps_rules"]
        self.assertTrue(deps["ok"])
        self.assertEqual(deps["passed"], deps["case_count"])
        self.assertIn("代码/供应链（依赖清单规则）", domains)
        self.assertIn("依赖清单规则门禁", md)
        self.assertIn(deps["fingerprint"], md)
        advisory = report["gates"]["advisory_matches"]
        self.assertTrue(advisory["ok"])
        self.assertEqual(advisory["passed"], advisory["case_count"])
        self.assertEqual(advisory["case_count"], 25)
        self.assertIn("离线通告匹配门禁", md)
        self.assertIn("25/25", md)

    def test_cli_writes_files_without_gates(self):
        with tempfile.TemporaryDirectory() as tmp:
            md = Path(tmp) / "cov.md"
            js = Path(tmp) / "cov.json"
            rc = main(["--no-gates", "--out-md", str(md), "--out-json", str(js)])
            self.assertEqual(rc, 0)
            data = json.loads(js.read_text(encoding="utf-8"))
            self.assertIn("domains", data)
            self.assertIn("覆盖评测台", md.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
