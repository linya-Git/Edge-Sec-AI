"""跨域统一报告：汇总、渲染、转义与合规合并单测。"""
from __future__ import annotations

import json
import unittest

from engine.reporting.unified import (
    build_unified_report,
    render_unified_html,
    render_unified_markdown,
)


def _log_report() -> dict:
    return {
        "report_schema_version": "1.0",
        "summary": {
            "total": 2,
            "detector": {"rule_count": 21, "rules_fingerprint": "fp-log"},
        },
        "compliance": {
            "standard": "S", "note": "N",
            "controls": {"8.1.4.1 身份鉴别": {"count": 1, "categories": ["暴力破解"]}},
            "unmapped_categories": [],
        },
        "events": [
            {
                "alert": {"source": "auth", "severity": "high"},
                "asset": {"name": "auth", "identifiers": ["10.0.0.1"]},
                "verdict": {"verdict": "attack", "category": "暴力破解",
                            "reason": "规则命中：多次失败认证"},
                "finding": {"finding_id": "finding-1", "severity": "medium",
                            "category": "暴力破解",
                            "verification_status": "UNCONFIRMED"},
                "evidence": [{"summary": "来源=auth"}],
            },
            {
                "alert": {"source": "auth", "severity": "low"},
                "asset": {"name": "auth", "identifiers": []},
                "verdict": {"verdict": "benign", "category": "",
                            "reason": "正常登录"},
                "finding": None,
                "evidence": [],
            },
        ],
    }


def _inventory_report(findings=None) -> dict:
    return {
        "schema_version": "1.0",
        "detector": {"rule_count": 12, "rules_fingerprint": "fp-inv"},
        "summary": {"devices": 1, "findings": 1},
        "compliance": {
            "standard": "S",
            "note": "N",
            "controls": {"8.1.4.4 入侵防范": {"count": 1, "categories": ["不安全管理服务"]}},
            "unmapped_categories": [],
        },
        "devices": [{
            "observation": {"ip": "192.0.2.20", "device_class": "输液泵"},
            "findings": findings if findings is not None else [{
                "finding_id": "if-1", "rule_id": "telnet_exposed",
                "category": "不安全管理服务", "severity": "high",
                "reason": "Telnet 管理端口暴露", "evidence": "端口 23",
                "ip": "192.0.2.20", "device_class": "输液泵",
                "verification_status": "UNCONFIRMED",
            }],
        }],
    }


def _flow_report(findings=None) -> dict:
    return {
        "schema_version": "1.0",
        "detector": {"rule_count": 9, "rules_fingerprint": "fp-flow"},
        "summary": {"flows": 2, "findings": 1},
        "compliance": {
            "standard": "S", "note": "N",
            "controls": {"8.1.4.4 入侵防范": {"count": 1, "categories": ["明文管理服务"]}},
            "unmapped_categories": [],
        },
        "findings": findings if findings is not None else [{
            "finding_id": "ff-1", "flow_id": "flow-1",
            "rule_id": "telnet_flow", "category": "明文管理服务",
            "severity": "high", "reason": "Telnet 明文管理流量",
            "evidence": "目的端口 23", "src_ip": "192.0.2.30",
            "dst_ip": "192.0.2.11", "dst_port": 23,
            "verification_status": "UNCONFIRMED",
        }],
    }


def _cloud_report(findings=None) -> dict:
    return {
        "schema_version": "1.0",
        "detector": {"rule_count": 7, "rules_fingerprint": "fp-cloud"},
        "summary": {"resources": 3, "findings": 1},
        "compliance": {
            "standard": "S", "note": "N",
            "controls": {"8.1.4.4 入侵防范": {"count": 1, "categories": ["管理端口暴露"]}},
            "unmapped_categories": [],
        },
        "findings": findings if findings is not None else [{
            "finding_id": "cf-1", "resource_key": "res-1",
            "rule_id": "open_admin_port", "category": "管理端口暴露",
            "severity": "high", "reason": "管理端口对外开放",
            "evidence": "端口 22", "provider": "generic",
            "account_id": "acct-demo", "resource_id": "vm-1",
            "resource_type": "instance", "verification_status": "UNCONFIRMED",
        }],
    }


def _web_report(findings=None) -> dict:
    return {
        "schema_version": "1.0",
        "detector": {"rule_count": 6, "rules_fingerprint": "fp-web"},
        "summary": {"records": 3, "findings": 1},
        "compliance": {
            "standard": "S", "note": "N",
            "controls": {"8.1.4.4 入侵防范": {"count": 1, "categories": ["Web 注入特征"]}},
            "unmapped_categories": [],
        },
        "findings": findings if findings is not None else [{
            "finding_id": "wf-1", "access_id": "web-1",
            "rule_id": "web_sqli_path", "category": "Web 注入特征",
            "severity": "high", "reason": "请求路径命中 SQL 注入特征",
            "evidence": "路径 /login 命中特征  or 1=1", "src_ip": "192.0.2.50",
            "method": "GET", "host": "portal.example",
            "path": "/login?id=1%20OR%201=1", "status": 200,
            "verification_status": "UNCONFIRMED",
        }],
    }


def _host_report(findings=None) -> dict:
    return {
        "schema_version": "1.0",
        "detector": {"rule_count": 5, "rules_fingerprint": "fp-host"},
        "summary": {"hosts": 2, "findings": 1},
        "compliance": {
            "standard": "S", "note": "N",
            "controls": {"8.1.4.1 身份鉴别": {"count": 1, "categories": ["明文管理端口"]}},
            "unmapped_categories": [],
        },
        "findings": findings if findings is not None else [{
            "finding_id": "hf-1", "host_key": "host-1",
            "rule_id": "plaintext_admin_port", "category": "明文管理端口",
            "severity": "high", "reason": "主机在非回环地址监听明文管理端口",
            "evidence": "暴露监听 23/tcp@0.0.0.0",
            "hostname": "ward-pc-01.example", "os": "linux",
            "verification_status": "UNCONFIRMED",
        }],
    }


def _identity_report(findings=None) -> dict:
    return {
        "schema_version": "1.0",
        "detector": {"rule_count": 6, "rules_fingerprint": "fp-identity"},
        "summary": {"identity_domains": 2, "users": 6, "findings": 1},
        "compliance": {
            "standard": "S", "note": "N",
            "controls": {"8.1.4.1 身份鉴别": {"count": 1, "categories": ["弱口令策略"]}},
            "unmapped_categories": [],
        },
        "findings": findings if findings is not None else [{
            "finding_id": "idf-1", "identity_key": "idn-1",
            "rule_id": "weak_password_policy", "category": "弱口令策略",
            "severity": "high", "reason": "身份域口令最小长度低于安全基线",
            "evidence": "最小口令长度 6，低于 8",
            "domain": "hospital.example", "idp": "ldap",
            "verification_status": "UNCONFIRMED",
        }],
    }


def _deps_report(findings=None) -> dict:
    return {
        "schema_version": "1.0",
        "detector": {"rule_count": 4, "rules_fingerprint": "fp-deps"},
        "summary": {"manifests": 2, "dependencies": 6, "findings": 1},
        "compliance": {
            "standard": "S", "note": "N",
            "controls": {"8.1.4.4 入侵防范": {"count": 1, "categories": ["依赖版本通配"]}},
            "unmapped_categories": [],
        },
        "findings": findings if findings is not None else [{
            "finding_id": "df-1", "ecosystem": "npm", "name": "lodash",
            "rule_id": "wildcard_dependency", "category": "依赖版本通配",
            "severity": "high", "reason": "依赖版本声明为通配或空值，无法复现构建",
            "evidence": "lodash 版本声明 *（package.json）",
            "source": "package.json",
            "verification_status": "UNCONFIRMED",
        }],
    }


def _code_report(findings=None) -> dict:
    return {
        "schema_version": "1.0",
        "detector": {"rule_count": 19, "rules_fingerprint": "fp-code"},
        "summary": {"files": 4, "findings": 1},
        "compliance": {
            "standard": "S", "note": "N",
            "controls": {"8.1.4.4 入侵防范": {"count": 1, "categories": ["命令注入"]}},
            "unmapped_categories": [],
        },
        "findings": findings if findings is not None else [{
            "finding_id": "cs-1", "rule_id": "py-command-injection",
            "category": "命令注入", "severity": "high",
            "reason": "使用外部输入执行系统命令",
            "evidence": "py-command-injection · command_injection.py:9 · 判定 degraded",
            "target": "command_injection.py:9",
            "verification_status": "UNCONFIRMED",
        }],
    }


class UnifiedBuildTest(unittest.TestCase):
    def test_build_merges_domains_in_fixed_order(self):
        report = build_unified_report({
            "web": _web_report(), "cloud": _cloud_report(),
            "flow": _flow_report(), "inventory": _inventory_report(),
        }, generated_at="2026-12-20T08:00:00+0000")
        self.assertEqual([d["domain"] for d in report["domains"]],
                         ["inventory", "flow", "cloud", "web"])
        self.assertEqual(report["summary"]["domains"], 4)
        self.assertEqual(report["summary"]["findings"], 4)
        self.assertEqual(report["summary"]["by_severity"], {"high": 4})
        self.assertEqual(
            report["summary"]["by_domain"],
            {"inventory": 1, "flow": 1, "cloud": 1, "web": 1})
        self.assertEqual(
            [d["items"] for d in report["domains"]], [1, 2, 3, 3])
        self.assertEqual(report["generated_at"], "2026-12-20T08:00:00+0000")
        json.dumps(report, ensure_ascii=False)

    def test_targets_use_domain_specific_labels(self):
        report = build_unified_report({
            "inventory": _inventory_report(),
            "flow": _flow_report(),
            "cloud": _cloud_report(),
            "web": _web_report(),
        })
        targets = {
            entry["domain"]: entry["rows"][0]["target"]
            for entry in report["domains"]
        }
        self.assertEqual(targets["inventory"], "192.0.2.20（输液泵）")
        self.assertEqual(targets["flow"], "192.0.2.30 → 192.0.2.11:23")
        self.assertEqual(targets["cloud"],
                         "generic/acct-demo/vm-1（instance）")
        self.assertEqual(targets["web"],
                         "192.0.2.50 → GET portal.example/login?id=1%20OR%201=1")

    def test_aggregate_web_row_uses_source_label(self):
        web = _web_report(findings=[{
            "finding_id": "wf-2", "access_id": "",
            "rule_id": "web_scan_404_aggregate", "category": "异常访问聚合",
            "severity": "high", "reason": "扫描", "evidence": "10 个路径",
            "src_ip": "192.0.2.60", "method": "", "host": "",
            "path": "/p-0", "verification_status": "UNCONFIRMED",
        }])
        report = build_unified_report({"web": web})
        self.assertEqual(report["domains"][0]["rows"][0]["target"],
                         "源 192.0.2.60（聚合）")

    def test_compliance_merges_counts_across_domains(self):
        report = build_unified_report({
            "flow": _flow_report(), "cloud": _cloud_report(),
            "web": _web_report(),
        })
        entry = report["compliance"]["controls"]["8.1.4.4 入侵防范"]
        self.assertEqual(entry["count"], 3)
        self.assertEqual(entry["categories"],
                         ["Web 注入特征", "明文管理服务", "管理端口暴露"])
        self.assertIn("非合规结论", report["compliance"]["standard"])

    def test_empty_domains_summary(self):
        report = build_unified_report({})
        self.assertEqual(report["domains"], [])
        self.assertEqual(report["summary"]["findings"], 0)
        self.assertEqual(report["compliance"]["controls"], {})

    def test_logs_domain_maps_events_with_finding(self):
        report = build_unified_report({"logs": _log_report()})
        self.assertEqual([d["domain"] for d in report["domains"]], ["logs"])
        entry = report["domains"][0]
        self.assertEqual(entry["label"], "主机/端点（日志研判）")
        self.assertEqual(entry["items"], 2)
        self.assertEqual(entry["findings"], 1)
        self.assertEqual(entry["rules_fingerprint"], "fp-log")
        row = entry["rows"][0]
        self.assertEqual(row["target"], "10.0.0.1")
        self.assertEqual(row["finding_id"], "finding-1")
        self.assertEqual(row["severity"], "medium")
        self.assertEqual(row["verification_status"], "UNCONFIRMED")
        merged = report["compliance"]["controls"]["8.1.4.1 身份鉴别"]
        self.assertEqual(merged["count"], 1)

    def test_host_domain_maps_rows_and_items(self):
        report = build_unified_report({
            "host": _host_report(), "logs": _log_report(),
        })
        self.assertEqual([d["domain"] for d in report["domains"]],
                         ["logs", "host"])
        entry = report["domains"][1]
        self.assertEqual(entry["label"], "主机快照检测")
        self.assertEqual(entry["items"], 2)
        self.assertEqual(entry["findings"], 1)
        self.assertEqual(entry["rules_fingerprint"], "fp-host")
        row = entry["rows"][0]
        self.assertEqual(row["target"], "ward-pc-01.example（linux）")
        self.assertEqual(row["finding_id"], "hf-1")
        self.assertEqual(row["verification_status"], "UNCONFIRMED")
        merged = report["compliance"]["controls"]["8.1.4.1 身份鉴别"]
        self.assertEqual(merged["count"], 2)

    def test_identity_domain_maps_rows_and_items(self):
        report = build_unified_report({
            "identity": _identity_report(), "host": _host_report(),
            "logs": _log_report(),
        })
        self.assertEqual([d["domain"] for d in report["domains"]],
                         ["logs", "host", "identity"])
        entry = report["domains"][2]
        self.assertEqual(entry["label"], "身份/账号快照检测")
        self.assertEqual(entry["items"], 2)
        self.assertEqual(entry["findings"], 1)
        self.assertEqual(entry["rules_fingerprint"], "fp-identity")
        row = entry["rows"][0]
        self.assertEqual(row["target"], "hospital.example（ldap）")
        self.assertEqual(row["finding_id"], "idf-1")
        self.assertEqual(row["verification_status"], "UNCONFIRMED")
        merged = report["compliance"]["controls"]["8.1.4.1 身份鉴别"]
        self.assertEqual(merged["count"], 3)

    def test_code_domain_maps_rows_and_items(self):
        report = build_unified_report({
            "code": _code_report(), "web": _web_report(),
        })
        self.assertEqual([d["domain"] for d in report["domains"]],
                         ["web", "code"])
        entry = report["domains"][1]
        self.assertEqual(entry["label"], "代码/供应链（SAST）")
        self.assertEqual(entry["items"], 4)
        self.assertEqual(entry["findings"], 1)
        self.assertEqual(entry["rules_fingerprint"], "fp-code")
        row = entry["rows"][0]
        self.assertEqual(row["target"], "command_injection.py:9")
        self.assertEqual(row["finding_id"], "cs-1")
        self.assertEqual(row["verification_status"], "UNCONFIRMED")
        merged = report["compliance"]["controls"]["8.1.4.4 入侵防范"]
        self.assertEqual(merged["count"], 2)

    def test_deps_domain_maps_rows_and_items(self):
        report = build_unified_report({
            "deps": _deps_report(), "code": _code_report(),
        })
        self.assertEqual([d["domain"] for d in report["domains"]],
                         ["code", "deps"])
        entry = report["domains"][1]
        self.assertEqual(entry["label"], "依赖清单检测")
        self.assertEqual(entry["items"], 2)
        self.assertEqual(entry["findings"], 1)
        self.assertEqual(entry["rules_fingerprint"], "fp-deps")
        row = entry["rows"][0]
        self.assertEqual(row["target"], "npm/lodash")
        self.assertEqual(row["finding_id"], "df-1")
        self.assertEqual(row["verification_status"], "UNCONFIRMED")
        merged = report["compliance"]["controls"]["8.1.4.4 入侵防范"]
        self.assertEqual(merged["count"], 2)

    def test_deps_domain_includes_advisory_matches(self):
        deps = _deps_report()
        deps["advisory_matches"] = [{
            "finding_id": "af-1", "ecosystem": "pypi", "name": "requests",
            "version": "2.31.0", "advisory_id": "ADV-1",
            "rule_id": "advisory_match", "category": "已知漏洞通告命中",
            "severity": "high", "reason": "离线通告快照的受影响区间包含当前精确锁定版本",
            "evidence": "ADV-1 命中 pypi/requests 2.31.0（requirements.txt:1）",
            "source": "requirements.txt",
            "verification_status": "UNCONFIRMED",
        }]
        report = build_unified_report({"deps": deps})
        entry = report["domains"][0]
        self.assertEqual(entry["findings"], 2)
        self.assertEqual(entry["by_severity"], {"high": 2})
        self.assertEqual(entry["rows"][1]["target"], "pypi/requests 2.31.0")
        self.assertEqual(entry["rows"][1]["category"], "已知漏洞通告命中")

    def test_unknown_domain_is_ignored(self):
        report = build_unified_report({"unknown": _web_report()})
        self.assertEqual(report["domains"], [])


class UnifiedRenderTest(unittest.TestCase):
    def _report(self) -> dict:
        return build_unified_report({
            "inventory": _inventory_report(),
            "web": _web_report(),
        }, generated_at="2026-12-20T08:00:00+0000")

    def test_html_shows_summary_sections_and_compliance(self):
        page = render_unified_html(self._report())
        self.assertIn("Sec-AI 跨域统一检测报告", page)
        self.assertIn("被动设备发现（OT/医疗设备）", page)
        self.assertIn("Web 访问日志检测", page)
        self.assertIn("192.0.2.20（输液泵）", page)
        self.assertIn("Telnet 管理端口暴露", page)
        self.assertIn("UNCONFIRMED", page)
        self.assertIn("8.1.4.4 入侵防范", page)
        self.assertIn("非合规结论", page)
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)

    def test_html_escapes_dynamic_text(self):
        web = _web_report(findings=[{
            "finding_id": "wf-1", "access_id": "web-1",
            "rule_id": "web_sqli_path", "category": "<b>类别</b>",
            "severity": "high", "reason": "<script>alert(1)</script>",
            "evidence": "<i>e</i>|x", "src_ip": "192.0.2.50",
            "method": "GET", "host": "h.example", "path": "/x",
            "verification_status": "UNCONFIRMED",
        }])
        page = render_unified_html(build_unified_report({"web": web}))
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertNotIn("<b>类别</b>", page)
        self.assertNotIn("<i>e</i>", page)

    def test_html_is_summary_first_and_collapses_details(self):
        page = render_unified_html(self._report())
        self.assertIn("先看这里", page)
        self.assertIn('<details class="domain">', page)
        self.assertIn('<details class="compliance">', page)
        self.assertIn("点击展开", page)

    def test_html_uses_severity_pills(self):
        page = render_unified_html(self._report())
        self.assertIn('class="pill pill-high"', page)

    def test_empty_html_renders(self):
        page = render_unified_html(build_unified_report({}))
        self.assertIn("未提供任何域", page)
        self.assertIn("无映射", page)

    def test_markdown_shows_sections_and_escapes(self):
        web = _web_report(findings=[{
            "finding_id": "wf-1", "access_id": "web-1",
            "rule_id": "web_sqli_path", "category": "Web 注入特征",
            "severity": "high", "reason": "<b>x</b>|y",
            "evidence": "<i>r</i>|z", "src_ip": "192.0.2.50",
            "method": "GET", "host": "h.example", "path": "/x",
            "verification_status": "UNCONFIRMED",
        }])
        page = render_unified_markdown(build_unified_report({"web": web}))
        self.assertIn("# Sec-AI 跨域统一检测报告", page)
        self.assertIn("### Web 访问日志检测", page)
        self.assertIn("| 域 | 条目 | 发现 | 级别分布 | 规则数 | 规则指纹 |", page)
        self.assertIn("## 合规参考映射", page)
        self.assertIn("- 8.1.4.4 入侵防范：1 条（Web 注入特征）", page)
        self.assertNotIn("<b>x</b>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;\\|y", page)

    def test_review_section_renders_and_escapes(self):
        report = build_unified_report({"deps": _deps_report()})
        report["review"] = {
            "schema_version": "1.0",
            "note": "评审记录只登记人工决定",
            "summary": {
                "records": 2, "mapping_reviews": 1, "finding_reviews": 1,
                "by_decision": {"approved": 1, "confirmed": 1},
            },
            "mapping_reviews": [],
            "finding_reviews": [],
            "review_coverage": {
                "findings_total": 1, "reviewed": 1, "unreviewed": 0,
                "finding_decisions": {"confirmed": 1},
                "unknown_finding_ids": ["<script>x</script>"],
                "compliance_controls": {
                    "total": 1, "approved": ["8.1.4.4"], "unapproved": [],
                },
            },
        }
        page = render_unified_html(report)
        self.assertIn("人工评审覆盖", page)
        self.assertIn("发现评审覆盖：1/1", page)
        self.assertNotIn("<script>x</script>", page)
        self.assertIn("&lt;script&gt;x&lt;/script&gt;", page)
        md = render_unified_markdown(report)
        self.assertIn("## 人工评审覆盖", md)
        self.assertIn("- 发现评审覆盖：1/1", md)
        self.assertIn("合规控制项已批准：1/1", md)

    def test_empty_markdown_renders(self):
        page = render_unified_markdown(build_unified_report({}))
        self.assertIn("未提供任何域", page)
        self.assertIn("无映射", page)


if __name__ == "__main__":
    unittest.main()
