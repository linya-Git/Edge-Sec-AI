"""报告渲染单测：汇总计数、安全措辞、表格转义、JSON 结构。"""
from __future__ import annotations

import json
import unittest

from codescan.report import (
    FileReport,
    _cell,
    build_json,
    build_sarif,
    render_html,
    render_markdown,
    summarize,
)
from codescan.verify_advice import verification_for


def finding(index=1, status="confirmed", **extra):
    base = {
        "index": index,
        "vuln_type": "SQL注入",
        "line": 6,
        "severity": "ERROR",
        "rule_id": "py-sql-injection",
        "status": status,
        "note": "小模型判定为真",
        "message": "字符串拼接 SQL",
        "snippet": "6 | cur.execute(sql)",
        "template": "cur.execute(sql, params)",
        "template_note": "精确匹配 · 相似度 1.00",
    }
    base.update(extra)
    return base


class ReportTest(unittest.TestCase):
    def test_summarize_counts_all_statuses(self):
        results = [
            FileReport(
                "a.py",
                10,
                {"total": 3, "confirmed": 1, "dropped": 1, "degraded": 0, "suppressed": 1},
                [finding()],
            ),
            FileReport(
                "b.py",
                20,
                {"total": 3, "confirmed": 0, "dropped": 0, "degraded": 1, "unjudged": 2},
                [],
            ),
            FileReport("c.py", 0, {}, [], error="非 UTF-8"),
        ]

        summary = summarize(results)

        self.assertEqual(summary["files"], 3)
        self.assertEqual(summary["candidates"], 6)
        self.assertEqual(summary["confirmed"], 1)
        self.assertEqual(summary["degraded"], 1)
        # dropped（无法判定）不能再算进 false_positive（误报/排除）。
        self.assertEqual(summary["false_positive"], 0)
        self.assertEqual(summary["dropped"], 1)
        self.assertEqual(summary["suppressed"], 1)
        self.assertEqual(summary["unjudged"], 2)
        self.assertEqual(summary["errors"], 1)
        self.assertEqual(summary["files_with_findings"], 1)

    def test_markdown_has_disclaimer_and_detail(self):
        text = render_markdown(
            root="/src/demo",
            results=[FileReport("pkg/a.py", 10, {"total": 1, "confirmed": 1}, [finding()])],
            meta={"rules": 15, "rules_sha256": "abcdef0123456789", "model": "qwen2.5-coder:1.5b"},
            skipped={"too_large": 2, "symlink": 1, "unreadable": 0},
            generated_at="2026-11-30 12:00:00",
        )

        self.assertIn("# Sec-AI 目录扫描报告", text)
        self.assertIn("仅供参考，需人工复核。", text)
        self.assertIn("过大 2 / 符号链接 1 / 不可读 0", text)
        self.assertIn("abcdef0123456789", text)
        self.assertIn("第 6 行（已确认）", text)
        self.assertIn("参考修复模板（精确匹配", text)
        self.assertIn("    6 | cur.execute(sql)", text)
        self.assertIn("`pkg/a.py`", text)

    def test_markdown_renders_verification_advice(self):
        advice = verification_for("SQL注入")
        text = render_markdown(
            root="/src/demo",
            results=[
                FileReport(
                    "a.py", 10, {"total": 1, "confirmed": 1}, [finding(verification=advice)]
                )
            ],
            generated_at="2026-11-30 12:00:00",
        )

        self.assertIn("授权验证建议（仅限书面授权的资产与窗口，不自动攻击）", text)
        self.assertIn("仅限书面授权的资产", text)
        self.assertIn("人工验证步骤：", text)
        self.assertIn("1. ", text)
        self.assertIn("无害探针示例：", text)
        self.assertIn("| 输入 | 预期 |", text)
        self.assertIn("1' AND '1'='2", text)
        self.assertIn("不内置自动化攻击", text)

    def test_markdown_escapes_probe_table(self):
        advice = verification_for("命令注入")
        text = render_markdown(
            root="/src/demo",
            results=[
                FileReport(
                    "a.py", 10, {"total": 1, "confirmed": 1}, [finding(verification=advice)]
                )
            ],
        )

        # 管道探针必须转义竖线，否则表格会被拆成多列。
        self.assertIn("| `\\| echo secai-probe-7f3a` |", text)
        self.assertIn("| `; echo secai-probe-7f3a` |", text)

    def test_cell_escapes_markdown(self):
        self.assertEqual(_cell("a|b"), "a\\|b")
        self.assertEqual(_cell("a|b", code=True), "a\\|b")
        self.assertEqual(_cell("`x`", code=True), "'x'")
        self.assertEqual(_cell("<script>"), "&lt;script&gt;")
        self.assertEqual(_cell("[x](y)"), "\\[x\\](y)")
        self.assertEqual(_cell("a\nb"), "a b")

    def test_html_renders_verification_advice(self):
        advice = verification_for("命令注入")
        text = render_html(
            root="/src/demo",
            results=[
                FileReport(
                    "a.py", 10, {"total": 1, "confirmed": 1}, [finding(verification=advice)]
                )
            ],
        )

        self.assertIn('class="verify"', text)
        self.assertIn("授权验证建议", text)
        self.assertIn("人工验证步骤", text)
        self.assertIn("secai-probe-7f3a", text)
        self.assertIn("<table>", text)
        self.assertIn("<ol>", text)

    def test_credential_verification_is_redacted(self):
        advice = verification_for("硬编码凭证")
        advice["steps"] = ['核对 "hunter2" 是否仍在用']
        advice["probes"] = [{"probe": '检索 "hunter2"', "expect": '出现 "hunter2"'}]
        text = render_markdown(
            root="/src/demo",
            results=[
                FileReport(
                    "a.py",
                    10,
                    {"total": 1, "confirmed": 1},
                    [finding(vuln_type="硬编码凭证", verification=advice)],
                )
            ],
        )

        self.assertNotIn("hunter2", text)
        self.assertIn('"***"', text)

    def test_markdown_uses_safe_wording_when_clean(self):
        text = render_markdown(
            root="/src/demo",
            results=[FileReport("a.py", 4, {"total": 0})],
            generated_at="2026-11-30 12:00:00",
        )

        self.assertIn("未发现已知风险", text)
        self.assertNotIn("代码安全。", text)

    def test_markdown_escapes_table_cells_and_code_blocks(self):
        text = render_markdown(
            root="/src/|demo`x",
            results=[
                FileReport(
                    "a|b.py",
                    10,
                    {"total": 1, "confirmed": 1},
                    [
                        finding(
                            message="<script>alert(1)</script>\n第二行",
                            snippet="6 | run('<script>x</script>')",
                        )
                    ],
                )
            ],
        )

        self.assertIn("/src/\\|demo'x", text)
        self.assertIn("a\\|b.py", text)
        # 行内文本转义尖括号；代码上下文缩进成代码块，标签不会出现在行首。
        self.assertIn("说明：&lt;script&gt;alert(1)&lt;/script&gt; 第二行", text)
        self.assertIn("    6 | run('<script>x</script>')", text)
        self.assertNotIn("\n<script>", text)

    def test_markdown_renders_degraded_and_errors(self):
        text = render_markdown(
            root="/src",
            results=[
                FileReport("bad.py", 0, {}, [], error="非 UTF-8 编码"),
                FileReport("slow.py", 1, {"degraded": 1}, [finding(status="degraded")]),
            ],
        )

        self.assertIn("执行错误：非 UTF-8 编码", text)
        self.assertIn("模型不可用", text)
        self.assertIn("执行错误 1", text)

    def test_truncated_notice(self):
        text = render_markdown(root="/src", results=[], truncated=True)
        self.assertIn("达到文件数或总大小上限", text)

    def test_excluded_only_file_still_uses_safe_wording(self):
        text = render_markdown(
            root="/src",
            results=[
                FileReport(
                    "a.py",
                    10,
                    {"total": 1, "dropped": 0, "suppressed": 1},
                    [finding(status="false_positive")],
                )
            ],
        )

        self.assertIn("未发现已知风险", text)
        self.assertIn("另有 1 条候选被排除、无法判定或未研判", text)
        self.assertNotIn("第 6 行（已排除）", text)
        self.assertNotIn("已降级", text)

    def test_degraded_is_labelled_separately(self):
        text = render_markdown(
            root="/src",
            results=[
                FileReport("a.py", 1, {"degraded": 1}, [finding(status="degraded")])
            ],
        )

        self.assertIn("第 6 行（已降级）", text)
        self.assertNotIn("已确认", text)

    def test_credential_values_are_redacted(self):
        secret = finding(
            vuln_type="硬编码凭证",
            snippet='4 | PASSWORD = "hunter2"\n5 | token = \'abc123\'',
            advice='把 "hunter2" 改成环境变量',
        )

        text = render_markdown(root="/src", results=[FileReport("a.py", 1, {}, [secret])])
        payload = build_json(root="/src", results=[FileReport("a.py", 1, {}, [secret])])

        self.assertNotIn("hunter2", text)
        self.assertNotIn("abc123", text)
        self.assertIn('PASSWORD = "***"', text)
        self.assertNotIn("hunter2", str(payload))

    def test_non_credential_findings_also_mask_adjacent_secrets(self):
        leaky = finding(
            vuln_type="SQL注入",
            snippet='4 | password = "hunter2"\n5 | cur.execute(sql)',
            message='拼接 SQL，附近有 password="hunter2"',
        )

        text = render_markdown(root="/src", results=[FileReport("a.py", 1, {}, [leaky])])
        payload = build_json(root="/src", results=[FileReport("a.py", 1, {}, [leaky])])
        sarif = build_sarif(root="/src", results=[FileReport("a.py", 1, {}, [leaky])])

        self.assertNotIn("hunter2", text)
        self.assertNotIn("hunter2", str(payload))
        self.assertNotIn("hunter2", str(sarif))

    def test_dropped_is_reported_as_unjudged_not_false_positive(self):
        text = render_markdown(
            root="/src",
            results=[FileReport("a.py", 1, {"total": 1, "dropped": 1}, [])],
        )
        self.assertIn("无法判定 1", text)
        self.assertIn("误报/排除 0", text)

        html = render_html(
            root="/src", results=[FileReport("a.py", 1, {"total": 1, "dropped": 1}, [])]
        )
        self.assertIn("无法判定", html)
        # 短口令也要掩码（不因长度放过）
        short = finding(vuln_type="硬编码凭证", snippet="2 | PWD = 'xy'")
        short_text = render_markdown(
            root="/src", results=[FileReport("c.py", 1, {}, [short])]
        )
        self.assertNotIn("'xy'", short_text)
        # 非凭证类不掩码
        other = render_markdown(root="/src", results=[FileReport("b.py", 1, {}, [finding()])])
        self.assertIn("cur.execute(sql)", other)

    def test_credential_redaction_handles_nested_quotes(self):
        secret = finding(
            vuln_type="硬编码凭证",
            message="Possible hardcoded password: 'pa'ss'",
            snippet='passphrase = "pa\'ss"',
        )
        results = [FileReport("a.py", 1, {}, [secret])]

        text = render_markdown(root="/src", results=results)
        payload = str(build_json(root="/src", results=results))

        self.assertNotIn("pa'ss", text)
        self.assertNotIn("pa'ss", payload)
        self.assertIn('"***"', text)

    def test_markdown_links_are_neutralised(self):
        text = render_markdown(
            root="/src",
            results=[
                FileReport(
                    "a.py",
                    1,
                    {},
                    [finding(note="[click](http://evil/x) ![](http://evil/p.png)")],
                )
            ],
        )

        self.assertIn("\\[click\\](http://evil/x)", text)
        self.assertNotIn("\n[click]", text)

    def test_baseline_counts_and_labels(self):
        results = [
            FileReport(
                "a.py",
                1,
                {"confirmed": 2},
                [
                    finding(index=1, known=True, fingerprint="a" * 16),
                    finding(index=2, known=False, fingerprint="b" * 16),
                ],
            )
        ]
        meta = {"baseline": "/tmp/base.json", "baseline_known": 1}

        summary = summarize(results)
        markdown = render_markdown(root="/src", results=results, meta=meta)
        html = render_html(root="/src", results=results, meta=meta)
        payload = build_json(root="/src", results=results, meta=meta)

        self.assertEqual(summary["known_confirmed"], 1)
        self.assertEqual(summary["new_confirmed"], 1)
        self.assertIn("已确认 · 已知", markdown)
        self.assertIn("新增 1 · 已知 1", markdown)
        self.assertIn("badge known", html)
        self.assertIn("新增确认", html)
        self.assertEqual(payload["summary"]["new_confirmed"], 1)
        self.assertTrue(payload["files"][0]["findings"][0]["known"])

    def test_build_json_shape(self):
        payload = build_json(
            root="/src",
            results=[FileReport("a.py", 3, {"total": 1}, [finding()])],
            meta={"rules": 15},
            skipped={"too_large": 1},
            truncated=False,
            generated_at="2026-11-30 12:00:00",
        )

        self.assertEqual(payload["tool"], "sec-ai")
        self.assertEqual(payload["root"], "/src")
        self.assertEqual(payload["meta"], {"rules": 15})
        self.assertEqual(payload["skipped"], {"too_large": 1})
        self.assertEqual(payload["files"][0]["path"], "a.py")
        self.assertEqual(payload["files"][0]["findings"][0]["line"], 6)

    def test_build_json_keeps_verification_advice(self):
        advice = verification_for("代码执行")
        payload = build_json(
            root="/src",
            results=[
                FileReport(
                    "a.py", 3, {"total": 1, "confirmed": 1}, [finding(verification=advice)]
                )
            ],
        )

        stored = payload["files"][0]["findings"][0]["verification"]
        self.assertEqual(stored["title"], "代码执行（eval / exec）")
        self.assertEqual(stored["probes"], list(advice["probes"]))


class SarifReportTest(unittest.TestCase):
    def build(self, results, meta=None, *, root="/src", **kwargs):
        return build_sarif(
            root=root,
            results=results,
            meta=meta or {},
            generated_at="2026-11-30 12:00:00",
            **kwargs,
        )

    def test_structure_and_levels(self):
        results = [
            FileReport(
                "a b.py",
                1,
                {"confirmed": 2},
                [
                    finding(index=1, fingerprint="f" * 16),
                    finding(
                        index=2, status="degraded", fingerprint="g" * 16
                    ),
                    finding(index=3, status="false_positive", fingerprint="h" * 16),
                ],
            )
        ]

        document = self.build(
            results, meta={"rules": 15, "rules_sha256": "abc", "model": "m"}
        )
        run = document["runs"][0]

        self.assertEqual(document["version"], "2.1.0")
        self.assertEqual(
            document["$schema"], "https://json.schemastore.org/sarif-2.1.0.json"
        )
        self.assertEqual(run["tool"]["driver"]["name"], "Sec-AI")
        self.assertEqual([item["level"] for item in run["results"]], ["error", "warning"])
        location = run["results"][0]["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"]["uri"], "a%20b.py")
        self.assertEqual(location["artifactLocation"]["uriBaseId"], "%SRCROOT%")
        self.assertEqual(
            run["originalUriBaseIds"]["%SRCROOT%"]["uri"], "file:///src/"
        )
        self.assertEqual(location["region"], {"startLine": 6, "endLine": 6})
        self.assertEqual(
            run["results"][0]["partialFingerprints"]["secaiFingerprint/v1"],
            "f" * 16,
        )
        self.assertEqual(run["results"][0]["properties"]["status"], "confirmed")
        self.assertTrue(run["invocations"][0]["executionSuccessful"])
        self.assertEqual(run["properties"]["rulesSha256"], "abc")

    def test_rules_are_deduplicated_and_indexed(self):
        results = [
            FileReport(
                "a.py",
                1,
                {},
                [
                    finding(index=1, rule_id="py-b", vuln_type="代码执行"),
                    finding(index=2, rule_id="py-a", vuln_type="SQL注入"),
                    finding(index=3, rule_id="py-b", vuln_type="代码执行"),
                ],
            )
        ]

        run = self.build(results)["runs"][0]

        self.assertEqual(
            [rule["id"] for rule in run["tool"]["driver"]["rules"]], ["py-a", "py-b"]
        )
        self.assertEqual([item["ruleIndex"] for item in run["results"]], [1, 0, 1])

    def test_source_and_secrets_are_not_included(self):
        secret = finding(
            vuln_type="硬编码凭证",
            message='password = "hunter2"',
            snippet='4 | PASSWORD = "hunter2"',
            advice='把 "hunter2" 换成环境变量',
        )

        text = json.dumps(
            self.build([FileReport("a.py", 1, {}, [secret])]), ensure_ascii=False
        )

        self.assertNotIn("hunter2", text)
        self.assertNotIn("cur.execute", text)
        self.assertIn("硬编码凭证", text)

    def test_credential_nested_and_truncated_values_do_not_leak(self):
        nested = finding(
            vuln_type="硬编码凭证",
            message="Possible hardcoded password: 'pa'ss'",
        )
        truncated = finding(
            index=2,
            vuln_type="硬编码凭证",
            message="Possible hardcoded password: '" + "A" * 280,
        )

        text = json.dumps(
            self.build([FileReport("a.py", 1, {}, [nested, truncated])]),
            ensure_ascii=False,
        )

        self.assertNotIn("pa'ss", text)
        self.assertNotIn("A" * 20, text)

    def test_clean_scan_has_no_results(self):
        run = self.build([FileReport("a.py", 1, {}, [])])["runs"][0]

        self.assertEqual(run["results"], [])
        self.assertTrue(run["invocations"][0]["executionSuccessful"])

    def test_error_marks_execution_unsuccessful(self):
        run = self.build([FileReport("a.py", 0, {}, [], error="读取失败")])["runs"][0]

        self.assertFalse(run["invocations"][0]["executionSuccessful"])

    def test_invalid_line_is_clamped(self):
        run = self.build(
            [FileReport("a.py", 1, {}, [finding(line=0, end_line=0)])]
        )["runs"][0]

        self.assertEqual(
            run["results"][0]["locations"][0]["physicalLocation"]["region"],
            {"startLine": 1, "endLine": 1},
        )

    def test_baseline_properties(self):
        run = self.build(
            [
                FileReport(
                    "a.py",
                    1,
                    {},
                    [
                        finding(index=1, known=True, fingerprint="a" * 16),
                        finding(index=2, known=False, fingerprint="b" * 16),
                    ],
                )
            ],
            meta={"baseline": "/tmp/base.json", "baseline_known": 4},
        )["runs"][0]

        self.assertEqual(run["properties"]["baseline"], "/tmp/base.json")
        self.assertEqual(run["properties"]["baselineKnown"], 4)
        self.assertEqual(
            [item["baselineState"] for item in run["results"]],
            ["unchanged", "new"],
        )

    def test_baseline_state_is_omitted_without_baseline(self):
        run = self.build([FileReport("a.py", 1, {}, [finding()])])["runs"][0]

        self.assertNotIn("baselineState", run["results"][0])

    def test_truncated_and_skipped_are_notified(self):
        invocation = self.build(
            [FileReport("a.py", 1, {}, [])],
            skipped={"too_large": 2, "symlink": 1},
            truncated=True,
        )["runs"][0]["invocations"][0]

        notes = invocation["toolExecutionNotifications"]
        texts = [note["message"]["text"] for note in notes]
        self.assertEqual(len(notes), 2)
        self.assertTrue(all(note["level"] == "warning" for note in notes))
        self.assertIn("结果不完整", texts[0])
        self.assertIn("3 个", texts[1])

    def test_root_base_uri_is_canonical(self):
        run = self.build([FileReport("a.py", 1, {}, [])], root="/")["runs"][0]

        self.assertEqual(run["originalUriBaseIds"]["%SRCROOT%"]["uri"], "file:///")


class HtmlReportTest(unittest.TestCase):
    def test_structure_and_escaping(self):
        text = render_html(
            root="/src/<demo>",
            results=[
                FileReport(
                    "a<b>.py",
                    10,
                    {"total": 1, "confirmed": 1},
                    [
                        finding(
                            message="<script>alert(1)</script>",
                            snippet="6 | <img src=x onerror=alert(1)>",
                        )
                    ],
                )
            ],
            meta={"rules": 15, "rules_sha256": "abcdef0123456789", "model": "test-model"},
            generated_at="2026-11-30 12:00:00",
        )

        self.assertTrue(text.startswith("<!DOCTYPE html>"))
        self.assertIn('http-equiv="Content-Security-Policy"', text)
        self.assertIn("Sec-AI 目录扫描报告", text)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", text)
        self.assertNotIn("<script>", text)
        self.assertIn("a&lt;b&gt;.py", text)
        self.assertIn("/src/&lt;demo&gt;", text)
        self.assertIn("<pre><code>6 | &lt;img src=x onerror=alert(1)&gt;</code></pre>", text)
        self.assertIn("已确认", text)
        self.assertIn("仅供参考，需人工复核。", text)

    def test_truncated_and_baseline_meta(self):
        text = render_html(
            root="/src",
            results=[FileReport("a.py", 10, {"total": 0}, [])],
            meta={"baseline": "base.json", "baseline_known": 2},
            truncated=True,
        )

        self.assertIn("达到文件数或总大小上限", text)
        self.assertIn("新增确认", text)
        self.assertIn("2 条已知指纹", text)

    def test_no_external_resources(self):
        text = render_html(root="/src", results=[FileReport("a.py", 1, {}, [])])

        self.assertNotIn("<script", text)
        self.assertNotIn("src=", text)
        self.assertNotIn("href=", text)
        self.assertNotIn("http://", text)
        self.assertNotIn("https://", text)

    def test_clean_wording_and_excluded_count(self):
        text = render_html(
            root="/src",
            results=[
                FileReport(
                    "a.py",
                    1,
                    {"total": 1, "suppressed": 1},
                    [finding(status="false_positive")],
                )
            ],
        )

        self.assertIn("未发现已知风险", text)
        self.assertIn("另有 1 条候选被排除、无法判定或未研判", text)
        self.assertNotIn('class="finding"', text)

    def test_credential_values_are_redacted(self):
        secret = finding(
            vuln_type="硬编码凭证",
            snippet='4 | PASSWORD = "hunter2"',
        )

        text = render_html(root="/src", results=[FileReport("a.py", 1, {}, [secret])])

        self.assertNotIn("hunter2", text)
        self.assertIn("PASSWORD = &quot;***&quot;", text)


if __name__ == "__main__":
    unittest.main()
