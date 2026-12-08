"""误报探针集（bench/probe_cases.py）与静态层的一致性单测。

探针本身是数据，但数据错了会让“缺口”统计失真，所以要在单测里钉住：
- 期望静态排除的探针，`explain_safe` 必须给出理由；
- 期望交给模型的探针，静态层不能放行（否则测不到模型）；
- 真漏洞与口径项，静态层绝不能放行（否则过滤层吞召回/吞应报项）。
"""
from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from unittest import mock

from bench.probe_cases import (
    CONFIRM,
    POLICY,
    PROBES,
    REJECT,
    SUPPRESS,
    probes_by_expectation,
)
from codescan.suppress import explain_safe
from bench import probe as probe_cli

# 每类漏洞的“告警行”应出现的 sink 关键字；行号写偏到 def/if 行时这里会失败。
SINK_KEYWORDS = {
    "SQL注入": ("cur.execute",),
    "命令注入": ("subprocess.run", "os.system"),
    "代码执行": ("eval(",),
    "硬编码凭证": ("=",),
    "不安全反序列化": ("load",),
}


class ProbeDataTest(unittest.TestCase):
    def test_ids_are_unique(self):
        ids = [probe.id for probe in PROBES]
        self.assertEqual(len(ids), len(set(ids)))

    def test_line_numbers_are_in_range(self):
        for probe in PROBES:
            with self.subTest(probe=probe.id):
                lines = probe.code.splitlines()
                self.assertGreaterEqual(probe.line, 1)
                self.assertLessEqual(probe.line, len(lines))
                self.assertTrue(probe.label, "探针行不能是空行")

    def test_line_points_at_the_sink(self):
        """行号必须指向告警行；写到 def/if 行会让静态层单测空转。"""
        for probe in PROBES:
            with self.subTest(probe=probe.id):
                keywords = SINK_KEYWORDS[probe.vuln_type]
                self.assertTrue(
                    any(keyword in probe.label for keyword in keywords),
                    f"{probe.id} 的 line={probe.line} 指向 {probe.label!r}，"
                    f"应包含 {keywords}",
                )

    def test_counts_are_pinned(self):
        """数字会写进文档，钉住它防止漂移。"""
        self.assertEqual(len(PROBES), 19)
        self.assertEqual(len(probes_by_expectation(SUPPRESS)), 5)
        self.assertEqual(len(probes_by_expectation(REJECT)), 2)
        self.assertEqual(len(probes_by_expectation(POLICY)), 5)
        self.assertEqual(len(probes_by_expectation(CONFIRM)), 7)

    def test_expectations_are_known(self):
        for probe in PROBES:
            with self.subTest(probe=probe.id):
                self.assertIn(probe.expectation, (SUPPRESS, REJECT, POLICY, CONFIRM))

    def test_every_vuln_type_has_a_confirm_probe(self):
        """五类标准类型都要有召回反例，否则过滤层可能整体吃掉某一类。"""
        types = {probe.vuln_type for probe in probes_by_expectation(CONFIRM)}
        self.assertEqual(
            types,
            {"SQL注入", "命令注入", "代码执行", "硬编码凭证", "不安全反序列化"},
        )


class ProbeStaticLayerTest(unittest.TestCase):
    def test_provable_probes_are_suppressed(self):
        for probe in probes_by_expectation(SUPPRESS):
            with self.subTest(probe=probe.id):
                self.assertIsNotNone(
                    explain_safe(probe.code, probe.vuln_type, probe.line),
                    f"{probe.id} 应该被静态证明挡掉",
                )

    def test_reject_probes_reach_the_model(self):
        for probe in probes_by_expectation(REJECT):
            with self.subTest(probe=probe.id):
                self.assertIsNone(
                    explain_safe(probe.code, probe.vuln_type, probe.line),
                    f"{probe.id} 被静态放行后就不再测模型了",
                )

    def test_confirm_probes_are_never_suppressed(self):
        for probe in probes_by_expectation(CONFIRM):
            with self.subTest(probe=probe.id):
                self.assertIsNone(
                    explain_safe(probe.code, probe.vuln_type, probe.line),
                    f"{probe.id} 是真漏洞，过滤层不能吃掉它",
                )

    def test_policy_probes_are_never_suppressed(self):
        """口径要求上报的项（如凭证名 + 字面量）也不能被静态证明放行。"""
        for probe in probes_by_expectation(POLICY):
            with self.subTest(probe=probe.id):
                self.assertIsNone(
                    explain_safe(probe.code, probe.vuln_type, probe.line),
                    f"{probe.id} 按项目口径仍要上报，不能被过滤层吃掉",
                )


class ProbeCliTest(unittest.TestCase):
    def test_static_run_reports_no_failures(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = probe_cli.main(["--json"])
        self.assertEqual(code, 0)
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["summary"]["fail"], 0)
        self.assertEqual(payload["summary"]["total"], len(PROBES))
        self.assertEqual(
            payload["summary"]["by_expectation"][SUPPRESS]["pass"],
            len(probes_by_expectation(SUPPRESS)),
        )

    def test_strict_static_run_exits_zero(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(probe_cli.main(["--strict"]), 0)

    def test_strict_rejects_truncated_run(self):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(probe_cli.main(["--strict", "--max-findings", "5"]), 2)


class _FakeClient:
    """假 Ollama 客户端：按片段内容决定判定，便于覆盖 --llm 的分支。"""

    def __init__(self, decide=None, degraded=False, raises=False):
        self._decide = decide or (lambda snippet: True)
        self._degraded = degraded
        self._raises = raises
        self.calls = 0

    def warmup(self):
        return True

    def judge(self, vuln_type, snippet):
        self.calls += 1
        if self._raises:
            raise RuntimeError("boom")
        return SimpleNamespace(
            verdict=self._decide(snippet),
            latency_ms=1,
            note="",
            degraded=self._degraded,
        )


def _run_llm(client, extra=()):
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.object(probe_cli, "_build_llm", return_value=client):
        with redirect_stdout(out), redirect_stderr(err):
            code = probe_cli.main(["--llm", *extra])
    return code, out.getvalue(), err.getvalue()


class ProbeLlmPathTest(unittest.TestCase):
    def test_reject_false_and_confirm_true_passes_strict(self):
        # 只把两条 reject 片段判 False，其余判 True。
        client = _FakeClient(
            decide=lambda snippet: not (
                "ALLOWED[key]" in snippet or "+ order_id" in snippet
            )
        )
        code, out, _ = _run_llm(client, ("--strict", "--json"))
        self.assertEqual(code, 0)
        summary = json.loads(out)["summary"]
        self.assertEqual(summary["fail"], 0)
        self.assertEqual(summary["degraded"], 0)

    def test_reject_true_fails_strict(self):
        code, out, _ = _run_llm(_FakeClient(), ("--strict", "--json"))
        self.assertEqual(code, 1)
        summary = json.loads(out)["summary"]
        self.assertEqual(summary["fail"], 2)

    def test_confirm_false_fails_strict(self):
        # 全判 False：2 条 reject 通过，5 条 policy + 7 条 confirm 失败。
        code, out, _ = _run_llm(
            _FakeClient(decide=lambda snippet: False), ("--strict", "--json")
        )
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["summary"]["fail"], 12)

    def test_degraded_fails_strict(self):
        """模型不可用/熔断时义务没被验证，--strict 不能当它通过。"""
        code, out, _ = _run_llm(_FakeClient(degraded=True), ("--strict", "--json"))
        self.assertEqual(code, 1)
        summary = json.loads(out)["summary"]
        self.assertEqual(summary["fail"], 0)
        self.assertEqual(summary["degraded"], 14)  # 2 reject + 5 policy + 7 confirm

    def test_judge_exception_is_degraded_not_crash(self):
        code, out, _ = _run_llm(_FakeClient(raises=True), ("--strict", "--json"))
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["summary"]["degraded"], 14)



if __name__ == "__main__":
    unittest.main()
