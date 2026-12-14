"""契约层端到端一致性：一次真实 CLI 跑通后，报告/存储/审计三处口径对齐。

这个测试用真实入口（`python3 -m engine.main` + cpu 后端 + 样例告警）把各层拼起来，
校验此前分别开发的契约、账本、证据、处置计划、策略与审计没有随时间漂移：
- 报告里的 Finding 数 / 处置计划数 == 存储里的 finding / plan 条数；
- 存储里的每条 policy 都能对上一个 plan_id，且条数一致；
- 审计 `contracts_report` 事件的 findings/plans 计数与存储一致；
- 报告与审计都不含告警原文（「Failed password」）。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE = REPO_ROOT / "examples" / "sample-alerts.jsonl"


def _parse_summary_int(report_text: str, label: str) -> int | None:
    for line in report_text.splitlines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) == 2 and cells[0] == label:
            try:
                return int(cells[1])
            except ValueError:
                return None
    return None


class ContractsEndToEndConsistencyTest(unittest.TestCase):
    def test_report_store_audit_consistent(self):
        from engine.contracts.store import load_contracts

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        report = base / "contracts.md"
        store = base / "contracts.ndjson"
        auth = base / "auth.json"
        audit_dir = base / "audit"
        auth.write_text(
            json.dumps({"assets": ["asset-1"], "tools": ["rules"],
                        "networks": ["10.0.0.0/8"]}),
            encoding="utf-8",
        )

        env = dict(os.environ, AUDIT_LOG_DIR=str(audit_dir))
        result = subprocess.run(
            [sys.executable, "-m", "engine.main", str(SAMPLE),
             "--backend", "cpu",
             "--contracts-report", str(report),
             "--contracts-store", str(store),
             "--authorization", str(auth)],
            cwd=str(REPO_ROOT), env=env,
            capture_output=True, text=True,
        )
        # 样例含攻击，处置计划为干跑，退出码 1；不应是用法错误 2 或崩溃。
        self.assertIn(result.returncode, (0, 1), result.stderr)

        report_text = report.read_text(encoding="utf-8")
        loaded = load_contracts(store)

        findings_in_report = _parse_summary_int(report_text, "Finding 数")
        plans_in_report = _parse_summary_int(report_text, "处置计划")
        self.assertEqual(findings_in_report, len(loaded["finding"]))
        self.assertEqual(plans_in_report, len(loaded["plan"]))
        self.assertGreater(len(loaded["finding"]), 0)

        # 每条策略判定都要挂到本批已落库的计划上，条数一一对应。
        plan_ids = {plan.plan_id for plan in loaded["plan"]}
        policy_plan_ids = [decision.plan_id for decision in loaded["policy"]]
        self.assertEqual(len(policy_plan_ids), len(plan_ids))
        self.assertTrue(set(policy_plan_ids) <= plan_ids)

        # 审计计数与存储一致。
        audit_lines = [
            json.loads(line)
            for audit_file in audit_dir.glob("audit-*.jsonl")
            for line in audit_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        events = [row for row in audit_lines if row.get("event") == "contracts_report"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["findings"], len(loaded["finding"]))
        self.assertEqual(events[0]["plans"], len(loaded["plan"]))

        # 红线：报告与审计都不落告警原文。
        self.assertNotIn("Failed password", report_text)
        self.assertNotIn("Failed password", json.dumps(audit_lines, ensure_ascii=False))


if __name__ == "__main__":
    unittest.main()
