"""评测集卫生：状态元数据、哈希锁定、预注册与同提交守卫；不联网。"""
import json
import tempfile
import unittest
from pathlib import Path

import bench.agent_lite.guard as guard
import bench.agent_lite.run_eval as evalmod

ROOT = Path(__file__).resolve().parent.parent


class CaseSetMetadataTest(unittest.TestCase):
    def test_dev_set_is_marked_dev_only(self):
        loaded = evalmod.load_case_set(
            ROOT / "bench/agent_lite/cases_dev.json")
        meta = loaded["meta"]
        self.assertEqual(meta["status"], "dev")
        self.assertEqual(meta["conclusion_scope"], "dev_regression_only")
        self.assertEqual(len(meta["eval_set_sha256"]), 64)
        self.assertEqual(len(loaded["cases"]), 12)

    def test_burned_holdout_is_marked_dev_only(self):
        loaded = evalmod.load_case_set(
            ROOT / "bench/agent_lite/cases_holdout_burned.json")
        meta = loaded["meta"]
        self.assertEqual(meta["status"], "burned")
        self.assertEqual(meta["conclusion_scope"], "dev_regression_only")
        self.assertEqual(len(loaded["cases"]), 13)

    def test_digest_is_order_and_format_independent(self):
        cases = [{"id": "a", "alert": "x", "source": "auth",
                  "severity": "high"}]
        reordered = [dict(reversed(list(cases[0].items())))]
        self.assertEqual(evalmod.cases_digest(cases),
                         evalmod.cases_digest(reordered))
        changed = [dict(cases[0], alert="y")]
        self.assertNotEqual(evalmod.cases_digest(cases),
                            evalmod.cases_digest(changed))

    def test_blind_status_is_eval_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cases_blind.json"
            path.write_text(json.dumps({
                "status": "blind", "eval_set_version": "blind-v2",
                "cases": [{"id": "a", "alert": "x", "source": "auth",
                           "severity": "high"}],
            }), "utf-8")
            meta = evalmod.load_case_set(path)["meta"]
            self.assertEqual(meta["conclusion_scope"], "eval")

    def test_markdown_marks_dev_regression_scope(self):
        meta = {
            "status": "dev", "eval_set_version": "agent-dev-v1",
            "conclusion_scope": "dev_regression_only",
        }
        md = evalmod.to_markdown({}, {"cases": 0, "passed": 0,
                                      "completion_rate": 0.0,
                                      "code_cases": 0, "code_passed": 0},
                                 [], "stamp", meta)
        self.assertIn("开发集回归通过（盲测待做）", md)
        self.assertIn("评测结论不可引用", md)


class PreregTest(unittest.TestCase):
    def test_prereg_declares_single_use_and_blind_set(self):
        prereg = json.loads(
            (ROOT / "bench/agent_lite/prereg/phase-b-v2.json")
            .read_text(encoding="utf-8"))
        self.assertTrue(prereg["protocol"]["single_use"])
        self.assertEqual(prereg["protocol"]["eval_set_status"], "blind")
        self.assertGreaterEqual(prereg["blind_set"]["min_cases"], 60)
        self.assertIn("no_fix_and_rerun", prereg["protocol"])


class GuardTest(unittest.TestCase):
    def test_case_and_logic_in_same_range_rejected(self):
        problems = guard.check([
            "bench/agent_lite/cases_dev.json",
            "engine/casework/agent.py",
        ])
        self.assertTrue(problems)

    def test_case_only_allowed(self):
        self.assertEqual(guard.check([
            "bench/agent_lite/cases_blind_v2.json"]), [])

    def test_logic_only_allowed(self):
        self.assertEqual(guard.check([
            "engine/casework/agent.py",
            "bench/agent_lite/run_eval.py"]), [])

    def test_unrelated_files_allowed(self):
        self.assertEqual(guard.check(["README.md", "tests/test_x.py"]), [])

    def test_override_token_is_explicit_only(self):
        self.assertTrue(guard.has_override(
            "fix(eval): x\n\nAllow-Eval-Change: 迁移评测集元数据"))
        self.assertFalse(guard.has_override("fix(eval): x"))


class DocsHygieneTest(unittest.TestCase):
    def test_milestone_history_kept_with_correction_notice(self):
        text = (ROOT / "docs/里程碑.md").read_text(encoding="utf-8")
        self.assertIn("更正声明", text)
        self.assertIn("评测结论不可引用", text)
        # 历史原文保留作审计轨迹，不被静默删除。
        self.assertIn("39/39", text)

    def test_current_agent_docs_use_dev_regression_wording(self):
        readme = (ROOT / "bench/agent_lite/README.md").read_text(
            encoding="utf-8")
        self.assertIn("开发集回归通过（盲测待做）", readme)
        self.assertIn("cases_dev.json", readme)
        self.assertIn("cases_holdout_burned.json", readme)
        self.assertNotIn("| 达标 |", readme)


if __name__ == "__main__":
    unittest.main()
