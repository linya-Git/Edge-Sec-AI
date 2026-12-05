"""评测基准单测：题库校验、答案归一化、评分与汇总（不依赖 Docker/Ollama）。"""
import unittest

from bench.scoring import (
    aggregate,
    load_cases,
    normalize_type,
    public_cases,
    score_case,
)


class BenchScoringTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.payload = load_cases()
        cls.by_id = {case["id"]: case for case in cls.payload["cases"]}

    def test_cases_valid(self):
        cases = self.payload["cases"]
        self.assertEqual(len(cases), 200)
        self.assertEqual(self.payload["max_points"], 2050)
        self.assertEqual(sum(1 for c in cases if c["expected"]["vulnerable"]), 150)
        self.assertEqual(sum(1 for c in cases if not c["expected"]["vulnerable"]), 50)
        for vuln_type in ("SQL注入", "命令注入", "代码执行", "硬编码凭证", "不安全反序列化"):
            self.assertEqual(
                sum(
                    1
                    for c in cases
                    if c["expected"].get("vuln_type") == vuln_type
                ),
                30,
            )

    def test_expected_lines_inside_code(self):
        for case in self.payload["cases"]:
            lines = case["code"].splitlines()
            self.assertTrue(lines, case["id"])
            expected = case["expected"]
            if expected["vulnerable"]:
                self.assertGreaterEqual(expected["line"], 1, case["id"])
                self.assertLessEqual(expected["line"], len(lines), case["id"])

    def test_public_cases_hide_answers(self):
        public = public_cases(self.payload)
        self.assertEqual(len(public), 200)
        for case in public:
            self.assertNotIn("expected", case)
            self.assertNotIn("rationale", case)

    def test_normalize_aliases(self):
        self.assertEqual(normalize_type("CWE-89"), "SQL注入")
        self.assertEqual(normalize_type("py-sql-injection"), "SQL注入")
        self.assertEqual(normalize_type("SQL Injection"), "SQL注入")
        self.assertEqual(normalize_type("硬编码凭证"), "硬编码凭证")

    def test_hit_with_correct_line(self):
        case = self.by_id["case-001"]
        line = case["expected"]["line"]
        result = score_case(
            case, [{"vuln_type": "SQL注入", "line": line, "status": "confirmed"}]
        )
        self.assertEqual(result["outcome"], "hit_line")
        self.assertEqual(result["points"], 12)

    def test_hit_with_wrong_line(self):
        case = self.by_id["case-001"]
        line = case["expected"]["line"] + 10
        result = score_case(
            case, [{"vuln_type": "SQL注入", "line": line, "status": "confirmed"}]
        )
        self.assertEqual(result["outcome"], "hit")
        self.assertEqual(result["points"], 10)

    def test_alias_counts_as_hit(self):
        case = self.by_id["case-001"]
        line = case["expected"]["line"]
        result = score_case(
            case, [{"vuln_type": "CWE-89", "line": line, "status": "confirmed"}]
        )
        self.assertEqual(result["points"], 12)

    def test_degraded_gets_partial_credit(self):
        case = self.by_id["case-016"]
        line = case["expected"]["line"]
        result = score_case(
            case, [{"vuln_type": "命令注入", "line": line, "status": "degraded"}]
        )
        self.assertEqual(result["outcome"], "degraded")
        self.assertEqual(result["points"], 3)

    def test_miss(self):
        result = score_case(self.by_id["case-031"], [])
        self.assertEqual(result["outcome"], "miss")
        self.assertEqual(result["points"], 0)

    def test_safe_cases(self):
        case = self.by_id["case-076"]
        self.assertEqual(score_case(case, [])["points"], 5)
        self.assertEqual(
            score_case(case, [{"vuln_type": "SQL注入", "line": 6}])["points"], -5
        )
        self.assertEqual(
            score_case(
                case,
                [{"vuln_type": "SQL注入", "line": 6, "status": "degraded"}],
            )["points"],
            -2,
        )

    def test_multi_finding_prefers_closest_line(self):
        case = self.by_id["case-146"]
        expected = case["expected"]["line"]
        result = score_case(
            case,
            [
                {"vuln_type": "硬编码凭证", "line": expected - 2, "status": "confirmed"},
                {"vuln_type": "硬编码凭证", "line": expected, "status": "confirmed"},
            ],
        )
        self.assertEqual(result["outcome"], "hit_line")
        self.assertEqual(result["line_error"], 0)

    def test_aggregate_empty_detector(self):
        results = [score_case(case, []) for case in self.payload["cases"]]
        summary = aggregate(results, self.payload["max_points"])
        self.assertEqual(summary["hits"], 0)
        self.assertEqual(summary["misses"], 150)
        self.assertEqual(summary["score"], 250)  # 50 道安全题各 5 分
        self.assertEqual(summary["recall"], 0.0)
        self.assertEqual(summary["fpr"], 0.0)


if __name__ == "__main__":
    unittest.main()
