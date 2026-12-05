"""微调数据与评测工具单测（不依赖 torch）。"""
import json
import tempfile
import unittest
from pathlib import Path

from bench.finetune.build_pairs import main as build_pairs_main
from bench.finetune.eval_lora import parse_verdict


class BuildPairsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.corpus = root / "corpus"
        self.corpus.mkdir()
        self.ann = root / "annotations.jsonl"
        self.manifest = root / "manifest.json"
        cases = []
        rows = []
        for i in range(5):
            case = f"case{i}"
            (self.corpus / case).mkdir()
            (self.corpus / case / "vulnerable.py").write_text(
                f"# vuln {i}\neval(user_input)\n", encoding="utf-8"
            )
            (self.corpus / case / "fixed.py").write_text(
                f"# fixed {i}\nsafe_call()\n", encoding="utf-8"
            )
            rows.append(
                {"case": case, "label": "true", "status": "confirmed",
                 "vuln_type": "代码执行"}
            )
            cases.append({"id": case, "vuln_type": "代码执行"})
        # 未复核的样本不得进入训练集
        rows.append({"case": "unknown", "label": "unknown", "status": "confirmed",
                     "vuln_type": "代码执行"})
        self.ann.write_text(
            "\n".join(json.dumps(r, ensure_ascii=False) for r in rows), encoding="utf-8"
        )
        self.manifest.write_text(
            json.dumps({"cases": cases}, ensure_ascii=False), encoding="utf-8"
        )
        self.train = root / "train.jsonl"
        self.holdout = root / "holdout.jsonl"

    def _args(self):
        return [
            "--corpus", str(self.corpus),
            "--train-out", str(self.train),
            "--holdout-out", str(self.holdout),
            "--holdout", "0.2",
        ]

    def test_from_manifest(self):
        code = build_pairs_main(self._args() + ["--manifest", str(self.manifest)])
        self.assertEqual(code, 0)
        train = [json.loads(x) for x in self.train.read_text(encoding="utf-8").splitlines()]
        hold = [json.loads(x) for x in self.holdout.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(train), 8)
        self.assertEqual(len(hold), 2)
        self.assertEqual({r["output"] for r in train}, {"True", "False"})
        self.assertTrue(all("expected" in r for r in hold))
        self.assertIn("代码执行", train[0]["instruction"])

    def test_from_annotations(self):
        code = build_pairs_main(self._args() + ["--annotations", str(self.ann)])
        self.assertEqual(code, 0)
        train = [json.loads(x) for x in self.train.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(train), 8)

    def test_requires_source(self):
        with self.assertRaises(SystemExit):
            build_pairs_main(self._args())

    def test_unknown_label_excluded(self):
        build_pairs_main(self._args() + ["--annotations", str(self.ann)])
        train = self.train.read_text(encoding="utf-8")
        self.assertNotIn('"case": "unknown"', train)


class ParseVerdictTest(unittest.TestCase):
    def test_true_false(self):
        for text in ("True", "true.", "TRUE"):
            self.assertEqual(parse_verdict(text), "True")
        for text in ("False", "false", "FALSE."):
            self.assertEqual(parse_verdict(text), "False")

    def test_garbage(self):
        self.assertIsNone(parse_verdict("可能是攻击"))
        self.assertIsNone(parse_verdict(""))
        self.assertIsNone(parse_verdict("  "))


if __name__ == "__main__":
    unittest.main()
