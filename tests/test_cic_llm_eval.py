import csv
import math
import os
import tempfile
import unittest

import numpy as np

from bench.real.cic_llm_eval import (
    _auc,
    _fmt,
    discrimination_summary,
    evidence_level,
    method_label,
    read_feature_names,
    recall_at_fpr,
    sample_indices,
    serialize_row,
    short_feature_names,
)


class LabelTest(unittest.TestCase):
    def test_zero_shot_label(self):
        self.assertEqual(method_label(False), "LLM 零样本")
        self.assertIn("LLM 零样本", evidence_level(False))
        self.assertNotIn("LoRA", evidence_level(False))

    def test_tuned_label_is_not_zero_shot(self):
        self.assertEqual(method_label(True), "LLM LoRA 微调")
        self.assertIn("LoRA 微调", evidence_level(True))
        self.assertNotIn("零样本", evidence_level(True))


class FormatTest(unittest.TestCase):
    def test_nan_becomes_nan_token(self):
        self.assertEqual(_fmt(float("nan")), "nan")
        self.assertEqual(_fmt(None), "nan")

    def test_float_uses_4_sig_figs(self):
        self.assertEqual(_fmt(1.23456789), "1.235")
        self.assertEqual(_fmt(61000000.0), "6.1e+07")


class SerializeRowTest(unittest.TestCase):
    def test_pairs_names_and_values(self):
        text = serialize_row([1.0, float("nan")], ["a", "b"])
        self.assertEqual(text, "a=1; b=nan")


class ReadFeatureNamesTest(unittest.TestCase):
    def test_drops_timestamp_and_label_keeps_order(self):
        fd, path = tempfile.mkstemp(suffix=".csv", text=True)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
                w = csv.writer(f)
                w.writerow(["Dst Port", "Protocol", "Flow Duration", "Timestamp", "Label"])
            self.assertEqual(
                read_feature_names(path), ["Dst Port", "Protocol", "Flow Duration"]
            )
        finally:
            os.unlink(path)

    def test_short_names_keep_order_and_count(self):
        names = ["Dst Port", "Protocol", "Flow Duration"]
        self.assertEqual(short_feature_names(names), ["f1", "f2", "f3"])
        self.assertEqual(len(short_feature_names(names)), len(names))


class SampleIndicesTest(unittest.TestCase):
    def _fixture(self):
        # 20 行：偶数下标 = 攻击(1)，奇数 = 正常(0)
        y = np.array([1 if i % 2 == 0 else 0 for i in range(20)], dtype=np.int8)
        test_idx = np.arange(20)
        return test_idx, y

    def test_class_balanced_selection(self):
        test_idx, y = self._fixture()
        import random

        picks, avail_a, avail_b = sample_indices(
            test_idx, y, 5, 5, random.Random(1)
        )
        self.assertEqual(avail_a, 10)
        self.assertEqual(avail_b, 10)
        self.assertEqual(len(picks), 10)
        self.assertEqual(sum(y[picks]), 5)  # 5 条攻击
        self.assertEqual(len(picks) - sum(y[picks]), 5)  # 5 条正常

    def test_clamps_to_available(self):
        test_idx, y = self._fixture()
        import random

        picks, _, _ = sample_indices(test_idx, y, 999, 3, random.Random(1))
        self.assertEqual(sum(y[picks]), 10)  # 攻击池只有 10
        self.assertEqual(len(picks) - sum(y[picks]), 3)

    def test_no_duplicates(self):
        test_idx, y = self._fixture()
        import random

        picks, _, _ = sample_indices(test_idx, y, 10, 10, random.Random(1))
        self.assertEqual(len(set(picks)), len(picks))


class DiscriminationTest(unittest.TestCase):
    def test_auc_perfect_separation(self):
        y = [0, 0, 1, 1]
        s = [0.1, 0.2, 0.8, 0.9]
        self.assertAlmostEqual(_auc(y, s), 1.0)

    def test_auc_inverted_is_zero(self):
        y = [0, 0, 1, 1]
        s = [0.9, 0.8, 0.2, 0.1]
        self.assertAlmostEqual(_auc(y, s), 0.0)

    def test_auc_ties_half(self):
        y = [0, 1]
        s = [0.5, 0.5]
        self.assertAlmostEqual(_auc(y, s), 0.5)

    def test_auc_single_class_returns_none(self):
        self.assertIsNone(_auc([1, 1], [0.1, 0.9]))

    def test_recall_at_fpr_respects_budget(self):
        # y=[0,0,1,1], s=[0.4,0.6,0.6,0.8]
        # FPR<=0：只能选阈值 0.8 -> 命中 1/2 攻击，recall=0.5
        # FPR<=0.5：阈值 0.6 -> 2/2 攻击命中、1/2 正常误报，recall=1.0
        y = [0, 0, 1, 1]
        s = [0.4, 0.6, 0.6, 0.8]
        self.assertAlmostEqual(recall_at_fpr(y, s, 0.0), 0.5)
        self.assertAlmostEqual(recall_at_fpr(y, s, 0.5), 1.0)

    def test_discrimination_summary_shape(self):
        y = [0, 0, 1, 1]
        s = [0.1, 0.3, 0.7, 0.9]
        d = discrimination_summary(y, s)
        self.assertIn("auc", d)
        self.assertIn("recall_at_fpr", d)
        self.assertGreater(d["auc"], 0.9)


if __name__ == "__main__":
    unittest.main()
