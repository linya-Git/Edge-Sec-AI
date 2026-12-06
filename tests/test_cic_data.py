import os
import tempfile
import unittest

import numpy as np

from bench.real.cic_data import (
    build_dataset,
    grouped_split,
    stratified_split,
    temporal_split,
)

HEADER = "Dst Port,Protocol,Timestamp,Flow Duration,Flow Byts/s,Label"


def write_csv(text):
    fd, path = tempfile.mkstemp(suffix=".csv", text=True)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    return path


class BuildDatasetTest(unittest.TestCase):
    def tearDown(self):
        for p in getattr(self, "_paths", []):
            try:
                os.unlink(p)
            except OSError:
                pass

    def _write(self, text):
        p = write_csv(text)
        self._paths = getattr(self, "_paths", []) + [p]
        return p

    def test_duplicate_header_rows_are_skipped(self):
        text = "\n".join([
            HEADER,
            "80,6,01/03/2018 08:00:00,10,100,Benign",
            HEADER,  # 重复表头
            "81,6,01/03/2018 08:00:01,11,110,Benign",
            HEADER,
        ]) + "\n"
        p = self._write(text)
        X, y, ts, stats = build_dataset([p])
        self.assertEqual(X.shape, (2, 4))
        self.assertEqual(stats["header_rows_skipped"], 2)
        self.assertEqual(stats["rows_read"], 2)

    def test_infinity_becomes_nan_and_is_counted(self):
        text = "\n".join([
            HEADER,
            "80,6,01/03/2018 08:00:00,0,Infinity,Benign",
            "81,6,01/03/2018 08:00:01,0,-Infinity,Benign",
        ]) + "\n"
        p = self._write(text)
        X, y, ts, stats = build_dataset([p])
        self.assertEqual(X.shape, (2, 4))
        self.assertTrue(np.isnan(X[:, 3]).all())
        self.assertEqual(stats["nan_cells"], 2)
        self.assertEqual(stats["rows_with_nan"], 2)
        # NaN 行保留，不静默丢
        self.assertEqual(len(y), 2)

    def test_label_mapping_preserves_raw_spelling(self):
        text = "\n".join([
            HEADER,
            "80,6,01/03/2018 08:00:00,1,2,Benign",
            "81,6,01/03/2018 08:00:01,1,2,Infilteration",
        ]) + "\n"
        p = self._write(text)
        X, y, ts, stats = build_dataset([p])
        self.assertEqual(y.tolist(), [0, 1])
        self.assertEqual(stats["labels"], {"Benign": 1, "Infilteration": 1})

    def test_timestamp_and_label_are_not_features(self):
        text = HEADER + "\n80,6,01/03/2018 08:00:00,1,2,Benign\n"
        p = self._write(text)
        X, y, ts, stats = build_dataset([p])
        # 6 列去掉 Timestamp 与 Label，剩 4 个特征
        self.assertEqual(X.shape[1], 4)

    def test_malformed_row_is_skipped_and_counted(self):
        text = "\n".join([
            HEADER,
            "80,6,01/03/2018 08:00:00,1,2,Benign",
            "81,6,short",  # 列数不足
        ]) + "\n"
        p = self._write(text)
        X, y, ts, stats = build_dataset([p])
        self.assertEqual(X.shape, (1, 4))
        self.assertEqual(stats["malformed_rows"], 1)

    def test_unparsed_timestamp_is_counted(self):
        text = HEADER + "\n80,6,not-a-time,1,2,Benign\n"
        p = self._write(text)
        X, y, ts, stats = build_dataset([p])
        self.assertEqual(stats["unparsed_timestamps"], 1)
        self.assertTrue(np.isnat(ts[0]))

    def test_with_labels_returns_class_ids_and_names(self):
        text = "\n".join([
            HEADER,
            "80,6,01/03/2018 08:00:00,1,2,Benign",
            "81,6,01/03/2018 08:00:01,3,4,Infilteration",
            "82,6,01/03/2018 08:00:02,5,6,Benign",
        ]) + "\n"
        p = self._write(text)
        X, y, ts, stats, label_ids = build_dataset([p], with_labels=True)
        self.assertEqual(stats["label_classes"], ["Benign", "Infilteration"])
        self.assertEqual(label_ids.tolist(), [0, 1, 0])
        self.assertEqual(y.tolist(), [0, 1, 0])

    def test_default_call_keeps_four_tuple(self):
        text = HEADER + "\n80,6,01/03/2018 08:00:00,1,2,Benign\n"
        p = self._write(text)
        self.assertEqual(len(build_dataset([p])), 4)


class TemporalSplitTest(unittest.TestCase):
    def test_splits_by_time_and_has_no_overlap(self):
        ts = np.array(
            ["2018-01-03T08:00:03", "2018-01-03T08:00:01",
             "2018-01-03T08:00:04", "2018-01-03T08:00:02"],
            dtype="datetime64[s]",
        )
        train, test = temporal_split(ts, 0.5)
        self.assertEqual(len(train), 2)
        self.assertEqual(len(test), 2)
        self.assertEqual(set(train.tolist()), {1, 3})  # 08:00:01, 08:00:02
        self.assertEqual(set(test.tolist()), {0, 2})    # 08:00:03, 08:00:04

    def test_nat_sorts_last(self):
        ts = np.array(
            ["2018-01-03T08:00:01", "NaT", "2018-01-03T08:00:02"],
            dtype="datetime64[s]",
        )
        train, test = temporal_split(ts, 0.67)
        self.assertEqual(train.tolist(), [0, 2])
        self.assertEqual(test.tolist(), [1])

    def test_rejects_bad_fraction(self):
        ts = np.array(["2018-01-03T08:00:01"], dtype="datetime64[s]")
        with self.assertRaises(ValueError):
            temporal_split(ts, 1.0)


class StratifiedSplitTest(unittest.TestCase):
    def _y(self):
        # 90 benign + 10 attack
        return np.array([0] * 90 + [1] * 10, dtype=np.int8)

    def test_class_proportions_preserved(self):
        y = self._y()
        train, test = stratified_split(y, 0.8, seed=1)
        self.assertEqual(len(train) + len(test), len(y))
        # 每类约 80/20：攻击 10 -> 8 训练 / 2 测试
        self.assertEqual(int(y[test].sum()), 2)
        self.assertEqual(int(y[train].sum()), 8)

    def test_no_overlap_and_full_cover(self):
        y = self._y()
        train, test = stratified_split(y, 0.8, seed=1)
        self.assertEqual(sorted(np.concatenate([train, test]).tolist()), list(range(len(y))))
        self.assertEqual(len(set(train.tolist()) & set(test.tolist())), 0)

    def test_rare_class_reaches_test(self):
        # 稀有类只有 3 条，frac 0.8 -> 2 训练 / 1 测试，测试集仍有正例
        y = np.array([0] * 100 + [1] * 3, dtype=np.int8)
        _, test = stratified_split(y, 0.8, seed=7)
        self.assertGreaterEqual(int(y[test].sum()), 1)

    def test_deterministic_with_seed(self):
        y = self._y()
        a = stratified_split(y, 0.8, seed=123)
        b = stratified_split(y, 0.8, seed=123)
        self.assertEqual(a[0].tolist(), b[0].tolist())
        self.assertEqual(a[1].tolist(), b[1].tolist())

    def test_rejects_bad_fraction(self):
        with self.assertRaises(ValueError):
            stratified_split(self._y(), 0.0)


class GroupedSplitTest(unittest.TestCase):
    """按（类别×时间窗）分组切分：组不跨两侧，每类都要能进测试集。"""

    def setUp(self):
        # 5 分钟窗口：benign 两组（10:00、10:05），attack 三组（10:00、10:10、10:20）
        self.ts = np.array([
            "2018-02-15T10:00:00", "2018-02-15T10:00:30",
            "2018-02-15T10:05:00", "2018-02-15T10:05:30",
            "2018-02-15T10:00:00", "2018-02-15T10:00:30",
            "2018-02-15T10:10:00", "2018-02-15T10:10:30",
            "2018-02-15T10:20:00",
        ], dtype="datetime64[s]")
        self.y = np.array([0, 0, 0, 0, 1, 1, 1, 1, 1], dtype=np.int8)

    def _group_keys(self):
        seconds = self.ts.astype("datetime64[s]").astype(np.int64)
        return list(zip(self.y.tolist(), (seconds // 300).tolist()))

    def test_no_group_crosses_train_and_test(self):
        train, test, info = grouped_split(self.ts, self.y, 0.5, window_minutes=5)
        self.assertEqual(len(set(train.tolist()) & set(test.tolist())), 0)
        self.assertEqual(sorted(train.tolist() + test.tolist()), list(range(len(self.y))))
        keys = self._group_keys()
        train_keys = {keys[i] for i in train}
        test_keys = {keys[i] for i in test}
        self.assertEqual(train_keys & test_keys, set())
        self.assertEqual(info["window_minutes"], 5)

    def test_each_class_reaches_test(self):
        train, test, info = grouped_split(self.ts, self.y, 0.5, window_minutes=5)
        self.assertTrue((self.y[test] == 0).any())
        self.assertTrue((self.y[test] == 1).any())
        self.assertEqual(info["per_class"][1]["test_groups"], 2)
        self.assertEqual(info["per_class"][0]["test_groups"], 1)

    def test_same_seed_is_deterministic(self):
        first = grouped_split(self.ts, self.y, 0.5, window_minutes=5, seed=7)
        second = grouped_split(self.ts, self.y, 0.5, window_minutes=5, seed=7)
        self.assertEqual(sorted(first[0].tolist()), sorted(second[0].tolist()))
        self.assertEqual(sorted(first[1].tolist()), sorted(second[1].tolist()))

    def test_nat_rows_stay_in_train(self):
        ts = np.array(["NaT", "2018-02-15T10:00:00", "2018-02-15T10:10:00"],
                      dtype="datetime64[s]")
        y = np.array([1, 1, 1], dtype=np.int8)
        train, test, _ = grouped_split(ts, y, 0.5, window_minutes=5)
        self.assertIn(0, train.tolist())
        self.assertNotIn(0, test.tolist())

    def test_rejects_bad_arguments(self):
        for frac in (0, 1, -0.1):
            with self.subTest(frac=frac), self.assertRaises(ValueError):
                grouped_split(self.ts, self.y, frac)
        with self.assertRaises(ValueError):
            grouped_split(self.ts, self.y, 0.5, window_minutes=0)
        with self.assertRaises(ValueError):
            grouped_split(self.ts, self.y[:-1], 0.5)


if __name__ == "__main__":
    unittest.main()