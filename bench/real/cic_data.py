"""CIC-IDS2018 处理数据 CSV 的清洗与切分（纯 stdlib + numpy，不引 pandas）。

已知数据坑（见 bench/real/ids-manifest.json）：
- 文件内嵌重复表头行，必须跳过；
- 零时长流的 Flow Byts/s / Flow Pkts/s 为 Infinity，统一转 NaN 并计数，不静默丢；
- 标签拼写保留原样（Benign / Infilteration）。

这里只做"读成 (X, y, ts) 并给可信的计数"，训练/评测在 cic_eval.py。
"""
import csv
import math
from datetime import datetime

import numpy as np

TIMESTAMP_COL = "Timestamp"
LABEL_COL = "Label"
BENIGN_LABEL = "Benign"
_TS_FMT = "%d/%m/%Y %H:%M:%S"


def _parse_cell(cell):
    """返回 (float值, 是否非有限/缺失)。Infinity/NaN/空串都归 NaN 并标记。"""
    try:
        value = float(cell)
    except (TypeError, ValueError):
        return math.nan, True
    if not math.isfinite(value):
        return math.nan, True
    return value, False


def read_layout(path):
    """读表头，返回 (特征列下标, 标签列下标, 时间戳列下标, 表头长度)。"""
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        header = next(csv.reader(f))
    index = {name: i for i, name in enumerate(header)}
    if LABEL_COL not in index or TIMESTAMP_COL not in index:
        raise ValueError(f"缺少必需列 {LABEL_COL}/{TIMESTAMP_COL}: {path}")
    label_idx = index[LABEL_COL]
    ts_idx = index[TIMESTAMP_COL]
    feat_idx = [i for i in range(len(header)) if i not in (label_idx, ts_idx)]
    return feat_idx, label_idx, ts_idx, len(header)


def build_dataset(paths, *, with_labels=False):
    """流式读取多个 CSV，返回 (X float32, y int8, ts datetime64[s], stats dict)。

    y: 0=Benign，1=攻击（CIC 该文件为 Infilteration）。
    NaN 保留，交给 HistGradientBoosting 原生处理；只把 Infinity/空串归一为 NaN。

    with_labels=True 时额外返回每行的类别 id（int16），类别名按首次出现顺序记在
    stats["label_classes"]。用于按攻击类拆分评测，避免把 3 百万行字符串逐行驻留内存。
    """
    X_parts, y_parts, ts_parts, label_parts = [], [], [], []
    stats = {
        "files": [],
        "rows_read": 0,
        "header_rows_skipped": 0,
        "malformed_rows": 0,
        "nan_cells": 0,
        "rows_with_nan": 0,
        "unparsed_timestamps": 0,
        "labels": {},
    }
    class_index = {}
    for path in paths:
        feat_idx, label_idx, ts_idx, width = read_layout(path)
        feats, labels, stamps, label_ids = [], [], [], []
        file_stats = {
            "path": str(path),
            "rows": 0,
            "header_rows_skipped": 0,
            "malformed_rows": 0,
            "nan_cells": 0,
        }
        with open(path, newline="", encoding="utf-8", errors="replace") as f:
            reader = csv.reader(f)
            header = next(reader)
            for row in reader:
                if not row:
                    continue
                if row == header or (len(row) > label_idx and row[label_idx] == LABEL_COL):
                    stats["header_rows_skipped"] += 1
                    file_stats["header_rows_skipped"] += 1
                    continue
                if len(row) != width:
                    stats["malformed_rows"] += 1
                    file_stats["malformed_rows"] += 1
                    continue
                values, nan_here = [], 0
                for i in feat_idx:
                    v, bad = _parse_cell(row[i])
                    if bad:
                        nan_here += 1
                    values.append(v)
                feats.append(values)
                stats["nan_cells"] += nan_here
                file_stats["nan_cells"] += nan_here
                if nan_here:
                    stats["rows_with_nan"] += 1

                label = row[label_idx]
                labels.append(0 if label == BENIGN_LABEL else 1)
                label_ids.append(class_index.setdefault(label, len(class_index)))
                stats["labels"][label] = stats["labels"].get(label, 0) + 1

                try:
                    stamps.append(np.datetime64(datetime.strptime(row[ts_idx], _TS_FMT)))
                except ValueError:
                    stamps.append(np.datetime64("NaT"))
                    stats["unparsed_timestamps"] += 1

                stats["rows_read"] += 1
                file_stats["rows"] += 1
        X_parts.append(np.asarray(feats, dtype=np.float32))
        y_parts.append(np.asarray(labels, dtype=np.int8))
        ts_parts.append(np.asarray(stamps, dtype="datetime64[s]"))
        label_parts.append(np.asarray(label_ids, dtype=np.int16))
        stats["files"].append(file_stats)
    stats["label_classes"] = list(class_index)
    if not X_parts:
        empty = (
            np.empty((0, 0), np.float32), np.empty(0, np.int8),
            np.empty(0, "datetime64[s]"), stats,
        )
        return (*empty, np.empty(0, np.int16)) if with_labels else empty
    result = (
        np.vstack(X_parts),
        np.concatenate(y_parts),
        np.concatenate(ts_parts),
        stats,
    )
    if with_labels:
        return (*result, np.concatenate(label_parts))
    return result


def temporal_split(ts, frac=0.8):
    """按时间排序后切前 frac 为训练、其余为测试。返回 (train_idx, test_idx)。

    NaT 排在最后（numpy datetime64 的排序行为），不会混进测试集之外的随机位置。
    """
    if not 0.0 < frac < 1.0:
        raise ValueError("frac 必须在 (0,1)")
    order = np.argsort(ts, kind="stable")
    cut = int(len(order) * frac)
    return order[:cut], order[cut:]


def stratified_split(y, frac=0.8, seed=42):
    """按类别分层随机切分，保证每个类别都按 frac 进入训练/测试。返回 (train_idx, test_idx)。

    用途：稀有攻击类（如 CSIC/Web 仅占 0.03%）在时间切分下可能整类落进训练侧，
    导致测试集无正例、recall 不可计算。分层随机切分能让稀有类进入测试集，从而可评 recall。

    代价（必须写进结论）：同一攻击 campaign 的近重复流可能同时落进训练和测试，
    随机切分会**泄漏**近重复样本，指标偏乐观，不能等同时序真实场景。要严格时序结论仍用
    temporal_split。
    """
    if not 0.0 < frac < 1.0:
        raise ValueError("frac 必须在 (0,1)")
    y = np.asarray(y)
    rng = np.random.default_rng(seed)
    train_parts, test_parts = [], []
    for cls in np.unique(y):
        idx = np.where(y == cls)[0]
        rng.shuffle(idx)
        cut = int(len(idx) * frac)
        train_parts.append(idx[:cut])
        test_parts.append(idx[cut:])
    train = np.concatenate(train_parts) if train_parts else np.empty(0, dtype=int)
    test = np.concatenate(test_parts) if test_parts else np.empty(0, dtype=int)
    rng.shuffle(train)
    rng.shuffle(test)
    return train.astype(int), test.astype(int)


def grouped_split(ts, y, frac=0.8, window_minutes=10, seed=42):
    """按（类别 × 时间窗）分组、组级分层的切分。返回 (train_idx, test_idx, info)。

    同一类别里落在同一时间窗（默认 10 分钟）的样本视为一个 campaign 组，整组只进训练
    或只进测试。用途是同时解决两个问题：稀有/时间聚集的类在 temporal 切分下整类落进
    训练侧；stratified 又会把同一次攻击的近重复流量拆到两侧。

    代价（必须写进结论）：组在类内随机分配，切分**不再保持时序先后**，训练集可能包含
    比测试集更晚的时段。它检验"跨 campaign 能否分开"，不是"未来能否预测"。NaT 时间戳
    单独成组并固定进训练侧。

    info 记录每类组数与两侧行数，调用方用它写真实覆盖，不静默丢类。
    """
    if not 0.0 < frac < 1.0:
        raise ValueError("frac 必须在 (0,1)")
    if window_minutes <= 0:
        raise ValueError("window_minutes 必须为正")
    ts = np.asarray(ts)
    y = np.asarray(y)
    if len(ts) != len(y):
        raise ValueError("时间戳与标签长度必须一致")
    seconds = ts.astype("datetime64[s]").astype(np.int64)
    valid = ~np.isnat(ts)
    window_s = int(window_minutes * 60)
    nat_max = np.iinfo(np.int64).max
    rng = np.random.default_rng(seed)
    train_parts, test_parts = [], []
    per_class = {}
    for cls in np.unique(y):
        idx = np.where(y == cls)[0]
        keys = np.where(valid[idx], seconds[idx] // window_s, -1)
        groups = {k: idx[keys == k] for k in np.unique(keys)}
        ordered = sorted(
            groups,
            key=lambda k: (int(seconds[groups[k]].min()) if k >= 0 else nat_max, k),
        )
        # NaT 行固定进训练侧，避免脏时间戳被随机派到测试集
        train_groups = [k for k in ordered if k == -1]
        running = sum(len(groups[k]) for k in train_groups)
        shuffled = [k for k in ordered if k != -1]
        rng.shuffle(shuffled)
        quota = int(round(len(idx) * frac))
        test_groups = []
        for key in shuffled:
            if running + len(groups[key]) <= quota:
                train_groups.append(key)
                running += len(groups[key])
            else:
                test_groups.append(key)
        if not test_groups and len(shuffled) > 1:
            test_groups.append(train_groups.pop())
        train = (np.concatenate([groups[k] for k in train_groups])
                 if train_groups else np.empty(0, dtype=int))
        test = (np.concatenate([groups[k] for k in test_groups])
                if test_groups else np.empty(0, dtype=int))
        train_parts.append(train)
        test_parts.append(test)
        per_class[int(cls)] = {
            "groups": int(len(groups)),
            "train_groups": int(len(train_groups)),
            "test_groups": int(len(test_groups)),
            "train_rows": int(len(train)),
            "test_rows": int(len(test)),
        }
    train = np.concatenate(train_parts) if train_parts else np.empty(0, dtype=int)
    test = np.concatenate(test_parts) if test_parts else np.empty(0, dtype=int)
    info = {
        "window_minutes": int(window_minutes),
        "seed": int(seed),
        "train_rows": int(len(train)),
        "test_rows": int(len(test)),
        "per_class": per_class,
    }
    return train.astype(int), test.astype(int), info