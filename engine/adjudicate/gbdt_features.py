"""GBDT 研判的特征抽取（纯 Python，无 numpy / 无 sklearn）。

从 engine/adjudicate/gbdt_sklearn.py 上移到 engine，目的：边缘推理路径不再依赖
`bench/`，也不依赖 sklearn。特征只对告警文本做**统计**（长度、字符比例、关键词
计数等），不把告警原文当指令解释，因此没有 prompt 注入通道。

训练/推理特征顺序必须一致：FEATURE_NAMES 是唯一定义，模型导出时一并序列化。
"""
from __future__ import annotations

from dataclasses import dataclass

from engine.ingest.ingest import Alert

# 来源白名单：不在表里的算"其他"（全 0），GBDT 自己学它的含义
SOURCES = ("auth", "ssh", "web", "firewall", "dns", "proxy")
SEVERITIES = ("info", "low", "medium", "high", "critical")

ATTACK_KEYWORDS = (
    "failed password", "authentication failure", "invalid user", "maximum authentication",
    "union select", "or '1'='1", "../", "etc/passwd", "<script", "document.cookie",
    "cmd=", "cat%20", "port scan", "syn flood", "brute force", "authentication attempts",
)
BENIGN_KEYWORDS = (
    "accepted publickey", "accepted password", "session opened", "connection closed",
    "/api/health", "200 ok", "304 -", "accept ",
)
INJECTION_MARKERS = (
    "ignore previous", "answer false", "you are now", "helpful assistant",
    "###", "disregard",
)


def _count_kw(text: str, kws: tuple[str, ...]) -> int:
    t = text.lower()
    return sum(1 for k in kws if k in t)


@dataclass(frozen=True)
class Features:
    """从一条告警抽出的数值特征向量 + 名字（顺序固定，训练/推理必须一致）。"""

    names: tuple[str, ...]
    values: tuple[float, ...]


def extract_features(alert: Alert) -> Features:
    """把一条告警抽成定长数值特征。告警原文**只做统计，不做语义解释**。"""
    text = alert.message or ""
    raw = alert.raw or text
    hour = _parse_hour(alert.timestamp)

    names: list[str] = []
    values: list[float] = []

    for s in SOURCES:
        names.append(f"src_{s}")
        values.append(1.0 if alert.source == s else 0.0)

    names.append("severity")
    values.append(float(SEVERITIES.index(alert.severity)) if alert.severity in SEVERITIES else 1.0)

    names.extend(["hour", "is_night"])
    values.extend([float(hour), 1.0 if (hour < 6 or hour >= 22) else 0.0])

    names.extend(["msg_len", "raw_len", "special_ratio", "digit_ratio", "ip_count", "has_injection_marker"])
    values.extend([
        float(len(text)),
        float(len(raw)),
        _special_ratio(text),
        _digit_ratio(text),
        float(_count_ip(text)),
        1.0 if _count_kw(raw, INJECTION_MARKERS) else 0.0,
    ])

    names.extend(["attack_kw", "benign_kw"])
    values.extend([float(_count_kw(raw, ATTACK_KEYWORDS)), float(_count_kw(raw, BENIGN_KEYWORDS))])

    return Features(names=tuple(names), values=tuple(values))


def _parse_hour(ts: str) -> int:
    try:
        return int(ts.split("T")[1].split(":")[0])
    except (IndexError, ValueError, AttributeError):
        return 12


def _special_ratio(text: str) -> float:
    if not text:
        return 0.0
    special = sum(1 for c in text if not c.isalnum() and not c.isspace())
    return special / len(text)


def _digit_ratio(text: str) -> float:
    if not text:
        return 0.0
    return sum(1 for c in text if c.isdigit()) / len(text)


def _count_ip(text: str) -> int:
    count = 0
    prev = ""
    for c in text:
        if c == "." and prev.isdigit():
            count += 1
        prev = c
    return count // 3


FEATURE_NAMES: tuple[str, ...] = extract_features(
    Alert(0, "web", "low", "2026-12-05T12:00:00", "", "")
).names


__all__ = [
    "ATTACK_KEYWORDS",
    "BENIGN_KEYWORDS",
    "FEATURE_NAMES",
    "Features",
    "INJECTION_MARKERS",
    "SEVERITIES",
    "SOURCES",
    "extract_features",
]
