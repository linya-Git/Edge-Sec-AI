"""告警采集与流式解析：把日志行变成结构化 Alert，附去重抑制。

只读：不连接告警里的地址、不执行命令、不写回输入文件。
秒级预算：ingest 阶段 <100ms，因此解析是纯字符串/正则，不调用模型。
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass

log = logging.getLogger("edge-secai.ingest")

MAX_ALERT_CHARS = 4000
MAX_ALERTS = 100
DEDUPE_MAX_KEYS = 2048


@dataclass
class Alert:
    index: int
    source: str
    severity: str
    timestamp: str
    message: str
    raw: str

    def text(self) -> str:
        parts = [
            f"序号：{self.index}",
            f"来源：{self.source or '未知'}",
            f"级别：{self.severity or '未知'}",
            f"时间：{self.timestamp or '未知'}",
            f"内容：{self.message}",
        ]
        if self.raw and self.raw.strip() != self.message.strip():
            parts.append(f"原始：{self.raw}")
        return "\n".join(parts)


_SEVERITY_RE = re.compile(
    r"(?i)\b(critical|high|medium|low|error|warn(?:ing)?)\b"
)
_KV_SEVERITY = re.compile(
    r"(?i)[\"']?severity[\"']?\s*[:=]\s*[\"']?(\w+)"
)


def _clip(text: str, limit: int = MAX_ALERT_CHARS) -> str:
    text = text.strip()
    if len(text) <= limit:
        return text
    return text[:limit]


def parse_lines(lines: list[str], *, max_alerts: int = MAX_ALERTS) -> list[Alert]:
    """把文本行解析成 Alert 列表；每行一条，JSON 行优先提取字段。"""
    alerts: list[Alert] = []
    for raw in lines:
        if not raw.strip():
            continue
        if len(alerts) >= max_alerts:
            # 不静默丢弃：批量解析有上限（秒级预算），超出部分必须留痕，避免漏看攻击。
            log.warning(
                "告警数超过单批上限 %d，其余告警被截断；请分批处理或调大 batch_lines",
                max_alerts,
            )
            break
        message, source, severity, timestamp = raw, "", "", ""
        stripped = raw.lstrip()
        if stripped[:1] in ("{", "["):
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    message = str(obj.get("message") or obj.get("msg") or raw)
                    source = str(obj.get("source") or obj.get("agent") or "")
                    severity = str(obj.get("severity") or obj.get("level") or "")
                    timestamp = str(obj.get("timestamp") or obj.get("ts") or "")
            except (ValueError, TypeError):
                pass
        if not severity:
            kv = _KV_SEVERITY.search(raw)
            if kv:
                severity = kv.group(1)
            else:
                sev = _SEVERITY_RE.search(raw)
                severity = sev.group(1).lower() if sev else "unknown"
        alerts.append(
            Alert(
                index=len(alerts) + 1,
                source=source or "unknown",
                severity=severity or "unknown",
                timestamp=timestamp,
                message=_clip(message),
                raw=_clip(raw),
            )
        )
    return alerts


def parse_payload(payload: str, *, max_alerts: int = MAX_ALERTS) -> list[Alert]:
    """解析 JSON 数组 / {"alerts": [...]} / JSONL / 纯文本。"""
    text = (payload or "").strip()
    if not text:
        return []
    if text[:1] == "[":
        try:
            data = json.loads(text)
            if isinstance(data, list):
                lines = [
                    json.dumps(item, ensure_ascii=False) if isinstance(item, dict) else str(item)
                    for item in data
                ]
                return parse_lines(lines, max_alerts=max_alerts)
        except ValueError:
            pass
    if text[:1] == "{":
        try:
            data = json.loads(text)
            if isinstance(data, dict) and isinstance(data.get("alerts"), list):
                lines = [
                    json.dumps(item, ensure_ascii=False) if isinstance(item, dict) else str(item)
                    for item in data["alerts"]
                ]
                return parse_lines(lines, max_alerts=max_alerts)
        except ValueError:
            pass
    return parse_lines(text.splitlines(), max_alerts=max_alerts)


class Deduper:
    """滑动窗口去重：同一来源 + 同一 message 内容只放行一次。

    只对原始 message 取 SHA-256，不保留日志内容；达到键上限先清过期再淘汰。
    """

    def __init__(self, window_seconds: float, *, max_keys: int = DEDUPE_MAX_KEYS) -> None:
        self.window = max(0.0, float(window_seconds))
        self.max_keys = max(1, max_keys)
        self._seen: dict[tuple[str, bytes], tuple[float, int]] = {}

    def should_emit(self, alert: Alert, now: float | None = None) -> tuple[bool, int]:
        if self.window <= 0:
            return True, 0
        now = time.monotonic() if now is None else now
        digest = hashlib.sha256(alert.message.encode("utf-8", "replace")).digest()
        key = (alert.source, digest)
        entry = self._seen.get(key)
        if entry is not None and now - entry[0] <= self.window:
            count = entry[1] + 1
            self._seen[key] = (now, count)
            return False, count
        suppressed = entry[1] if entry else 0
        if len(self._seen) >= self.max_keys:
            self._prune(now)
        self._seen[key] = (now, 0)
        return True, suppressed

    def _prune(self, now: float) -> None:
        expired = [k for k, (ts, _) in self._seen.items() if now - ts > self.window]
        for key in expired:
            del self._seen[key]
        if len(self._seen) >= self.max_keys:
            oldest = sorted(self._seen.items(), key=lambda item: item[1][0])
            for key, _ in oldest[: max(1, len(oldest) // 2)]:
                del self._seen[key]


# 常见凭据字段：进入提示词/日志前掩码，避免令牌明文落盘。
_SECRET_KV = re.compile(
    r"(?i)([\"']?\b(?:access[_-]?token|refresh[_-]?token|client[_-]?secret|"
    r"secret[_-]?key|private[_-]?key|db[_-]?password|session[_-]?token|"
    r"api[_-]?key|password|passwd|pwd|token|secret|credential|authorization)\b[\"']?)"
    r"(\s*[:=]\s*)"
    r"(?!Bearer\b|Basic\b|Digest\b)(\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
_AUTH_SCHEME = re.compile(r"(?i)\b(authorization\s*[:=]\s*)(basic|digest|bearer)\s+[^\s,;]+")
_MASK = "***"


def mask_secrets(text: str) -> str:
    """掩码常见凭据字段值与 Authorization 头；键名保留，值替换为 ***。"""
    if not text:
        return text
    text = _SECRET_KV.sub(lambda m: f"{m.group(1)}{m.group(2)}{_MASK}", text)
    text = _AUTH_SCHEME.sub(lambda m: f"{m.group(1)}{m.group(2)} {_MASK}", text)
    return text


__all__ = [
    "Alert",
    "Deduper",
    "MAX_ALERTS",
    "MAX_ALERT_CHARS",
    "mask_secrets",
    "parse_lines",
    "parse_payload",
]
