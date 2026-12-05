"""评测排行榜持久化：每个评测名称保留最好成绩，按得分降序、耗时升序排列。"""
from __future__ import annotations

import json
import logging
import math
import os
import tempfile
import threading
from pathlib import Path

log = logging.getLogger("secai.bench")

MODES = ("builtin", "model", "endpoint")


def _as_int(value, minimum: int = 0) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= minimum else None
    if isinstance(value, float) and value.is_integer():
        return int(value) if value >= minimum else None
    return None


def _as_float(value, low: float = 0.0, high: float | None = None) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if not math.isfinite(number) or number < low:
        return None
    if high is not None and number > high:
        return None
    return round(number, 3)


def _as_text(value, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip()[:limit]


def _entry(raw: dict) -> dict | None:
    """把任意来源的条目收敛成固定字段与类型；非法条目返回 None。"""
    if not isinstance(raw, dict):
        return None
    team = _as_text(raw.get("team"), 32)
    score = _as_int(raw.get("score"))
    if not team or score is None:
        return None
    mode = raw.get("mode") if raw.get("mode") in MODES else "builtin"
    return {
        "team": team,
        "mode": mode,
        "score": score,
        "max_points": _as_int(raw.get("max_points"), 1),
        "percent": _as_float(raw.get("percent"), 0.0, 100.0),
        "recall": _as_float(raw.get("recall"), 0.0, 1.0),
        "precision": _as_float(raw.get("precision"), 0.0, 1.0),
        "fpr": _as_float(raw.get("fpr"), 0.0, 1.0),
        "degraded_rate": _as_float(raw.get("degraded_rate"), 0.0, 1.0),
        "avg_ttft_ms": _as_int(raw.get("avg_ttft_ms")),
        "avg_total_ms": _as_int(raw.get("avg_total_ms")),
        "duration_ms": _as_int(raw.get("duration_ms")),
        "model": _as_text(raw.get("model"), 64),
        "rules": _as_int(raw.get("rules")),
        "seed": _as_int(raw.get("seed")),
        "created_at": _as_text(raw.get("created_at"), 40),
        "cases_total": _as_int(raw.get("cases_total")),
        "hits": _as_int(raw.get("hits")),
        "line_hits": _as_int(raw.get("line_hits")),
        "degraded_hits": _as_int(raw.get("degraded_hits")),
        "misses": _as_int(raw.get("misses")),
        "false_positives": _as_int(raw.get("false_positives")),
    }


def _sort_key(entry: dict):
    avg = entry.get("avg_total_ms")
    return (
        -int(entry.get("score") or 0),
        avg if isinstance(avg, (int, float)) else 10**9,
        str(entry.get("created_at") or ""),
    )


class Leaderboard:
    def __init__(self, path: str | Path, limit: int = 50) -> None:
        self.path = Path(path)
        self.limit = int(limit)
        self._lock = threading.Lock()

    def _read(self) -> list[dict]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return []
        except (OSError, ValueError) as exc:
            log.warning("排行榜读取失败，按空榜处理：%s", exc)
            return []
        entries = data.get("entries") if isinstance(data, dict) else data
        if not isinstance(entries, list):
            return []
        cleaned = [_entry(e) for e in entries]
        return [e for e in cleaned if e is not None][: self.limit]

    def _write(self, entries: list[dict]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        body = json.dumps(
            {"version": 1, "entries": entries}, ensure_ascii=False, indent=2
        )
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), prefix=".board-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(body + "\n")
            os.replace(tmp, self.path)
            try:
                # 只有服务用户可写，组内只读；旧版本曾写成 0666。
                os.chmod(self.path, 0o640)
            except OSError:
                pass
        finally:
            if os.path.exists(tmp):
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    def list(self) -> list[dict]:
        with self._lock:
            return sorted(self._read(), key=_sort_key)

    def submit(self, result: dict) -> tuple[int | None, bool, list[dict]]:
        """写入一条成绩，返回 (名次, 是否该名称最好成绩, 最新榜单)。"""
        with self._lock:
            entries = self._read()
            entry = _entry(result)
            if entry is None:
                log.warning("忽略无效评测成绩：%r", result)
                return None, False, sorted(entries, key=_sort_key)
            team = entry["team"]
            current = next((e for e in entries if e.get("team") == team), None)

            personal_best = current is None or _sort_key(entry) <= _sort_key(current)
            if personal_best:
                entries = [e for e in entries if e.get("team") != team]
                entries.append(entry)

            entries = sorted(entries, key=_sort_key)[: self.limit]
            self._write(entries)

            rank = next(
                (i for i, e in enumerate(entries, start=1) if e.get("team") == team),
                None,
            )
            return rank, personal_best, entries
