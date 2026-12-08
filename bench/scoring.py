"""评测基准的题库加载、类型归一化与评分。

评分规则（满分 = 漏洞题 × 12 + 安全题 × 5；当前题库 200 道 = 150 × 12 + 50 × 5 = 2050）：

漏洞题
  - 命中且漏洞类型正确：+10
  - 命中行号误差 ≤ 1 行：再 +2
  - 只拿到降级告警（LLM 超时/熔断）：+3
  - 漏报：0

安全题
  - 没有确认告警：+5
  - 出现确认告警（误报）：-5
  - 只有降级告警（未研判噪声）：-2

所有函数都是纯函数，便于单测；不依赖 Docker / Ollama。
"""
from __future__ import annotations

import json
import re
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_CASES_PATH = BASE_DIR / "bench" / "cases.json"
TEMPLATES_PATH = BASE_DIR / "codescan" / "templates.json"

VULN_BASE = 10
LINE_BONUS = 2
DEGRADED_CREDIT = 3
SAFE_CLEAN = 5
FALSE_POSITIVE = -5
SAFE_DEGRADED = -2

OUTCOME_LABELS = {
    "hit_line": "命中（行号正确）",
    "hit": "命中",
    "degraded": "降级命中",
    "miss": "漏报",
    "safe": "正确放行",
    "false_positive": "误报",
    "degraded_noise": "降级噪声",
    "error": "执行错误",
}

_ALIASES: dict[str, str] | None = None


def _aliases() -> dict[str, str]:
    """把模板里的别名（英文名、CWE、规则 ID）映射到统一的中文漏洞类型。"""
    global _ALIASES
    if _ALIASES is not None:
        return _ALIASES

    mapping: dict[str, str] = {}
    try:
        data = json.loads(TEMPLATES_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = []

    for item in data if isinstance(data, list) else []:
        canonical = str(item.get("vuln_type") or "").strip()
        if not canonical:
            continue
        mapping[canonical.lower()] = canonical
        for alias in item.get("aliases") or []:
            mapping[str(alias).strip().lower()] = canonical
        if item.get("id"):
            mapping[str(item["id"]).strip().lower()] = canonical

    _ALIASES = mapping
    return mapping


def normalize_type(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    aliases = _aliases()
    hit = aliases.get(text.lower())
    if hit:
        return hit
    compact = re.sub(r"\s+", "", text).lower()
    for key, canonical in aliases.items():
        if re.sub(r"\s+", "", key) == compact:
            return canonical
    return text


def load_cases(path: str | Path | None = None) -> dict:
    """读取并校验题库。返回完整 payload（含 expected，服务端使用）。"""
    target = Path(path) if path else DEFAULT_CASES_PATH
    payload = json.loads(target.read_text(encoding="utf-8"))
    cases = payload.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("题库为空或格式不正确")

    seen: set[str] = set()
    max_points = 0
    for case in cases:
        case_id = str(case.get("id") or "").strip()
        if not case_id or case_id in seen:
            raise ValueError(f"用例 ID 缺失或重复：{case_id!r}")
        seen.add(case_id)
        if not str(case.get("code") or "").strip():
            raise ValueError(f"{case_id} 缺少代码")
        expected = case.get("expected")
        if not isinstance(expected, dict) or "vulnerable" not in expected:
            raise ValueError(f"{case_id} 缺少 expected.vulnerable")
        if expected["vulnerable"]:
            if not expected.get("vuln_type") or not isinstance(expected.get("line"), int):
                raise ValueError(f"{case_id} 漏洞题必须给出 vuln_type 与 line")
            max_points += VULN_BASE + LINE_BONUS
        else:
            max_points += SAFE_CLEAN

    payload["scoring"] = {
        "vulnerable": {
            "base": VULN_BASE,
            "line_bonus": LINE_BONUS,
            "degraded_credit": DEGRADED_CREDIT,
        },
        "safe": {
            "clean": SAFE_CLEAN,
            "false_positive": FALSE_POSITIVE,
            "degraded_noise": SAFE_DEGRADED,
        },
        "max_points": max_points,
    }
    payload["max_points"] = max_points
    return payload


def public_cases(payload: dict) -> list[dict]:
    """给前端的题库：隐藏 expected / rationale，避免泄题。"""
    keys = ("id", "title", "difficulty", "language", "code")
    return [{key: case.get(key) for key in keys} for case in payload["cases"]]


def _normalize_findings(findings: list[dict]) -> list[dict]:
    normalized: list[dict] = []
    for raw in findings or []:
        if not isinstance(raw, dict):
            continue
        try:
            line = int(raw.get("line") or 0)
        except (TypeError, ValueError):
            line = 0
        status = str(raw.get("status") or "confirmed").strip().lower()
        if status not in {"confirmed", "degraded", "false_positive", "dropped"}:
            status = "confirmed"
        normalized.append(
            {
                "vuln_type": normalize_type(raw.get("vuln_type")),
                "line": line,
                "status": status,
            }
        )
    return normalized


def score_case(case: dict, findings: list[dict]) -> dict:
    """对单道题打分。findings 形如 [{vuln_type, line, status}]。"""
    expected = case["expected"]
    observed = _normalize_findings(findings)
    confirmed = [f for f in observed if f["status"] == "confirmed"]
    degraded = [f for f in observed if f["status"] == "degraded"]

    line_error: int | None = None
    matched_type = ""

    if expected["vulnerable"]:
        want = normalize_type(expected["vuln_type"])
        matched_type = want

        wanted = [f for f in confirmed if f["vuln_type"] == want]
        if wanted:
            # 同一类型可能报在多行，取离标准答案最近的一条计分
            hit = min(wanted, key=lambda f: abs(f["line"] - int(expected["line"])))
            line_error = abs(hit["line"] - int(expected["line"]))
            if line_error <= 1:
                points, outcome = VULN_BASE + LINE_BONUS, "hit_line"
            else:
                points, outcome = VULN_BASE, "hit"
            detail = f"命中 {want}（第 {hit['line']} 行，误差 {line_error} 行）"
        else:
            wanted = [f for f in degraded if f["vuln_type"] == want]
            if wanted:
                hit = min(wanted, key=lambda f: abs(f["line"] - int(expected["line"])))
                line_error = abs(hit["line"] - int(expected["line"]))
                points, outcome = DEGRADED_CREDIT, "degraded"
                detail = f"只拿到 {want} 的降级告警（LLM 超时/熔断），未完成研判"
            else:
                points, outcome = 0, "miss"
                detail = f"漏报：没有报出 {want}"
    else:
        if confirmed:
            points, outcome = FALSE_POSITIVE, "false_positive"
            detail = f"误报：安全代码被确认了 {len(confirmed)} 条告警"
        elif degraded:
            points, outcome = SAFE_DEGRADED, "degraded_noise"
            detail = f"降级噪声：安全代码出现 {len(degraded)} 条未研判告警"
        else:
            points, outcome = SAFE_CLEAN, "safe"
            detail = "正确放行：没有产生告警"

    return {
        "id": case["id"],
        "title": case.get("title", ""),
        "difficulty": case.get("difficulty", ""),
        "points": points,
        "max_points": (VULN_BASE + LINE_BONUS) if expected["vulnerable"] else SAFE_CLEAN,
        "outcome": outcome,
        "outcome_label": OUTCOME_LABELS[outcome],
        "detail": detail,
        "expected": expected,
        "observed": observed,
        "line_error": line_error,
        "matched_type": matched_type,
        "flagged": bool(confirmed),
        "findings_count": len(confirmed) + len(degraded),
        "degraded_count": len(degraded),
    }


def aggregate(results: list[dict], max_points: int) -> dict:
    """汇总整卷指标。"""
    vulnerable = [r for r in results if r["expected"]["vulnerable"]]
    safe = [r for r in results if not r["expected"]["vulnerable"]]

    hits = sum(1 for r in vulnerable if r["outcome"] in ("hit", "hit_line"))
    line_hits = sum(1 for r in vulnerable if r["outcome"] == "hit_line")
    degraded_hits = sum(1 for r in vulnerable if r["outcome"] == "degraded")
    misses = sum(1 for r in vulnerable if r["outcome"] == "miss")
    false_positives = sum(1 for r in safe if r["outcome"] == "false_positive")
    safe_noise = sum(1 for r in safe if r["outcome"] == "degraded_noise")
    errors = sum(1 for r in results if r["outcome"] == "error")

    flagged_cases = sum(1 for r in results if r["flagged"])
    total_findings = sum(r["findings_count"] for r in results)
    total_degraded = sum(r["degraded_count"] for r in results)

    score = sum(r["points"] for r in results)
    percent = (score / max_points * 100) if max_points else 0.0

    def _avg(key: str) -> int | None:
        values = []
        for result in results:
            observed = result.get("observed")
            if not isinstance(observed, dict):
                continue
            value = observed.get(key)
            if isinstance(value, (int, float)):
                values.append(value)
        return round(sum(values) / len(values)) if values else None

    return {
        "score": score,
        "max_points": max_points,
        "percent": round(percent, 1),
        "cases_total": len(results),
        "vulnerable_total": len(vulnerable),
        "safe_total": len(safe),
        "hits": hits,
        "line_hits": line_hits,
        "degraded_hits": degraded_hits,
        "misses": misses,
        "false_positives": false_positives,
        "safe_noise": safe_noise,
        "errors": errors,
        "recall": round(hits / len(vulnerable), 3) if vulnerable else 0.0,
        "precision": round(hits / flagged_cases, 3) if flagged_cases else 1.0,
        "fpr": round(false_positives / len(safe), 3) if safe else 0.0,
        "degraded_rate": (
            round(total_degraded / total_findings, 3) if total_findings else 0.0
        ),
        "avg_scan_ms": _avg("scan_ms"),
        "avg_ttft_ms": _avg("ttft_ms"),
        "avg_total_ms": _avg("total_ms"),
    }
