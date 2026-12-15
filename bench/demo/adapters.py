"""把评测引擎的输出映射成展示平台契约（PRD §8 D0）。

输入是 `bench.runner.run_bench` 的事件流：`case_result` 事件已剔除标准答案，
只留判定、得分与观测；`bench_end` 事件带汇总指标。映射只做字段搬运与校验，
不改变判定，也不补默认证据等级。
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from bench.demo.contracts import CaseResult, Observed, RunManifest, derive_run_id

# 汇总指标白名单：只搬这些，附带的 team/created_at 等身份字段由 run_id 派生覆盖。
METRIC_KEYS = (
    "score",
    "max_points",
    "percent",
    "cases_total",
    "vulnerable_total",
    "safe_total",
    "hits",
    "line_hits",
    "degraded_hits",
    "misses",
    "false_positives",
    "safe_noise",
    "errors",
    "recall",
    "precision",
    "fpr",
    "degraded_rate",
    "avg_scan_ms",
    "avg_ttft_ms",
    "avg_total_ms",
    "duration_ms",
)


def suite_sha256(path: str | Path) -> str:
    """题库文件内容哈希：同一题库版本得到同一哈希，用于赛季比较。"""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def metrics_from_result(result: dict) -> dict:
    return {key: result[key] for key in METRIC_KEYS if result.get(key) is not None}


def _duration(observed: dict):
    for key in ("total_ms", "scan_ms"):
        value = observed.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return None


def case_results(run_id: str, events: list[dict]) -> list[CaseResult]:
    """`case_result` 事件 → CaseResult；空类型或不认识的观测状态直接报错。"""
    out = []
    for event in events:
        observed = event.get("observed")
        observed = observed if isinstance(observed, dict) else {}
        items = []
        for raw in observed.get("findings") or []:
            if not isinstance(raw, dict):
                continue
            vuln_type = str(raw.get("vuln_type") or "")
            if not vuln_type:
                continue
            items.append(
                Observed(
                    vuln_type=vuln_type,
                    line=int(raw.get("line") or 0),
                    status=str(raw.get("status") or "confirmed").strip().lower(),
                )
            )
        out.append(
            CaseResult(
                run_id=run_id,
                case_id=str(event["id"]),
                outcome=str(event["outcome"]),
                points=int(event["points"]),
                max_points=int(event["max_points"]),
                observed=tuple(items),
                duration_ms=_duration(observed),
            )
        )
    return out


def run_manifest(
    *,
    season_id: str,
    suite: str,
    player_id: str,
    mode: str,
    backend: str,
    dataset_sha256: str = "",
    commit: str = "",
    model: str = "",
    rules: str = "",
    seed: int | None = None,
    generated_at: str = "",
    metrics: dict | None = None,
    evidence_level: str = "",
    caveats: tuple[str, ...] = (),
    reproduce_cmd: str = "",
) -> RunManifest:
    """按派生规则补齐 run_id 后构造 RunManifest。"""
    run_id = derive_run_id(
        season_id=season_id,
        suite=suite,
        dataset_sha256=dataset_sha256,
        commit=commit,
        player_id=player_id,
        mode=mode,
        backend=backend,
        model=model,
        rules=rules,
        seed=seed,
    )
    return RunManifest(
        run_id=run_id,
        season_id=season_id,
        suite=suite,
        dataset_sha256=dataset_sha256,
        commit=commit,
        player_id=player_id,
        mode=mode,
        backend=backend,
        model=model,
        rules=rules,
        seed=seed,
        generated_at=generated_at,
        metrics=metrics or {},
        evidence_level=evidence_level,
        caveats=caveats,
        reproduce_cmd=reproduce_cmd,
    )