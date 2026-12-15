"""D0：用规则层跑题库，落第一份逐题记录（NDJSON；只含元数据，不含源码与答案）。

规则层只做粗筛：Semgrep + Bandit 出候选，静态排除后其余候选一律标「未研判（降级）」，
不调用模型、不执行被扫描代码。因此这一份记录衡量的是「规则层单独作答」的真实水平，
不是模型能力；模型选手要另用 `mode=model` 的后端产出同构记录。

输出目录是运行产物，**不要放进仓库**；文件名为 `<run_id>.ndjson`，同输入重复运行
得到同一 `run_id`、同一内容（生成时间可为同一固定值）。
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bench.demo.adapters import (  # noqa: E402
    case_results,
    metrics_from_result,
    run_manifest,
    suite_sha256,
)
from bench.runner import run_bench  # noqa: E402
from bench.scoring import load_cases  # noqa: E402

DEFAULT_SUITE = ROOT / "bench" / "cases.json"
DEFAULT_MAX_FINDINGS = 3
VULN_POINTS = 12
SAFE_POINTS = 5


def _now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _rules_pipeline(*, max_findings: int = DEFAULT_MAX_FINDINGS):
    """规则层流水线：粗筛 + 静态排除；候选原样标降级，避免假装判过。"""
    from codescan.pipeline import analyze
    from codescan.scanner import Scanner

    scanner = Scanner(scan_dir=tempfile.mkdtemp(prefix="secai-demo-"))

    def judge(vuln_type, snippet):
        return SimpleNamespace(
            verdict=None,
            degraded=True,
            note="规则层未启用模型判定，候选未研判",
            latency_ms=None,
        )

    def pipeline(code, explain=False):
        analysis = analyze(code, scanner=scanner, judge=judge, max_findings=max_findings)
        if analysis.error:
            yield {"event": "error", "message": analysis.error}
            return
        for finding in analysis.findings:
            yield {"event": "finding", "finding": finding}
        yield {"event": "summary", **analysis.summary}

    return pipeline


def subset(payload: dict, limit: int) -> dict:
    """只跑前 N 题时，满分随题目重新计算，不能沿用整卷 2050。"""
    if limit <= 0:
        return payload
    cases = payload["cases"][:limit]
    max_points = sum(VULN_POINTS if case["expected"]["vulnerable"] else SAFE_POINTS for case in cases)
    return {**payload, "cases": cases, "max_points": max_points}


def record(
    payload: dict,
    pipeline,
    *,
    player_id: str,
    out_dir: str | Path,
    mode: str = "builtin",
    backend: str = "cpu",
    season_id: str = "s1",
    suite: str = "cases.json",
    dataset_sha256: str = "",
    commit: str = "",
    model: str = "",
    rules: str = "",
    seed: int | None = None,
    generated_at: str = "",
    evidence_level: str = "",
    caveats: tuple[str, ...] = (),
    reproduce_cmd: str = "",
) -> tuple:
    """跑一遍并写 NDJSON；返回 (manifest, case_results)。"""
    events = list(
        run_bench(
            payload,
            pipeline,
            player_id,
            mode,
            meta={"model": model, "rules": rules, "seed": seed},
        )
    )
    case_events = [event for event in events if event.get("event") == "case_result"]
    end = next((event for event in events if event.get("event") == "bench_end"), None)
    if end is None:
        raise RuntimeError("评测未产生 bench_end，记录不完整")

    manifest = run_manifest(
        season_id=season_id,
        suite=suite,
        player_id=player_id,
        mode=mode,
        backend=backend,
        dataset_sha256=dataset_sha256,
        commit=commit,
        model=model,
        rules=rules,
        seed=seed,
        generated_at=generated_at or _now(),
        metrics=metrics_from_result(end["result"]),
        evidence_level=evidence_level,
        caveats=caveats,
        reproduce_cmd=reproduce_cmd,
    )
    results = case_results(manifest.run_id, case_events)

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{manifest.run_id}.ndjson"
    lines = [json.dumps({"type": "manifest", **manifest.to_dict()}, ensure_ascii=False)]
    lines += [
        json.dumps({"type": "case_result", **item.to_dict()}, ensure_ascii=False)
        for item in results
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return manifest, results


def _summary(results) -> str:
    counts: dict[str, int] = {}
    for item in results:
        counts[item.outcome] = counts.get(item.outcome, 0) + 1
    parts = ", ".join(f"{name} {count}" for name, count in sorted(counts.items()))
    points = sum(item.points for item in results)
    max_points = sum(item.max_points for item in results)
    return f"{len(results)} 题，{points}/{max_points}；{parts}"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="规则层跑题库，落逐题记录（NDJSON，只含元数据）")
    parser.add_argument("--suite", type=Path, default=DEFAULT_SUITE)
    parser.add_argument("--player", required=True, help="选手 id，如 rules")
    parser.add_argument("--out", type=Path, required=True, help="运行产物目录（不要放进仓库）")
    parser.add_argument("--limit", type=int, default=0, help="只跑前 N 题（0 = 全部）")
    parser.add_argument("--max-findings", type=int, default=DEFAULT_MAX_FINDINGS)
    parser.add_argument("--season", default="s1")
    parser.add_argument("--commit", default="")
    parser.add_argument("--evidence-level", default="", help="留空=未标注，不补默认值")
    args = parser.parse_args(argv)

    if not args.suite.exists():
        print(f"错误：找不到题库：{args.suite}", file=sys.stderr)
        return 2
    payload = subset(load_cases(args.suite), args.limit)
    manifest, results = record(
        payload,
        _rules_pipeline(max_findings=args.max_findings),
        player_id=args.player,
        out_dir=args.out,
        season_id=args.season,
        suite=args.suite.name,
        dataset_sha256=suite_sha256(args.suite),
        commit=args.commit,
        evidence_level=args.evidence_level,
        reproduce_cmd=f"python3 -m bench.demo.record --player {args.player} --out {args.out}",
    )
    print(f"run_id {manifest.run_id} · {_summary(results)}")
    print(f"记录：{args.out / (manifest.run_id + '.ndjson')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())