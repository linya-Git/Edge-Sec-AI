"""D1 静态站点构建器：把 D0 逐题记录（NDJSON）渲染成离线可读的评测页。

PRD §9 的约束：`python3 -m bench.demo build --out <目录>`，双击 `index.html` 可用；
只用标准库生成，零外部前端依赖，单页 HTML + 内联资源。本实现刻意不做服务和动画：
页面只含元数据（选手、运行、得分、逐题结果、证据等级），不含源码、标准答案或告警原文。

输入是 `bench.demo.record` 写出的 `<run_id>.ndjson`；构建前逐份过契约校验，
`run_id` 不自洽、case 与 manifest 不匹配、指标与逐题得分对不上都直接报错，不静默修正。
"""
from __future__ import annotations

import argparse
import html
import json
import os
import sys
from collections import Counter
from pathlib import Path

from bench.demo.contracts import CaseResult, RunManifest
from bench.scoring import OUTCOME_LABELS

DEFAULT_TITLE = "祖传漏洞挑战赛 · Sec-AI 评测"
EVIDENCE_LABEL = {"": "未标注", "E3-": "E3-（真实数据，未复核）"}

_CSS = """
:root {
  --bg: #0a0e13; --panel: #121923; --panel-2: #0d131b; --line: #222c39;
  --text: #e9e7e2; --muted: #8a95a4; --accent: #7cc4ff; --gold: #ffd479;
  --ok: #6fe3a1; --warn: #f0c66b; --bad: #f08a8a;
  color-scheme: dark;
}
* { box-sizing: border-box; }
body {
  margin: 0; color: var(--text); line-height: 1.6;
  font-family: system-ui, "Noto Sans CJK SC", "PingFang SC", sans-serif;
  background:
    radial-gradient(1100px 520px at 85% -12%, rgba(79,140,255,.20), transparent 62%),
    radial-gradient(820px 460px at -5% 8%, rgba(124,196,255,.09), transparent 55%),
    var(--bg);
}
a { color: var(--accent); }
.hero { padding: 54px 32px 34px; border-bottom: 1px solid var(--line); }
.hero-inner { max-width: 1120px; margin: 0 auto; }
.eyebrow { font-size: 12px; letter-spacing: .26em; color: var(--accent); text-transform: uppercase; }
h1 { font-size: 38px; line-height: 1.15; margin: 10px 0 8px; letter-spacing: .01em; }
.lede { margin: 0; color: var(--muted); font-size: 14px; }
nav { margin-top: 22px; display: flex; flex-wrap: wrap; gap: 8px; }
nav a { padding: 6px 14px; border: 1px solid var(--line); border-radius: 999px;
        color: var(--text); text-decoration: none; font-size: 13px;
        background: rgba(255,255,255,.02); }
nav a:hover { border-color: var(--accent); color: var(--accent); }
main { max-width: 1120px; margin: 0 auto; padding: 0 32px 56px; }
section { margin-top: 38px; }
.section-head { display: flex; align-items: baseline; gap: 12px; margin-bottom: 12px; }
h2 { font-size: 19px; margin: 0; }
h2::before { content: ""; display: inline-block; width: 4px; height: 16px;
             background: var(--accent); border-radius: 2px; margin-right: 10px;
             vertical-align: -2px; }
h3 { font-size: 15px; margin: 0 0 6px; }
.hint { color: var(--muted); font-size: 12px; }
.fine { color: var(--muted); font-size: 12px; margin: 12px 0 0; }
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
        gap: 14px; margin-top: -20px; }
.kpi { background: linear-gradient(180deg, var(--panel), var(--panel-2));
       border: 1px solid var(--line); border-radius: 14px; padding: 16px 18px; }
.kpi .k { color: var(--muted); font-size: 12px; letter-spacing: .04em; }
.kpi .v { font-size: 26px; font-weight: 600; margin-top: 2px; }
.kpi .v small { font-size: 14px; color: var(--muted); font-weight: 400; }
.kpi .v.sm { font-size: 15px; font-weight: 500; }
.board { display: flex; flex-direction: column; gap: 10px; }
.rank { display: grid; grid-template-columns: 52px 46px 1fr auto; gap: 14px;
        align-items: center; padding: 15px 20px; border: 1px solid var(--line);
        border-radius: 14px; background: linear-gradient(90deg, rgba(255,255,255,.025), var(--panel-2));
        position: relative; overflow: hidden; }
.rank.top { border-color: rgba(255,212,121,.42);
            background: linear-gradient(90deg, rgba(255,212,121,.10), var(--panel-2) 70%); }
.rank-no { font-size: 22px; font-weight: 700; color: var(--muted);
           font-variant-numeric: tabular-nums; }
.rank.top .rank-no { color: var(--gold); }
.rank-body { min-width: 0; }
.rank-top { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.rank-name { font-size: 16px; font-weight: 600; }
.mode, .ev { font-size: 12px; color: var(--muted); border: 1px solid var(--line);
             border-radius: 999px; padding: 1px 9px; }
.ev { color: var(--accent); border-color: rgba(124,196,255,.35); }
.bar { height: 6px; background: #1a222d; border-radius: 999px; margin-top: 10px;
       overflow: hidden; }
.bar span { display: block; height: 100%; border-radius: 999px;
            background: linear-gradient(90deg, #4f8cff, var(--accent)); }
.rank.top .bar span { background: linear-gradient(90deg, #d9a441, var(--gold)); }
.rank-meta { display: flex; flex-wrap: wrap; gap: 14px; margin-top: 9px;
             color: var(--muted); font-size: 12px; }
.rank-meta .run { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
.rank-score { text-align: right; white-space: nowrap; }
.rank-score b { font-size: 21px; font-variant-numeric: tabular-nums; }
.rank-score span { display: block; color: var(--muted); font-size: 12px; }
.arena-empty { display: flex; gap: 18px; align-items: center; border: 1px dashed #3a4555;
               border-radius: 16px; padding: 22px 24px; color: var(--muted);
               background: rgba(255,255,255,.015); }
.arena-mark { font-size: 34px; opacity: .7; }
.arena-empty p { margin: 0; font-size: 13px; }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(240px, 1fr)); gap: 12px; }
.card { background: linear-gradient(180deg, var(--panel), var(--panel-2));
        border: 1px solid var(--line); border-radius: 14px; padding: 15px 18px; }
.card .k { font-size: 12px; color: var(--muted); }
.card .v { font-size: 15px; margin-top: 3px; word-break: break-word; }
.card .v.wrap { font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
                font-size: 12px; word-break: break-all; }
.player .pname { font-size: 18px; font-weight: 600; margin-bottom: 8px; }
.panel { border: 1px solid var(--line); border-radius: 14px; margin-top: 12px;
         background: var(--panel-2); overflow: hidden; }
.panel > summary { padding: 15px 20px; cursor: pointer; font-size: 14px; font-weight: 500;
                   display: flex; justify-content: space-between; align-items: center;
                   list-style: none; }
.panel > summary::-webkit-details-marker { display: none; }
.panel > summary .count { color: var(--muted); font-size: 12px; font-weight: 400; }
.panel > summary::after { content: "展开"; color: var(--accent); font-size: 12px; }
.panel[open] > summary::after { content: "收起"; }
.panel-body { padding: 0 20px 20px; }
.run { border: 1px solid var(--line); border-radius: 10px; margin-top: 10px;
       background: var(--panel); overflow: hidden; }
.run > summary { padding: 11px 15px; cursor: pointer; font-size: 13px; list-style: none; }
.run > summary::-webkit-details-marker { display: none; }
.run > summary::after { content: " +"; color: var(--accent); }
.run[open] > summary::after { content: " −"; }
.run table { margin: 0 0 6px; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
caption { text-align: left; color: var(--muted); font-size: 12px; padding: 8px 15px; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #1c2530;
         vertical-align: top; }
th { color: var(--muted); font-weight: 500; white-space: nowrap; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
tbody tr:last-child td { border-bottom: none; }
.tag { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 12px;
       border: 1px solid #3a4555; white-space: nowrap; }
.tag.ok { background: #12291c; color: var(--ok); border-color: #244d33; }
.tag.warn { background: #322812; color: var(--warn); border-color: #574318; }
.tag.bad { background: #321616; color: var(--bad); border-color: #582323; }
.tag.muted { background: #182029; color: var(--muted); }
footer { border-top: 1px solid var(--line); margin-top: 42px; padding-top: 16px;
         color: #6f7a87; font-size: 12px; }
@media (max-width: 680px) {
  .hero, main { padding-left: 18px; padding-right: 18px; }
  h1 { font-size: 29px; }
  .kpis { margin-top: 20px; }
  .rank { grid-template-columns: 40px 1fr; }
  .rank-score { grid-column: 2; text-align: left; }
  .avatar { display: none; }
}

/* —— 氛围与动效（纯 CSS，prefers-reduced-motion 下全部关闭） —— */
html { scroll-behavior: smooth; }
body { position: relative; }
body::before {
  content: ""; position: fixed; inset: 0; z-index: -2; pointer-events: none;
  background:
    radial-gradient(900px 480px at 75% 0%, rgba(79,140,255,.20), transparent 60%),
    radial-gradient(700px 420px at 10% 20%, rgba(54,211,153,.07), transparent 55%);
}
body::after {
  content: ""; position: fixed; inset: -25%; z-index: -1; pointer-events: none;
  background-image:
    linear-gradient(rgba(124,196,255,.055) 1px, transparent 1px),
    linear-gradient(90deg, rgba(124,196,255,.055) 1px, transparent 1px);
  background-size: 46px 46px;
  -webkit-mask-image: radial-gradient(circle at 50% 0%, #000, transparent 72%);
  mask-image: radial-gradient(circle at 50% 0%, #000, transparent 72%);
  animation: drift 30s linear infinite;
}
@keyframes drift { to { transform: translate3d(46px, 46px, 0); } }
.hero { position: relative; overflow: hidden; background:
  linear-gradient(180deg, rgba(18,25,35,.75), rgba(10,14,19,.2)); }
.hero::before {
  content: ""; position: absolute; width: 560px; height: 560px; right: -140px;
  top: -300px; border-radius: 50%;
  background: radial-gradient(circle, rgba(79,140,255,.38), transparent 64%);
}
.hero::after {
  content: ""; position: absolute; left: 0; right: 0; bottom: 0; height: 1px;
  background: linear-gradient(90deg, transparent, var(--accent), transparent);
  opacity: .5;
}
.hero-inner { position: relative; z-index: 1; }
.eyebrow { display: inline-block; padding: 3px 12px; border: 1px solid rgba(124,196,255,.35);
           border-radius: 999px; background: rgba(124,196,255,.08); }
h1 { background: linear-gradient(92deg, #ffffff, #b9deff 55%, #7cc4ff);
     -webkit-background-clip: text; background-clip: text; color: transparent;
     text-shadow: 0 0 40px rgba(124,196,255,.18); }
nav a { backdrop-filter: blur(4px); transition: border-color .2s, color .2s, transform .2s; }
nav a:hover { transform: translateY(-1px); }
.kpis { position: relative; }
.kpi { transition: transform .2s, border-color .2s; }
.kpi:hover { transform: translateY(-2px); border-color: rgba(124,196,255,.35); }
.kpi .ico { font-size: 16px; opacity: .8; margin-bottom: 4px; display: block; }
.rank { transition: transform .22s, border-color .22s, box-shadow .22s;
        animation: rise .55s cubic-bezier(.2,.8,.2,1) both;
        animation-delay: calc(var(--i, 0) * 70ms); }
.rank:hover { transform: translateY(-2px); border-color: rgba(124,196,255,.4);
              box-shadow: 0 10px 30px rgba(0,0,0,.35); }
.rank.top { box-shadow: 0 0 0 1px rgba(255,212,121,.25), 0 12px 34px rgba(255,180,60,.10); }
@keyframes rise { from { opacity: 0; transform: translateY(12px); } to { opacity: 1; transform: none; } }
.avatar { width: 42px; height: 42px; border-radius: 50%; display: grid; place-items: center;
          font-weight: 700; font-size: 15px; color: #06121f;
          background: linear-gradient(135deg, #9fd4ff, #5fa8e6);
          box-shadow: 0 0 0 3px rgba(124,196,255,.12); flex: none; }
.rank.top .avatar { background: linear-gradient(135deg, #ffe6a6, #e5b451);
                    box-shadow: 0 0 0 3px rgba(255,212,121,.18), 0 0 22px rgba(255,200,90,.25); }
.champ { font-size: 11px; color: #241a04; background: linear-gradient(135deg,#ffe6a6,#e5b451);
         border-radius: 999px; padding: 1px 8px; font-weight: 600; }
.stack { display: flex; height: 6px; margin-top: 9px; border-radius: 999px;
         overflow: hidden; background: #18202a; }
.seg { display: block; height: 100%; transition: filter .2s; }
.seg.hit { background: var(--ok); }
.seg.degraded { background: var(--warn); }
.seg.miss { background: var(--bad); }
.seg.fp { background: #c65f5f; }
.seg.safe { background: #5aa9e6; }
.legend { display: flex; flex-wrap: wrap; gap: 14px; margin-top: 12px;
          color: var(--muted); font-size: 12px; }
.legend i { display: inline-block; width: 9px; height: 9px; border-radius: 3px;
            margin-right: 6px; vertical-align: 0; }
.legend i.hit { background: var(--ok); } .legend i.degraded { background: var(--warn); }
.legend i.miss { background: var(--bad); } .legend i.fp { background: #c65f5f; }
.legend i.safe { background: #5aa9e6; }
.bar span { animation: grow 1.1s cubic-bezier(.2,.8,.2,1) both; transform-origin: left; }
@keyframes grow { from { width: 0; } }
.panel > summary { transition: background .2s; }
.panel > summary:hover { background: rgba(124,196,255,.05); }
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { animation: none !important; transition: none !important; }
  html { scroll-behavior: auto; }
}
"""



class BuildError(ValueError):
    """输入记录不完整或不自洽，拒绝生成站点。"""


def _esc(value) -> str:
    return html.escape(str(value), quote=True)


def _load_json_lines(path: Path) -> list[dict]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise BuildError(f"无法读取 {path}：{exc}") from exc
    docs = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            doc = json.loads(line)
        except json.JSONDecodeError as exc:
            raise BuildError(f"{path}:{lineno} JSON 解析失败：{exc}") from exc
        if not isinstance(doc, dict):
            raise BuildError(f"{path}:{lineno} 记录必须是 JSON 对象")
        docs.append(doc)
    return docs


def load_run_file(path: str | Path) -> tuple[RunManifest, tuple[CaseResult, ...]]:
    """读一份 `<run_id>.ndjson`，过契约校验并检查 manifest 与逐题记录一致。"""
    path = Path(path)
    docs = _load_json_lines(path)
    manifests = [doc for doc in docs if doc.get("type") == "manifest"]
    raw_cases = [doc for doc in docs if doc.get("type") == "case_result"]
    unknown = sorted({str(doc.get("type")) for doc in docs} - {"manifest", "case_result"})
    if unknown:
        raise BuildError(f"{path} 含未知记录类型：{', '.join(unknown)}")
    if len(manifests) != 1:
        raise BuildError(f"{path} 必须恰好含 1 条 manifest，实际 {len(manifests)} 条")
    if not raw_cases:
        raise BuildError(f"{path} 没有逐题记录")

    manifest_payload = {k: v for k, v in manifests[0].items() if k != "type"}
    try:
        manifest = RunManifest.from_dict(manifest_payload)
    except ValueError as exc:
        raise BuildError(f"{path} manifest 校验失败：{exc}") from exc

    cases = []
    seen = set()
    for raw in raw_cases:
        payload = {k: v for k, v in raw.items() if k != "type"}
        try:
            case = CaseResult.from_dict(payload)
        except ValueError as exc:
            raise BuildError(f"{path} 逐题记录校验失败：{exc}") from exc
        if case.run_id != manifest.run_id:
            raise BuildError(
                f"{path} 逐题记录 run_id={case.run_id} 与 manifest {manifest.run_id} 不一致"
            )
        if case.case_id in seen:
            raise BuildError(f"{path} 题目重复：{case.case_id}")
        seen.add(case.case_id)
        cases.append(case)
    ordered = tuple(sorted(cases, key=lambda item: item.case_id))
    _summary(manifest, ordered)  # 读入即核对汇总指标，不等到渲染
    return manifest, ordered


def _summary(manifest: RunManifest, cases: tuple[CaseResult, ...]) -> dict:
    """从逐题记录复算得分，并核对 manifest 自带的汇总指标。"""
    score = sum(case.points for case in cases)
    max_points = sum(case.max_points for case in cases)
    if max_points <= 0:
        raise BuildError(f"{manifest.run_id} 的满分合计为 0")
    metrics = manifest.metrics
    for key, actual in (
        ("score", score),
        ("max_points", max_points),
        ("cases_total", len(cases)),
    ):
        if key in metrics and metrics[key] != actual:
            raise BuildError(
                f"{manifest.run_id} 的 metrics[{key!r}]={metrics[key]!r} "
                f"与逐题记录复算值 {actual!r} 不一致"
            )
    counts = Counter(case.outcome for case in cases)
    return {
        "score": score,
        "max_points": max_points,
        "percent": 100.0 * score / max_points,
        "cases": len(cases),
        "hits": counts["hit"] + counts["hit_line"],
        "degraded": counts["degraded"] + counts["degraded_noise"],
        "misses": counts["miss"],
        "safe": counts["safe"],
        "false_positives": counts["false_positive"],
        "errors": counts["error"],
    }


def _outcome_tag(outcome: str) -> str:
    label = _esc(OUTCOME_LABELS.get(outcome, outcome))
    css = {
        "hit": "ok",
        "hit_line": "ok",
        "safe": "ok",
        "degraded": "warn",
        "degraded_noise": "warn",
        "miss": "bad",
        "false_positive": "bad",
        "error": "bad",
    }.get(outcome, "muted")
    return f'<span class="tag {css}">{label}</span>'


def _status_label(status: str) -> str:
    return {
        "confirmed": "确认",
        "degraded": "降级",
        "false_positive": "误报",
        "dropped": "丢弃",
    }.get(status, status)


def _observed_text(case: CaseResult) -> str:
    if not case.observed:
        return "—"
    return "；".join(
        f"{_esc(item.vuln_type)} · 第 {item.line} 行（{_esc(_status_label(item.status))}）"
        for item in case.observed
    )


def _evidence(level: str) -> str:
    return _esc(EVIDENCE_LABEL.get(level, level or "未标注"))


def _avatar(player: str) -> str:
    text = player.strip()
    return _esc(text[:2].upper() if text.isascii() else text[:1])


_STACK_SEGMENTS = (
    ("hit", "命中"),
    ("degraded", "降级"),
    ("miss", "漏报"),
    ("fp", "误报"),
    ("safe", "安全放行"),
)


def _stack_bar(s: dict) -> str:
    """逐题结果占比条：把命中/降级/漏报/误报/安全放行画成一条堆叠条。"""
    total = s["cases"] or 1
    values = {
        "hit": s["hits"],
        "degraded": s["degraded"],
        "miss": s["misses"],
        "fp": s["false_positives"],
        "safe": s["safe"],
    }
    segments = []
    labels = []
    for key, label in _STACK_SEGMENTS:
        count = values[key]
        labels.append(f"{label}{count}")
        if count:
            width = 100.0 * count / total
            segments.append(
                f'<span class="seg {key}" style="width:{width:.2f}%"></span>'
            )
    return (
        f'<div class="stack" role="img" aria-label="{_esc(" ".join(labels))}">'
        + "".join(segments)
        + "</div>"
    )


def render_site(
    runs: list[tuple[RunManifest, tuple[CaseResult, ...]]],
    *,
    title: str = DEFAULT_TITLE,
) -> str:
    """把若干份运行记录渲染成一个自包含 HTML 页面（确定性，无构建时间）。"""
    if not runs:
        raise BuildError("没有可展示的运行记录")
    summaries = []
    for manifest, cases in runs:
        summaries.append((manifest, cases, _summary(manifest, cases)))
    summaries.sort(
        key=lambda item: (
            -item[2]["percent"],
            -item[2]["score"],
            item[0].player_id,
            item[0].run_id,
        )
    )

    total_cases = sum(s["cases"] for _manifest, _cases, s in summaries)
    best_percent = max(s["percent"] for _manifest, _cases, s in summaries)
    levels: list[str] = []
    for manifest, _cases, _s in summaries:
        label = EVIDENCE_LABEL.get(manifest.evidence_level, manifest.evidence_level or "未标注")
        if label not in levels:
            levels.append(label)

    parts = [
        "<!DOCTYPE html>",
        '<html lang="zh-CN">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{_esc(title)}</title>",
        f"<style>{_CSS}</style>",
        "</head>",
        "<body>",
        '<header class="hero">',
        '<div class="hero-inner">',
        '<div class="eyebrow">SEC-AI · Offline Evaluation</div>',
        f"<h1>{_esc(title)}</h1>",
        '<p class="lede">规则粗筛 · 模型研判 · 逐题留痕。只读、离线、可复现；'
        "页面只含元数据，不含源码、标准答案或告警原文。</p>",
        '<nav aria-label="页面导航">'
        '<a href="#board">考核榜</a>'
        '<a href="#arena">论剑榜</a>'
        '<a href="#players">选手</a>'
        '<a href="#data">数据后台</a>'
        "</nav>",
        "</div>",
        "</header>",
        "<main>",
    ]

    # 概览指标
    parts += [
        '<section class="kpis" aria-label="概览">',
        (
            '<div class="kpi"><span class="ico" aria-hidden="true">▣</span>'
            f'<div class="k">运行记录</div><div class="v">{len(summaries)}</div></div>'
        ),
        (
            '<div class="kpi"><span class="ico" aria-hidden="true">◈</span>'
            f'<div class="k">逐题记录</div><div class="v">{total_cases}</div></div>'
        ),
        (
            '<div class="kpi"><span class="ico" aria-hidden="true">◎</span>'
            '<div class="k">最高得分率</div>'
            f'<div class="v">{best_percent:.1f}<small>%</small></div></div>'
        ),
        (
            '<div class="kpi"><span class="ico" aria-hidden="true">✦</span>'
            '<div class="k">证据等级</div>'
            f'<div class="v sm">{_esc(" / ".join(levels))}</div></div>'
        ),
        "</section>",
    ]

    # 考核榜：名次卡片 + 结果构成条
    parts += [
        '<section id="board">',
        '<div class="section-head"><h2>考核榜</h2><span class="hint">按得分率排序</span></div>',
        '<div class="board">',
    ]
    for rank, (manifest, _cases, s) in enumerate(summaries, start=1):
        top = " top" if rank == 1 else ""
        champion = '<span class="champ">冠军</span>' if rank == 1 else ""
        parts += [
            f'<article class="rank{top}" style="--i:{rank}">',
            f'<div class="rank-no">{rank:02d}</div>',
            f'<div class="avatar" aria-hidden="true">{_avatar(manifest.player_id)}</div>',
            '<div class="rank-body">',
            '<div class="rank-top">',
            f'<span class="rank-name">{_esc(manifest.player_id)}</span>',
            f'<span class="mode">{_esc(manifest.mode)} / {_esc(manifest.backend)}</span>',
            f'<span class="ev">{_evidence(manifest.evidence_level)}</span>',
            champion,
            "</div>",
            _stack_bar(s),
            '<div class="rank-meta">',
            f'<span>命中 {s["hits"]}</span>',
            f'<span>降级 {s["degraded"]}</span>',
            f'<span>漏报 {s["misses"]}</span>',
            f'<span>误报 {s["false_positives"]}</span>',
            f'<span>安全放行 {s["safe"]}</span>',
            f'<span class="run">{_esc(manifest.run_id)}</span>',
            "</div>",
            "</div>",
            '<div class="rank-score">',
            f'<b>{s["percent"]:.1f}%</b>',
            f'<span>{s["score"]} / {s["max_points"]}</span>',
            "</div>",
            "</article>",
        ]
    parts += ["</div>"]
    parts += [
        '<div class="legend" aria-hidden="true">'
        '<span><i class="hit"></i>命中</span>'
        '<span><i class="degraded"></i>降级</span>'
        '<span><i class="miss"></i>漏报</span>'
        '<span><i class="fp"></i>误报</span>'
        '<span><i class="safe"></i>安全放行</span>'
        "</div>",
        '<p class="fine">合成题库只作回归门禁，不进主擂台排名；证据等级原样展示，'
        "未标注不补默认值。</p>",
        "</section>",
    ]

    # 论剑榜：没有真实 CVE 案例级对局时明确留空，不用合成题冒充。
    parts += [
        '<section id="arena">',
        '<div class="section-head"><h2>论剑榜</h2><span class="hint">挑战制 · 演示口径</span></div>',
        '<div class="arena-empty">',
        '<div class="arena-mark" aria-hidden="true">⚔</div>',
        "<div>",
        "<h3>暂无真实 CVE 案例级对局</h3>",
        "<p>论剑榜只接受真实集案例级对局，不与考核榜混排。接入真实集后按案例得分与"
        "修复版判定单独展示；合成题不冒充。</p>",
        "</div>",
        "</div>",
        "</section>",
    ]

    # 选手
    players: dict[str, list[RunManifest]] = {}
    for manifest, _cases, _s in summaries:
        players.setdefault(manifest.player_id, []).append(manifest)
    parts += [
        '<section id="players">',
        '<div class="section-head"><h2>选手</h2><span class="hint">按 id 排序</span></div>',
        '<div class="grid">',
    ]
    for player_id, manifests in sorted(players.items()):
        first = manifests[0]
        parts += [
            '<div class="card player">',
            f'<div class="pname">{_esc(player_id)}</div>',
            f'<div class="k">运行数</div><div class="v">{len(manifests)}</div>',
            (
                '<div class="k">模式 / 后端</div>'
                f'<div class="v">{_esc(first.mode)} / {_esc(first.backend)}</div>'
            ),
            f'<div class="k">模型</div><div class="v">{_esc(first.model or "—")}</div>',
            f'<div class="k">规则</div><div class="v">{_esc(first.rules or "—")}</div>',
            "</div>",
        ]
    parts += ["</div>", "</section>"]

    # 数据后台：逐题结果与证据台账默认收起，避免首页过载
    parts += [
        '<section id="data">',
        '<div class="section-head"><h2>数据后台</h2><span class="hint">默认收起 · 只读</span></div>',
        '<p class="fine">逐题结果与证据台账在这里收起显示；展开不改变任何数据。</p>',
        (
            '<details class="panel" id="cases">'
            f'<summary>题库与逐题结果<span class="count">{len(summaries)} 份运行 · '
            f'{total_cases} 题</span></summary>'
            '<div class="panel-body">'
        ),
    ]
    for manifest, cases, s in summaries:
        parts += [
            f'<details class="run" id="{_esc(manifest.run_id)}">',
            (
                f"<summary>{_esc(manifest.player_id)} · {_esc(manifest.run_id)} · "
                f'{s["cases"]} 题 · {s["score"]}/{s["max_points"]}</summary>'
            ),
            "<table>",
            f'<caption>{_esc(manifest.run_id)} 逐题结果（不含标准答案）</caption>',
            "<thead><tr>"
            '<th scope="col">题目</th><th scope="col">结果</th>'
            '<th scope="col" class="num">得分</th><th scope="col" class="num">满分</th>'
            '<th scope="col">观测</th><th scope="col" class="num">耗时</th>'
            "</tr></thead><tbody>",
        ]
        for case in cases:
            duration = "—" if case.duration_ms is None else f"{case.duration_ms} ms"
            parts.append(
                "<tr>"
                f"<td>{_esc(case.case_id)}</td>"
                f"<td>{_outcome_tag(case.outcome)}</td>"
                f'<td class="num">{case.points}</td>'
                f'<td class="num">{case.max_points}</td>'
                f"<td>{_observed_text(case)}</td>"
                f'<td class="num">{duration}</td>'
                "</tr>"
            )
        parts += ["</tbody>", "</table>", "</details>"]
    parts += ["</div>", "</details>"]

    parts += [
        (
            '<details class="panel" id="evidence">'
            f'<summary>证据台账<span class="count">{len(summaries)} 份运行</span></summary>'
            '<div class="panel-body"><div class="grid">'
        ),
    ]
    for manifest, _cases, _s in summaries:
        caveats = "<br>".join(_esc(item) for item in manifest.caveats) or "—"
        command = (
            f'<div class="v wrap"><code>{_esc(manifest.reproduce_cmd)}</code></div>'
            if manifest.reproduce_cmd
            else '<div class="v">—</div>'
        )
        parts += [
            '<div class="card">',
            f'<div class="k">运行</div><div class="v wrap">{_esc(manifest.run_id)}</div>',
            (
                f'<div class="k">赛季 / 题库</div>'
                f'<div class="v">{_esc(manifest.season_id)} / {_esc(manifest.suite)}</div>'
            ),
            (
                f'<div class="k">数据集 SHA-256</div>'
                f'<div class="v wrap">{_esc(manifest.dataset_sha256 or "—")}</div>'
            ),
            f'<div class="k">生成时间</div><div class="v">{_esc(manifest.generated_at or "—")}</div>',
            f'<div class="k">证据等级</div><div class="v">{_evidence(manifest.evidence_level)}</div>',
            f'<div class="k">复现命令</div>{command}',
            f'<div class="k">注意事项</div><div class="v">{caveats}</div>',
            "</div>",
        ]
    parts += ["</div></div>", "</details>", "</section>"]

    parts += [
        "<footer>",
        "由 <code>python3 -m bench.demo build</code> 生成 · 只读 · 无服务 · 无外部前端依赖",
        "</footer>",
        "</main>",
        "</body>",
        "</html>",
    ]
    return "\n".join(parts) + "\n"

def _write(path: Path, text: str) -> None:
    """写入站点文件：不跟随符号链接，0640，允许覆盖上一次构建。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    fd = os.open(path, flags, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)


def collect_runs(data_dirs, run_files) -> list[tuple[RunManifest, tuple[CaseResult, ...]]]:
    paths: list[Path] = [Path(item) for item in run_files]
    for raw in data_dirs:
        directory = Path(raw)
        if not directory.is_dir():
            raise BuildError(f"数据目录不存在：{directory}")
        found = sorted(directory.glob("run-*.ndjson"))
        if not found:
            raise BuildError(f"数据目录里没有 run-*.ndjson：{directory}")
        paths.extend(found)
    if not paths:
        raise BuildError("没有输入：用 --data 或 --run 指定逐题记录")

    runs = []
    seen: set[str] = set()
    for path in paths:
        manifest, cases = load_run_file(path)
        if manifest.run_id in seen:
            raise BuildError(f"同一 run_id 被重复提供：{manifest.run_id}")
        seen.add(manifest.run_id)
        runs.append((manifest, cases))
    return runs


def build(data_dirs=(), run_files=(), *, out_dir: str | Path, title: str = DEFAULT_TITLE) -> Path:
    runs = collect_runs(data_dirs, run_files)
    page = render_site(runs, title=title)
    target = Path(out_dir) / "index.html"
    _write(target, page)
    return target


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="把 D0 逐题记录构建成离线静态评测页（index.html）"
    )
    parser.add_argument("--data", action="append", default=[], metavar="DIR",
                        help="包含 run-*.ndjson 的目录，可重复")
    parser.add_argument("--run", action="append", default=[], metavar="PATH",
                        help="显式指定一份 run NDJSON，可重复")
    parser.add_argument("--out", type=Path, required=True, help="站点输出目录")
    parser.add_argument("--title", default=DEFAULT_TITLE, help="页面标题")
    args = parser.parse_args(argv)
    try:
        target = build(args.data, args.run, out_dir=args.out, title=args.title)
    except (BuildError, OSError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    print(f"站点：{target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())