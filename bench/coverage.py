"""覆盖评测台：按域汇总已有评测报告与规则门禁（只读，不重跑模型）。

回答「每个域现在有什么证据」：把仓库里已提交的评测报告 JSON 与两条规则
门禁汇总成一张表，指标直接取报告里的数字，不在这里二次计算或手工维护。
域覆盖状态与五件套判定仍以 docs/能力覆盖矩阵.md 为准，本脚本只汇总证据。

用法：
    python3 -m bench.coverage
    python3 -m bench.coverage --no-gates --out-md /tmp/cov.md --out-json /tmp/cov.json
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

REAL = ROOT / "bench" / "real"
DEFAULT_OUT_MD = ROOT / "bench" / "coverage_report.md"
DEFAULT_OUT_JSON = ROOT / "bench" / "coverage_report.json"


def _pct(value) -> str:
    if value is None:
        return "—"
    return f"{value * 100:.1f}%"


def csic_domain(rules: dict, gbdt: dict) -> dict:
    summary = rules.get("summary") or {}
    scenario = gbdt.get("dedup_no_generator_fingerprint") or {}
    g = scenario.get("gbdt") or {}
    ro = scenario.get("rule_only") or {}
    val = (scenario.get("val_selected") or {}).get("test") or {}
    return {
        "domain": "Web/日志（请求文本）",
        "dataset": "CSIC 2010",
        "evidence_level": rules.get("evidence_level") or gbdt.get("evidence_level"),
        "sources": [
            "bench/real/csic_rules_report.md",
            "bench/real/csic_gbdt_report.md",
            "bench/real/csic_bucket_report.md",
        ],
        "rule_count": rules.get("rule_count"),
        "rules_fingerprint": rules.get("rules_fingerprint"),
        "metrics": {
            "rule_signal_hit_rate": summary.get("attack_signal_hit_rate"),
            "rule_benign_fpr": summary.get("benign_false_positive_rate"),
            "rule_recall_dedup": ro.get("recall"),
            "gbdt_recall": g.get("recall"),
            "gbdt_fpr": g.get("fpr"),
            "gbdt_auc": g.get("auc"),
            "gbdt_val_selected_recall": val.get("recall"),
            "gbdt_val_selected_fpr": val.get("fpr"),
        },
        "caveat": "单应用单年代；规则误报来自凭证暴露噪音类；不可外推生产",
    }


def gym_domain(report: dict) -> dict:
    rule = report.get("rule") or {}
    modes = (report.get("summary") or {}).get("modes") or {}
    hybrid = modes.get("hybrid") or {}
    return {
        "domain": "主机/端点（日志 + eBPF）",
        "dataset": "Security-Gym 7 天流（留一小时交叉验证 7 折）",
        "evidence_level": "E3-",
        "sources": ["bench/real/security-gym-report.md"],
        "rule_count": None,
        "rules_fingerprint": None,
        "metrics": {
            "n_events": (report.get("slice") or {}).get("n"),
            "rule_recall": rule.get("recall"),
            "rule_fpr": rule.get("false_positive_rate"),
            "gbdt_hybrid_recall": hybrid.get("recall"),
            "gbdt_hybrid_fpr": hybrid.get("fpr"),
        },
        "caveat": "标签非人工复核；跨小时校准不迁移",
    }


def cic_domain(report: dict) -> dict:
    metrics = report.get("metrics_test") or {}
    return {
        "domain": "网络（flow 数值特征）",
        "dataset": "CSE-CIC-IDS2018（首日文件）",
        "evidence_level": report.get("evidence_level") or "E3-",
        "sources": ["bench/real/ids_report.md"],
        "rule_count": None,
        "rules_fingerprint": None,
        "metrics": {
            "recall": metrics.get("recall"),
            "fpr": metrics.get("false_positive_rate"),
            "accuracy": metrics.get("accuracy"),
        },
        "caveat": "数值 flow 形态，不是文本检测层；覆盖的攻击类有限",
    }


def code_domain(gate: dict | None, report_present: bool) -> dict:
    gate = gate or {}
    return {
        "domain": "代码/供应链（SAST 粗筛）",
        "dataset": "真实 CVE 修复对（弱标签）+ 规则固定集",
        "evidence_level": "E2/E3-（弱标签）",
        "sources": ["bench/real/report.md", "bench/codescan_gate.py"],
        "rule_count": gate.get("rule_count"),
        "rules_fingerprint": gate.get("fingerprint"),
        "metrics": {
            "gate_ok": gate.get("ok"),
            "gate_cases": gate.get("case_count"),
            "gate_passed": gate.get("passed"),
            "cve_report_present": report_present,
        },
        "caveat": "真实 CVE 集为候选级弱标签，未逐条人工复核；模型降噪未验证",
    }


def inventory_domain(gate: dict | None) -> dict:
    gate = gate or {}
    return {
        "domain": "OT/医疗设备（被动快照）",
        "dataset": "合成被动快照固定集",
        "evidence_level": "E2（合成）",
        "sources": ["bench/inventory_gate.py"],
        "rule_count": gate.get("rule_count"),
        "rules_fingerprint": gate.get("fingerprint"),
        "metrics": {
            "gate_ok": gate.get("ok"),
            "gate_cases": gate.get("case_count"),
            "gate_passed": gate.get("passed"),
        },
        "caveat": "固定集合成样例，无真实医院设备快照；只防回退，不主动探测",
    }


def flow_domain(gate: dict | None) -> dict:
    gate = gate or {}
    return {
        "domain": "网络（流快照规则）",
        "dataset": "合成网络流快照固定集",
        "evidence_level": "E2（合成）",
        "sources": ["bench/flow_gate.py"],
        "rule_count": gate.get("rule_count"),
        "rules_fingerprint": gate.get("fingerprint"),
        "metrics": {
            "gate_ok": gate.get("ok"),
            "gate_cases": gate.get("case_count"),
            "gate_passed": gate.get("passed"),
        },
        "caveat": "固定集合成样例，无真实流量快照；只防回退，不抓包、不主动探测",
    }


def cloud_domain(gate: dict | None) -> dict:
    gate = gate or {}
    return {
        "domain": "云/容器/K8s（配置快照规则）",
        "dataset": "合成云资源配置快照固定集",
        "evidence_level": "E2（合成）",
        "sources": ["bench/cloud_gate.py"],
        "rule_count": gate.get("rule_count"),
        "rules_fingerprint": gate.get("fingerprint"),
        "metrics": {
            "gate_ok": gate.get("ok"),
            "gate_cases": gate.get("case_count"),
            "gate_passed": gate.get("passed"),
        },
        "caveat": "固定集合成样例，无真实云导出；只防回退，不调用云 API、不改配置",
    }


def web_domain(gate: dict | None) -> dict:
    gate = gate or {}
    return {
        "domain": "Web（访问日志快照规则）",
        "dataset": "合成 Web 访问日志快照固定集",
        "evidence_level": "E2（合成）",
        "sources": ["bench/web_gate.py"],
        "rule_count": gate.get("rule_count"),
        "rules_fingerprint": gate.get("fingerprint"),
        "metrics": {
            "gate_ok": gate.get("ok"),
            "gate_cases": gate.get("case_count"),
            "gate_passed": gate.get("passed"),
        },
        "caveat": "固定集合成样例，无真实访问日志；只防回退，不抓包、不主动探测",
    }


def host_domain(gate: dict | None) -> dict:
    gate = gate or {}
    return {
        "domain": "主机/端点（主机快照规则）",
        "dataset": "合成主机快照固定集",
        "evidence_level": "E2（合成）",
        "sources": ["bench/host_gate.py"],
        "rule_count": gate.get("rule_count"),
        "rules_fingerprint": gate.get("fingerprint"),
        "metrics": {
            "gate_ok": gate.get("ok"),
            "gate_cases": gate.get("case_count"),
            "gate_passed": gate.get("passed"),
        },
        "caveat": "固定集合成样例，无真实主机快照；只防回退，不连主机、不执行命令",
    }


def falco_domain(gate: dict | None) -> dict:
    gate = gate or {}
    return {
        "domain": "主机/端点（Falco 运行时告警归类）",
        "dataset": "合成 Falco JSONL 告警固定集",
        "evidence_level": "E2（合成）",
        "sources": ["bench/falco_gate.py"],
        "rule_count": gate.get("rule_count"),
        "rules_fingerprint": gate.get("fingerprint"),
        "metrics": {
            "gate_ok": gate.get("ok"),
            "gate_cases": gate.get("case_count"),
            "gate_passed": gate.get("passed"),
        },
        "caveat": "固定集合成 Falco 告警，非真实 Falco 导出；只防回退，不运行 Falco、不重新检测",
    }


def identity_domain(gate: dict | None) -> dict:
    gate = gate or {}
    return {
        "domain": "身份/账号（身份快照规则）",
        "dataset": "合成身份/账号快照固定集",
        "evidence_level": "E2（合成）",
        "sources": ["bench/identity_gate.py"],
        "rule_count": gate.get("rule_count"),
        "rules_fingerprint": gate.get("fingerprint"),
        "metrics": {
            "gate_ok": gate.get("ok"),
            "gate_cases": gate.get("case_count"),
            "gate_passed": gate.get("passed"),
        },
        "caveat": "固定集合成样例，无真实身份域快照；只防回退，不连 IdP、不改账号",
    }


def deps_domain(gate: dict | None,
                advisory_gate: dict | None = None) -> dict:
    gate = gate or {}
    advisory_gate = advisory_gate or {}
    return {
        "domain": "代码/供应链（依赖清单规则）",
        "dataset": "合成依赖清单与合成离线通告固定集",
        "evidence_level": "E2（合成）",
        "sources": ["bench/deps_gate.py", "bench/advisory_gate.py"],
        "rule_count": gate.get("rule_count"),
        "rules_fingerprint": gate.get("fingerprint"),
        "metrics": {
            "gate_ok": gate.get("ok"),
            "gate_cases": gate.get("case_count"),
            "gate_passed": gate.get("passed"),
            "advisory_gate_ok": advisory_gate.get("ok"),
            "advisory_gate_cases": advisory_gate.get("case_count"),
            "advisory_gate_passed": advisory_gate.get("passed"),
        },
        "caveat": "固定集合成清单与合成通告，无真实项目依赖清单与真实漏洞通告源；只防回退，不联网",
    }


def _load_json(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def evaluate(*, with_gates: bool = True, root: Path = ROOT) -> dict:
    real = root / "bench" / "real"
    rules_gate = codescan_gate = inventory_gate = flow_gate = None
    cloud_gate = None
    web_gate = None
    host_gate = None
    falco_gate = None
    identity_gate = None
    deps_gate = None
    advisory_gate = None
    if with_gates:
        from bench.cloud_gate import run_gate as run_cloud_gate
        from bench.codescan_gate import run_gate as run_codescan_gate
        from bench.falco_gate import run_gate as run_falco_gate
        from bench.flow_gate import run_gate as run_flow_gate
        from bench.host_gate import run_gate as run_host_gate
        from bench.advisory_gate import run_gate as run_advisory_gate
        from bench.deps_gate import run_gate as run_deps_gate
        from bench.identity_gate import run_gate as run_identity_gate
        from bench.web_gate import run_gate as run_web_gate
        from bench.inventory_gate import run_gate as run_inventory_gate
        from bench.rule_gate import run_gate as run_rule_gate

        rules_gate = run_rule_gate()
        codescan_gate = run_codescan_gate()
        inventory_gate = run_inventory_gate()
        flow_gate = run_flow_gate()
        cloud_gate = run_cloud_gate()
        web_gate = run_web_gate()
        host_gate = run_host_gate()
        falco_gate = run_falco_gate()
        identity_gate = run_identity_gate()
        deps_gate = run_deps_gate()
        advisory_gate = run_advisory_gate()

    csic_rules = _load_json(real / "csic_rules_report.json")
    csic_gbdt = _load_json(real / "csic_gbdt_report.json")
    gym = _load_json(real / "security-gym-report.json")
    ids = _load_json(real / "ids_report.json")

    domains = []
    if csic_rules and csic_gbdt:
        domains.append(csic_domain(csic_rules, csic_gbdt))
    if gym:
        domains.append(gym_domain(gym))
    if ids:
        domains.append(cic_domain(ids))
    domains.append(code_domain(
        codescan_gate, (real / "report.md").is_file()))
    if inventory_gate is not None:
        domains.append(inventory_domain(inventory_gate))
    if flow_gate is not None:
        domains.append(flow_domain(flow_gate))
    if cloud_gate is not None:
        domains.append(cloud_domain(cloud_gate))
    if web_gate is not None:
        domains.append(web_domain(web_gate))
    if host_gate is not None:
        domains.append(host_domain(host_gate))
    if falco_gate is not None:
        domains.append(falco_domain(falco_gate))
    if identity_gate is not None:
        domains.append(identity_domain(identity_gate))
    if deps_gate is not None:
        domains.append(deps_domain(deps_gate, advisory_gate))

    return {
        "generated_at": dt.datetime.now().astimezone().isoformat(
            timespec="seconds"),
        "note": "域覆盖状态与五件套判定见 docs/能力覆盖矩阵.md；本报告只汇总评测证据与门禁结果。",
        "gates": {
            "detect_rules": rules_gate,
            "codescan_rules": codescan_gate,
            "inventory_rules": inventory_gate,
            "flow_rules": flow_gate,
            "cloud_rules": cloud_gate,
            "web_rules": web_gate,
            "host_rules": host_gate,
            "falco_rules": falco_gate,
            "identity_rules": identity_gate,
            "deps_rules": deps_gate,
            "advisory_matches": advisory_gate,
        },
        "domains": domains,
    }


def render_md(report: dict) -> str:
    lines = [
        "# 覆盖评测台：按域汇总的评测证据与门禁",
        "",
        f"> 自动生成于 {report.get('generated_at')}。{report.get('note')}",
        "",
        "| 域 | 数据集 | 规则/门禁 | 主要指标 | 证据 | 边界 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for d in report.get("domains", []):
        m = d.get("metrics") or {}
        parts = []
        for key, value in m.items():
            if isinstance(value, float):
                parts.append(f"{key}={_pct(value)}")
            elif isinstance(value, int) and key.startswith("gate"):
                parts.append(f"{key}={value}")
            elif value is not None:
                parts.append(f"{key}={value}")
        rule = (
            f"{d.get('rule_count')} 条 · `{d.get('rules_fingerprint')}`"
            if d.get("rule_count") is not None else "—"
        )
        lines.append(
            f"| {d['domain']} | {d['dataset']} | {rule} | "
            f"{'; '.join(parts) or '—'} | {d.get('evidence_level') or '—'} | "
            f"{d.get('caveat') or '—'} |"
        )
    gates = report.get("gates") or {}
    if (gates.get("detect_rules") or gates.get("codescan_rules")
            or gates.get("inventory_rules") or gates.get("flow_rules")
            or gates.get("cloud_rules") or gates.get("web_rules")
            or gates.get("host_rules") or gates.get("falco_rules")
            or gates.get("identity_rules")
            or gates.get("deps_rules") or gates.get("advisory_matches")):
        lines += ["", "## 规则门禁", ""]
        rg = gates.get("detect_rules")
        if rg:
            lines.append(
                f"- 检测规则门禁：{rg['passed']}/{rg['case_count']} 通过，"
                f"{rg['rule_count']} 条规则，指纹 `{rg['fingerprint']}`"
                + ("" if rg.get("ok") else "（有失败）")
            )
        cg = gates.get("codescan_rules")
        if cg:
            lines.append(
                f"- Semgrep 规则门禁：{cg['passed']}/{cg['case_count']} 通过，"
                f"{cg['rule_count']} 条规则，指纹 `{cg['fingerprint']}`"
                + ("" if cg.get("ok") else "（有失败）")
            )
        ig = gates.get("inventory_rules")
        if ig:
            lines.append(
                f"- 被动快照规则门禁：{ig['passed']}/{ig['case_count']} 通过，"
                f"{ig['rule_count']} 条规则，指纹 `{ig['fingerprint']}`"
                + ("" if ig.get("ok") else "（有失败）")
            )
        fg = gates.get("flow_rules")
        if fg:
            lines.append(
                f"- 网络流规则门禁：{fg['passed']}/{fg['case_count']} 通过，"
                f"{fg['rule_count']} 条规则，指纹 `{fg['fingerprint']}`"
                + ("" if fg.get("ok") else "（有失败）")
            )
        clg = gates.get("cloud_rules")
        if clg:
            lines.append(
                f"- 云配置规则门禁：{clg['passed']}/{clg['case_count']} 通过，"
                f"{clg['rule_count']} 条规则，指纹 `{clg['fingerprint']}`"
                + ("" if clg.get("ok") else "（有失败）")
            )
        wg = gates.get("web_rules")
        if wg:
            lines.append(
                f"- Web 访问日志规则门禁：{wg['passed']}/{wg['case_count']} 通过，"
                f"{wg['rule_count']} 条规则，指纹 `{wg['fingerprint']}`"
                + ("" if wg.get("ok") else "（有失败）")
            )
        hg = gates.get("host_rules")
        if hg:
            lines.append(
                f"- 主机快照规则门禁：{hg['passed']}/{hg['case_count']} 通过，"
                f"{hg['rule_count']} 条规则，指纹 `{hg['fingerprint']}`"
                + ("" if hg.get("ok") else "（有失败）")
            )
        fag = gates.get("falco_rules")
        if fag:
            lines.append(
                f"- Falco 运行时告警归类门禁：{fag['passed']}/{fag['case_count']} 通过，"
                f"{fag['rule_count']} 条规则，指纹 `{fag['fingerprint']}`"
                + ("" if fag.get("ok") else "（有失败）")
            )
        idg = gates.get("identity_rules")
        if idg:
            lines.append(
                f"- 身份快照规则门禁：{idg['passed']}/{idg['case_count']} 通过，"
                f"{idg['rule_count']} 条规则，指纹 `{idg['fingerprint']}`"
                + ("" if idg.get("ok") else "（有失败）")
            )
        dpg = gates.get("deps_rules")
        if dpg:
            lines.append(
                f"- 依赖清单规则门禁：{dpg['passed']}/{dpg['case_count']} 通过，"
                f"{dpg['rule_count']} 条规则，指纹 `{dpg['fingerprint']}`"
                + ("" if dpg.get("ok") else "（有失败）")
            )
        ag = gates.get("advisory_matches")
        if ag:
            lines.append(
                f"- 离线通告匹配门禁：{ag['passed']}/{ag['case_count']} 通过"
                f"（含通告校验拒绝用例）"
                + ("" if ag.get("ok") else "（有失败）")
            )
    lines += [
        "",
        "## 读表提示",
        "",
        "- 指标直接取各评测报告 JSON，不在这里二次计算；详细口径与复现命令看对应报告。",
        "- 所有真实数据结论均为 E3-（弱标签/单集），不能外推到生产；固定集门禁只防回退（E2）。",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="覆盖评测台：汇总各域评测证据与门禁")
    parser.add_argument("--no-gates", action="store_true", help="不跑规则门禁（只读报告）")
    parser.add_argument("--out-md", default=str(DEFAULT_OUT_MD))
    parser.add_argument("--out-json", default=str(DEFAULT_OUT_JSON))
    args = parser.parse_args(argv)
    report = evaluate(with_gates=not args.no_gates)
    Path(args.out_json).write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    Path(args.out_md).write_text(render_md(report), encoding="utf-8")
    for d in report["domains"]:
        print(f"{d['domain']}: {d['dataset']} ({d['evidence_level']})")
    print(f"wrote {args.out_json} / {args.out_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
