"""契约报告与存储的 CLI 输出（从 engine/main.py 抽出，行为不变）。

只读：报告/存储只含元数据与证据 ID，不含告警原文；写文件拒绝符号链接，
报告默认 O_EXCL 防覆盖（--force 才覆盖）。
"""
from __future__ import annotations

import sys

from engine.cli.common import EXIT_USAGE


def _contract_objects(events, pipeline):
    """把事件映射成已校验的契约对象；未命中规则的事件跳过。

    契约对象按内容派生 ID，内容相同的重复事件是同一对象，按 ID 去重（保留首个），
    避免同一 Finding/Evidence 在报告和存储里重复出现；同 ID 但内容冲突视为错误。
    """
    from engine.contracts import Asset, Evidence, Finding, Verdict

    assets: dict[str, object] = {}
    evidences: dict[str, object] = {}
    findings: dict[str, object] = {}
    verdicts: dict[str, object] = {}
    for event in events:
        contracts = pipeline.contracts_for(event)
        if not contracts:
            continue
        asset = Asset.from_dict(contracts["asset"])
        evidence = Evidence.from_dict(contracts["evidence"])
        finding = Finding.from_dict(contracts["finding"])
        verdict = Verdict.from_dict(contracts["verdict"])
        for index, obj, key in (
            (assets, asset, asset.asset_id),
            (evidences, evidence, evidence.evidence_id),
            (findings, finding, finding.finding_id),
            (verdicts, verdict, verdict.finding_id),
        ):
            existing = index.get(key)
            if existing is not None:
                if existing != obj:
                    raise ValueError(f"契约对象 ID 冲突：{key} 对应多个不同对象")
                continue
            index[key] = obj
    return (
        list(assets.values()),
        list(evidences.values()),
        list(findings.values()),
        list(verdicts.values()),
    )


def _plan_contracts(events, pipeline, authorization=None):
    """把本批非空处置计划映射成 Plan 契约；给了授权就同时返回 plan_id→策略状态。"""
    from engine.contracts.adapter import build_plan

    plans: dict[str, object] = {}
    decisions: dict[str, str] = {}
    for event in events:
        if event.plan["action"] == "none":
            continue
        contracts = pipeline.contracts_for(event)
        if not contracts:
            continue
        plan = build_plan(event.plan, finding_id=contracts["finding"]["finding_id"])
        existing = plans.get(plan.plan_id)
        if existing is not None:
            if existing != plan:
                raise ValueError(f"处置计划 ID 冲突：{plan.plan_id} 对应多个不同对象")
        else:
            plans[plan.plan_id] = plan
        if authorization is not None:
            from engine.policy import gate_plan

            decisions[plan.plan_id] = gate_plan(event.plan, authorization)
    return list(plans.values()), decisions


def _write_contracts_store(events, pipeline, args, authorization=None) -> int:
    """把本批契约对象写成 NDJSON（仅元数据与证据 ID）。"""
    from pathlib import Path

    from engine.contracts.store import dump_contracts

    path = Path(args.contracts_store)
    if path.is_symlink():
        print(f"错误：拒绝写入符号链接：{path}", file=sys.stderr)
        return EXIT_USAGE
    if path.exists() and not args.force:
        print(f"错误：契约存储已存在：{path}（用 --force 覆盖）", file=sys.stderr)
        return EXIT_USAGE

    assets, evidences, findings, verdicts = _contract_objects(events, pipeline)
    plans, decisions = _plan_contracts(events, pipeline, authorization)
    from engine.contracts.adapter import build_policy_decision

    policies = [
        build_policy_decision(
            plan_id,
            status=decision.status,
            approval_level=decision.approval_level,
            reasons=decision.reasons,
        )
        for plan_id, decision in decisions.items()
    ]
    try:
        path = dump_contracts(
            args.contracts_store,
            assets=assets,
            evidences=evidences,
            findings=findings,
            verdicts=verdicts,
            plans=plans,
            policies=policies,
            force=args.force,
        )
    except (ValueError, OSError) as exc:
        print(f"错误：无法写契约存储：{exc}", file=sys.stderr)
        return EXIT_USAGE
    print(f"契约存储：{path}", flush=True)
    return 0


def _write_contracts_report(events, pipeline, args, authorization=None, audit=None) -> int:
    """把本批契约对象写成只读 Markdown；只含元数据与证据 ID。"""
    from datetime import datetime
    from pathlib import Path

    from engine.contracts.reporting import render_markdown
    from engine.evidence import build_evidence_book
    from engine.findings import build_ledger

    assets, evidences, findings, verdicts = _contract_objects(events, pipeline)
    ledger = build_ledger(
        assets=assets, evidences=evidences, findings=findings, verdicts=verdicts
    )
    evidence_book = build_evidence_book(evidences=evidences, findings=findings)
    plans, plan_decisions = _plan_contracts(events, pipeline, authorization)
    asset_names = None
    if args.assets:
        from engine.connectors import load_assets

        try:
            inventory = load_assets(args.assets)
        except (ValueError, OSError) as exc:
            print(f"错误：无法读取资产清单：{exc}", file=sys.stderr)
            return EXIT_USAGE
        asset_names = {item.asset_id: item.name or item.asset_id for item in inventory}
    text = render_markdown(
        findings,
        verdicts,
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        ledger=ledger,
        evidence_book=evidence_book,
        asset_names=asset_names,
        plans=plans,
        plan_decisions={plan_id: decision.status for plan_id, decision in plan_decisions.items()} or None,
    )
    path = Path(args.contracts_report)
    try:
        if path.is_symlink():
            print(f"错误：拒绝写入符号链接：{path}", file=sys.stderr)
            return EXIT_USAGE
        if path.exists() and not args.force:
            print(
                f"错误：契约报告已存在：{path}（用 --force 覆盖）", file=sys.stderr
            )
            return EXIT_USAGE
        import os

        flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        flags |= os.O_TRUNC if args.force else os.O_EXCL
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, flags, 0o640)
        try:
            os.fchmod(fd, 0o640)
            payload = text.encode("utf-8")
            while payload:
                payload = payload[os.write(fd, payload):]
        finally:
            os.close(fd)
    except OSError as exc:
        print(f"错误：无法写契约报告：{exc}", file=sys.stderr)
        return EXIT_USAGE
    print(f"契约报告：{path}", flush=True)
    if audit is not None:
        # 只落元数据计数，不记 Finding/证据正文或原文。
        audit.record(
            "contracts_report",
            findings=len(findings),
            plans=len(plans),
            ledger_inconsistent=len(ledger.inconsistencies),
            evidence_inconsistent=len(evidence_book.inconsistencies),
            outcome="ok",
        )
    return 0
