"""告警事件的输出与策略标注：单批与尾随共用同一套口径。

从 `cli/alert.py` 抽出，避免两条路径各自打印、各自累计策略结论时漂移。这里只做
呈现与调用策略层判定，不执行任何处置动作。
"""
from __future__ import annotations

import json

POLICY_STATUSES = ("allowed", "needs_approval", "denied")


def print_event(
    event,
    as_json: bool,
    contracts: dict | None = None,
    policy=None,
) -> None:
    """打印一条研判事件：JSON 时附契约与策略字段，人类可读时分行显示。"""
    if as_json:
        data = event.to_dict()
        if contracts:
            data["contracts"] = contracts
        if policy is not None:
            data["policy"] = policy.to_dict()
        print(json.dumps(data, ensure_ascii=False), flush=True)
        return
    print(
        f"[{event.alert.source}] {event.adjudication['verdict']} "
        f"· {event.adjudication['category'] or '—'} "
        f"· {event.adjudication['backend']} "
        f"· {event.adjudication['latency_ms']}ms",
        flush=True,
    )
    if event.plan["action"] not in ("none", "create_ticket"):
        print(f"  处置建议：{event.plan['label']} ({event.plan['level']})", flush=True)
        for cmd in event.plan["commands"]:
            print(f"    干跑：{cmd}", flush=True)
    if policy is not None:
        print(f"    策略：{policy.status}", flush=True)
        for reason in policy.reasons:
            print(f"      - {reason}", flush=True)


def gate_event(event, authorization):
    """对处置计划做策略判定；无授权或无需处置时返回 None。只判断、不执行。"""
    if authorization is None or event.plan["action"] == "none":
        return None
    from engine.policy import gate_plan

    return gate_plan(event.plan, authorization)


def new_policy_counts() -> dict[str, int]:
    return dict.fromkeys(POLICY_STATUSES, 0)


def count_policy(counts: dict[str, int], policy) -> None:
    if policy is not None:
        counts[policy.status] = counts.get(policy.status, 0) + 1