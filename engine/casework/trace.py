"""案件 trace：版本化 JSONL、原子写、可回放。

trace 只落元数据、`sha256`、脱敏截断预览（≤400 字）与证据摘要，不落告警全文
或 raw。保留期与脱敏口径仍是蓝图开放问题 6，本阶段不预设长期留存。
回放不需要原始输入：重算载荷摘要与 case_id，再用模板摘要函数重新生成摘要，
与 trace 中记录逐字比对。模型摘要不可确定性重放，显式标 skipped，不算通过。
"""
from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from engine.casework.case import canonical_digest, case_id_from_meta
from engine.casework.summary import render_summary

TRACE_VERSION = "case-trace/1"

_CASE_KEYS = (
    "case_id", "alert", "detection", "adjudication", "plan",
    "tool_calls", "evidence", "failures",
)
_ALERT_KEYS = (
    "index", "source", "severity", "timestamp", "preview",
    "message_sha256", "message_chars", "raw_sha256",
)


class TraceError(ValueError):
    """trace 文件不可解析或版本不兼容。"""


@dataclass(frozen=True)
class ReplayReport:
    checked: int = 0
    matched: int = 0
    mismatches: tuple[str, ...] = ()
    skipped: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return not self.mismatches

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "checked": self.checked,
            "matched": self.matched,
            "mismatches": list(self.mismatches),
            "skipped": list(self.skipped),
        }


def build_trace(case) -> dict:
    """Case → 一行 trace 记录；摘要单列，不参与载荷摘要。"""
    payload = case.payload()
    return {
        "trace_version": TRACE_VERSION,
        "case_digest": canonical_digest(payload),
        "case": payload,
        "summary": case.summary.to_dict(),
    }


def _line(record: dict) -> str:
    return json.dumps(record, ensure_ascii=False, sort_keys=True)


def write_traces(path, cases) -> Path:
    """原子写 JSONL：同目录临时文件写完 fsync 再 replace，中断不留半文件。"""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(
        dir=str(target.parent), prefix=target.name + ".", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            for case in cases:
                handle.write(_line(build_trace(case)) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return target


def _validate_record(record: object, lineno: int) -> dict:
    where = f"第 {lineno} 行"
    if not isinstance(record, dict):
        raise TraceError(f"{where}不是 JSON 对象")
    if record.get("trace_version") != TRACE_VERSION:
        raise TraceError(
            f"{where} trace_version 不兼容：{record.get('trace_version')!r}"
        )
    case = record.get("case")
    summary = record.get("summary")
    if not isinstance(case, dict):
        raise TraceError(f"{where}缺 case 对象")
    if not isinstance(summary, dict):
        raise TraceError(f"{where}缺 summary 对象")
    for key in _CASE_KEYS:
        if key not in case:
            raise TraceError(f"{where} case 缺字段：{key}")
    alert = case["alert"]
    if not isinstance(alert, dict):
        raise TraceError(f"{where} case.alert 不是对象")
    for key in _ALERT_KEYS:
        if key not in alert:
            raise TraceError(f"{where} case.alert 缺字段：{key}")
    if not isinstance(case["evidence"], list):
        raise TraceError(f"{where} case.evidence 不是数组")
    if "contracts" in case and not isinstance(case["contracts"], dict):
        raise TraceError(f"{where} case.contracts 不是对象")
    for item in case["evidence"]:
        if not isinstance(item, dict) or not isinstance(item.get("evidence_id"), str):
            raise TraceError(f"{where} evidence 项缺 evidence_id")
    if not isinstance(case["tool_calls"], list):
        raise TraceError(f"{where} case.tool_calls 不是数组")
    if not isinstance(summary.get("text"), str):
        raise TraceError(f"{where} summary.text 不是字符串")
    return record


def read_trace(path) -> list[dict]:
    text = Path(path).read_text(encoding="utf-8")
    records: list[dict] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError as exc:
            raise TraceError(f"第 {lineno} 行不是合法 JSON：{exc.msg}") from exc
        records.append(_validate_record(raw, lineno))
    if not records:
        raise TraceError("trace 文件为空")
    return records


def _check_contracts(case: dict, contracts: object) -> str | None:
    """校验 trace 中契约对象的内部一致性；不一致返回说明，否则 None。"""
    if not isinstance(contracts, dict):
        return "contracts 不是对象"
    for key in ("asset", "evidence", "verdict", "finding", "plan"):
        if key not in contracts:
            return f"contracts 缺字段：{key}"
    evidence = contracts.get("evidence")
    if not isinstance(evidence, list):
        return "contracts.evidence 不是数组"
    evidence_ids: set[str] = set()
    for item in evidence:
        if not isinstance(item, dict) or not isinstance(item.get("evidence_id"), str):
            return "contracts.evidence 项缺 evidence_id"
        evidence_ids.add(item["evidence_id"])
    verdict = contracts.get("verdict")
    if not isinstance(verdict, dict):
        return "contracts.verdict 不是对象"
    adjudication_verdict = (
        (case.get("adjudication") or {}).get("verdict") or "unknown"
    )
    if verdict.get("verdict") != adjudication_verdict:
        return "契约结论与研判结论不一致"
    finding = contracts.get("finding")
    plan = contracts.get("plan")
    if verdict.get("verdict") == "attack":
        if not isinstance(finding, dict):
            return "attack 结论缺契约 Finding"
        if not isinstance(plan, dict):
            return "attack 结论缺契约 Plan"
    elif finding is not None or plan is not None:
        return "非 attack 结论不应有 Finding/Plan"
    if finding is not None:
        refs = finding.get("evidence")
        if not isinstance(refs, list) or not refs or not set(refs) <= evidence_ids:
            return "Finding 引用了不存在的契约证据"
        if finding.get("verification_status") != "UNCONFIRMED":
            return "Finding 验证状态必须是 UNCONFIRMED"
    if plan is not None:
        if finding is None or plan.get("finding_id") != finding.get("finding_id"):
            return "Plan 未挂在对应 Finding 上"
        if plan.get("dry_run") is not True:
            return "Plan 不是干跑计划"
        for action in plan.get("actions") or []:
            if not isinstance(action, dict) or action.get("requires_approval") is not True:
                return "Plan 动作缺少人工审批"
    return None


def replay_record(record: dict) -> tuple[str, str]:
    """返回 (match|mismatch|skipped, 说明)。"""
    case = record["case"]
    summary = record["summary"]
    if record.get("case_digest") != canonical_digest(case):
        return "mismatch", "载荷摘要不符（trace 被改动）"
    if case.get("case_id") != case_id_from_meta(case["alert"]):
        return "mismatch", "case_id 与告警元数据不符"
    if "contracts" in case:
        problem = _check_contracts(case, case["contracts"])
        if problem:
            return "mismatch", f"契约不一致：{problem}"
    evidence = case["evidence"]
    for item in evidence:
        if not item["evidence_id"].startswith("ev-"):
            return "mismatch", f"证据 ID 不合规：{item['evidence_id']!r}"
    if not evidence and not case.get("failures"):
        return "mismatch", "无证据且无工具失败记录"
    generated_by = summary.get("generated_by") or "template"
    if generated_by != "template":
        return "skipped", f"模型摘要（{generated_by}）不可确定性重放"
    regenerated = render_summary(
        case_id=case["case_id"],
        alert=case["alert"],
        adjudication=case["adjudication"],
        plan=case["plan"],
        evidence=evidence,
        generated_by="template",
        note=summary.get("note") or "",
    )
    if regenerated != summary["text"]:
        return "mismatch", "重生成的摘要与 trace 记录不一致"
    return "match", "摘要与证据可复算"


def replay(path) -> ReplayReport:
    records = read_trace(path)
    matched = 0
    mismatches: list[str] = []
    skipped: list[str] = []
    for record in records:
        case_id = record["case"].get("case_id") or "?"
        status, detail = replay_record(record)
        if status == "match":
            matched += 1
        elif status == "skipped":
            skipped.append(f"{case_id}: {detail}")
        else:
            mismatches.append(f"{case_id}: {detail}")
    return ReplayReport(
        checked=len(records),
        matched=matched,
        mismatches=tuple(mismatches),
        skipped=tuple(skipped),
    )