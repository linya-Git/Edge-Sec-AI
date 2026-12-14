"""契约对象 NDJSON 存储：只落元数据与证据 ID，读写都过 schema 校验。

不写入告警/日志原文或患者数据；契约结构本身不含原文，序列化只保留字段。
写文件用 O_NOFOLLOW + 0640，默认不覆盖（force=True 才覆盖）。
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from engine.contracts.asset import Asset
from engine.contracts.evidence import Evidence
from engine.contracts.finding import Finding
from engine.contracts.plan import Plan
from engine.contracts.policy_decision import PolicyDecision
from engine.contracts.verdict import Verdict

_TYPE_CLASS = {
    "asset": Asset,
    "evidence": Evidence,
    "finding": Finding,
    "verdict": Verdict,
    "plan": Plan,
    "policy": PolicyDecision,
}


def _records(groups: dict[str, tuple]) -> list[dict]:
    out: list[dict] = []
    for kind, items in groups.items():
        cls = _TYPE_CLASS[kind]
        for item in items:
            if isinstance(item, dict):
                item = cls.from_dict(item)  # 先校验再写，脏数据不入库
            out.append({"type": kind, "data": item.to_dict()})
    return out


def _write(path: Path, text: str, *, force: bool) -> None:
    if path.is_symlink():
        raise ValueError(f"拒绝写入符号链接：{path}")
    if path.exists() and not force:
        raise ValueError(f"契约文件已存在：{path}（force=True 覆盖）")
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    flags |= os.O_TRUNC if force else os.O_EXCL
    fd = os.open(path, flags, 0o640)
    try:
        os.fchmod(fd, 0o640)
        payload = text.encode("utf-8")
        while payload:
            payload = payload[os.write(fd, payload):]
    finally:
        os.close(fd)


def dump_contracts(
    path,
    *,
    assets=(),
    evidences=(),
    findings=(),
    verdicts=(),
    plans=(),
    policies=(),
    force: bool = False,
) -> Path:
    """把契约对象写成 NDJSON（每行 {type, data}）；返回路径。"""
    records = _records(
        {
            "asset": tuple(assets),
            "evidence": tuple(evidences),
            "finding": tuple(findings),
            "verdict": tuple(verdicts),
            "plan": tuple(plans),
            "policy": tuple(policies),
        }
    )
    text = "".join(
        json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n"
        for record in records
    )
    target = Path(path)
    _write(target, text, force=force)
    return target


def load_contracts(path) -> dict[str, list]:
    """读回并逐条校验；返回 {'asset': [...], 'evidence': [...], ...}。"""
    target = Path(path)
    raw = target.read_text(encoding="utf-8")
    out: dict[str, list] = {kind: [] for kind in _TYPE_CLASS}
    for number, line in enumerate(raw.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError as exc:
            raise ValueError(f"{target}:{number} 不是合法 JSON：{exc}") from None
        if not isinstance(record, dict):
            raise ValueError(f"{target}:{number} 记录必须是对象")
        kind = record.get("type")
        if kind not in _TYPE_CLASS:
            raise ValueError(f"{target}:{number} 未知记录类型：{kind}")
        try:
            obj = _TYPE_CLASS[kind].from_dict(record.get("data"))
        except (ValueError, TypeError) as exc:
            raise ValueError(f"{target}:{number} {kind} 校验失败：{exc}") from None
        out[kind].append(obj)
    return out


__all__ = ["dump_contracts", "load_contracts"]
