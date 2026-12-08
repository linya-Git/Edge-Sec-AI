"""Security-Gym v4 适配器：把标注的日志/eBPF 事件流转成本仓库的告警与评测输入。

数据集（Apache-2.0）：`j-klawson/security-gym-v4`，SQLite 单表 `events`，字段见
https://huggingface.co/datasets/j-klawson/security-gym-v4 的 schema 说明。这里只读打开
数据库（`?mode=ro`），不建表、不写回；解压是调用方的事（HF 镜像为 .zst 压缩）。

用途：
- `load_events()` 读一批事件，按 `is_malicious` 标好真值；
- `to_alert_lines()` 把事件转成引擎可读的告警 JSONL（source/message），
  真值单独写出，供阶段零指标与校准评测用。

约束：只读；不做流量采集；不产生攻击行为。数据在仓库外，不入库。
"""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path

# 事件源 → 引擎 source 字段（triage 与规则引擎都按 source 分类）
SOURCE_MAP = {
    "auth_log": "auth",
    "syslog": "syslog",
    "web_access": "web",
    "web_error": "web",
    "journal": "journal",
    "ebpf_process": "ebpf",
    "ebpf_network": "ebpf",
    "ebpf_file": "ebpf",
}

SEVERITY_MAP = {1: "low", 2: "low", 3: "medium", 4: "high", 5: "critical"}


@dataclass(frozen=True)
class GymEvent:
    timestamp: str
    source: str
    raw_line: str
    is_malicious: int
    attack_type: str | None
    attack_stage: str | None
    campaign_id: str | None
    severity: int | None

    @property
    def engine_source(self) -> str:
        return SOURCE_MAP.get(self.source, "unknown")

    @property
    def engine_severity(self) -> str:
        return SEVERITY_MAP.get(self.severity or 3, "medium")


def load_events(db_path, *, limit: int | None = None, malicious_only: bool = False) -> list[GymEvent]:
    """只读读取事件；`limit` 按时间顺序（id）截断，便于冒烟。"""
    path = Path(db_path)
    if not path.exists():
        raise FileNotFoundError(f"Security-Gym 数据库不存在：{db_path}")
    uri = f"file:{path.resolve()}?mode=ro"
    where = "WHERE is_malicious = 1" if malicious_only else ""
    sql = (
        "SELECT timestamp, source, raw_line, is_malicious, attack_type, attack_stage,"
        f" campaign_id, severity FROM events {where} ORDER BY id"
    )
    if limit is not None:
        sql += f" LIMIT {int(limit)}"
    con = sqlite3.connect(uri, uri=True)
    try:
        rows = con.execute(sql).fetchall()
    finally:
        con.close()
    return [
        GymEvent(
            timestamp=r[0], source=r[1], raw_line=r[2], is_malicious=int(r[3] or 0),
            attack_type=r[4], attack_stage=r[5], campaign_id=r[6], severity=r[7],
        )
        for r in rows
    ]


def to_alert_lines(events: list[GymEvent]) -> list[dict]:
    """转成 engine.ingest 能读的告警对象（字段与 examples/sample-alerts.jsonl 一致）。"""
    return [
        {
            "timestamp": ev.timestamp,
            "source": ev.engine_source,
            "severity": ev.engine_severity,
            "message": ev.raw_line,
            "_label": ev.is_malicious,
            "_attack_type": ev.attack_type,
        }
        for ev in events
    ]


def write_jsonl(alerts: list[dict], out_path) -> Path:
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        for row in alerts:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    return out


def write_labels(labels: list[int], out_path) -> Path:
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(labels, ensure_ascii=False) + "\n", encoding="utf-8")
    return out


def summarize(events: list[GymEvent]) -> dict:
    """一段事件的分布摘要：总数、恶意数/率、按源与攻击类型计数。"""
    total = len(events)
    mal = sum(1 for e in events if e.is_malicious)
    by_source: dict[str, int] = {}
    by_type: dict[str, int] = {}
    for e in events:
        by_source[e.source] = by_source.get(e.source, 0) + 1
        if e.attack_type:
            by_type[e.attack_type] = by_type.get(e.attack_type, 0) + 1
    return {
        "total": total,
        "malicious": mal,
        "malicious_rate": mal / total if total else 0.0,
        "by_source": dict(sorted(by_source.items())),
        "by_attack_type": dict(sorted(by_type.items())),
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="bench.real.security_gym",
        description="Security-Gym v4 适配器：只读导入事件，导出告警 JSONL 与真值",
    )
    parser.add_argument("db", help="解压后的 .db 路径（HF 镜像为 .zst，先解压）")
    parser.add_argument("--limit", type=int, default=None, help="只取前 N 条（按 id 顺序）")
    parser.add_argument("--malicious-only", action="store_true", help="只取恶意事件")
    parser.add_argument("--alerts-out", help="告警 JSONL 输出路径")
    parser.add_argument("--labels-out", help="真值（is_malicious 列表）JSON 输出路径")
    args = parser.parse_args(argv)

    events = load_events(args.db, limit=args.limit, malicious_only=args.malicious_only)
    print(json.dumps(summarize(events), ensure_ascii=False, indent=2))
    if args.alerts_out:
        alerts = to_alert_lines(events)
        write_jsonl(alerts, args.alerts_out)
        write_labels([ev.is_malicious for ev in events], args.labels_out or args.alerts_out + ".labels.json")
        print(f"告警：{args.alerts_out}（{len(alerts)} 条）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())