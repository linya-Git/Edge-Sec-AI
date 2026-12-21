"""把靶场采集到的原始数据转换成平台契约 JSONL（离线、纯解析）。

- `parse_ss`：把容器内 `ss -H -lntu` 输出解析成 `HostSnapshot.listening` 条目；
- `parse_nginx_jsonl`：把 Nginx JSON 访问日志解析成 `WebAccessRecord` 记录；
- 输出前用平台自身的 connector 校验，保证靶场数据和线上检测吃的是同一套 schema。

本模块只做字符串解析与写文件，不联网、不执行命令、不主动探测。
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from engine.connectors.host import HOST_SCHEMA_VERSION, HostSnapshot
from engine.connectors.web import WEB_SCHEMA_VERSION, WebAccessRecord

LAB_SOURCE = "lab-target"
WEB_SOURCE = "lab-target-nginx"


def _normalize_bind(addr: str) -> str:
    value = addr.strip()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if value in ("", "*"):
        return "0.0.0.0"
    return value


def parse_ss(text: str) -> list[dict]:
    """解析 `ss -H -lntu` 文本，返回按 (port, proto, bind) 去重的监听条目。"""
    entries: list[dict] = []
    seen: set[tuple[int, str, str]] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0].lower()
        if proto not in ("tcp", "udp"):
            continue
        local = parts[4]
        if ":" not in local:
            continue
        addr, _, port = local.rpartition(":")
        try:
            port_i = int(port)
        except ValueError:
            continue
        if not 1 <= port_i <= 65535:
            continue
        key = (port_i, proto, _normalize_bind(addr))
        if key in seen:
            continue
        seen.add(key)
        entries.append({"port": key[0], "proto": key[1], "bind": key[2]})
    return entries


def parse_nginx_jsonl(
    text: str, *, source: str = WEB_SOURCE
) -> tuple[list[dict], list[int]]:
    """解析 Nginx JSON 访问日志；返回（合法记录, 被跳过的行号）。

    非 JSON 行、字段不合法（如缺 remote_addr、状态码越界、路径含空白）的记录一律跳过，
    只保留能通过平台 connector 校验的行。
    """
    records: list[dict] = []
    skipped: list[int] = []
    for index, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            skipped.append(index)
            continue
        if not isinstance(data, dict):
            skipped.append(index)
            continue
        record = {
            "schema_version": WEB_SCHEMA_VERSION,
            "source": source,
            "observed_at": str(data.get("time_iso8601", "")),
            "src_ip": str(data.get("remote_addr", "")),
            "method": str(data.get("request_method", "GET")),
            "path": str(data.get("request_uri", "/")),
            "status": data.get("status"),
            "host": str(data.get("host", "")),
            "user_agent": str(data.get("http_user_agent", "")),
            "resp_bytes": data.get("body_bytes_sent", 0),
        }
        try:
            WebAccessRecord.from_dict(record, where=f"line {index}")
        except Exception:
            skipped.append(index)
            continue
        records.append(record)
    return records, skipped


def build_host_snapshot(
    listening: list[dict],
    *,
    hostname: str = "lab-target",
    observed_at: str | None = None,
    os: str = "",
    kernel: str = "",
    arch: str = "",
    source: str = LAB_SOURCE,
) -> dict:
    """组装并校验一条主机快照，返回可直接写入 JSONL 的 dict。"""
    data = {
        "schema_version": HOST_SCHEMA_VERSION,
        "source": source,
        "observed_at": observed_at or _now(),
        "hostname": hostname,
        "os": os,
        "kernel": kernel,
        "arch": arch,
        "listening": listening,
    }
    HostSnapshot.from_dict(data)  # 失败关闭：不合法直接抛错
    return data


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="lab/collect.py",
        description="把靶场原始采集转换成平台契约 JSONL（离线解析）。",
    )
    parser.add_argument("--ss-file", required=True, help="ss -H -lntu 输出文件")
    parser.add_argument("--access-log", help="Nginx JSON 访问日志文件（可选）")
    parser.add_argument("--out-dir", required=True, help="输出目录")
    parser.add_argument("--hostname", default="lab-target", help="快照主机名")
    parser.add_argument("--os", default="", help="操作系统标识")
    parser.add_argument("--kernel", default="", help="内核版本")
    parser.add_argument("--arch", default="", help="架构")
    args = parser.parse_args(argv)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    ss_text = Path(args.ss_file).read_text(encoding="utf-8", errors="replace")
    listening = parse_ss(ss_text)
    snapshot = build_host_snapshot(
        listening,
        hostname=args.hostname,
        os=args.os,
        kernel=args.kernel,
        arch=args.arch,
    )
    _write_jsonl(out_dir / "host.jsonl", [snapshot])

    web_count = 0
    skipped: list[int] = []
    if args.access_log:
        log_path = Path(args.access_log)
        if log_path.exists():
            log_text = log_path.read_text(encoding="utf-8", errors="replace")
            records, skipped = parse_nginx_jsonl(log_text)
            _write_jsonl(out_dir / "web.jsonl", records)
            web_count = len(records)
        else:
            _write_jsonl(out_dir / "web.jsonl", [])
    else:
        _write_jsonl(out_dir / "web.jsonl", [])

    print(
        f"采集完成：监听端口 {len(listening)} 条，Web 访问记录 {web_count} 条"
        + (f"，跳过 {len(skipped)} 行（非 JSON 或字段不合法）" if skipped else "")
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
