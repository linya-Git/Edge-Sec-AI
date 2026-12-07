"""把 CVEfixes 的 SQL dump 流式还原成 SQLite，不依赖 `sqlite3` 命令行。

开发机通常有 sqlite3 CLI：`gunzip -c CVEfixes.sql.gz | sqlite3 CVEfixes.db`。
离线/边缘环境不一定有，本脚本只用 Python 标准库完成同一件事：

    gunzip -c CVEfixes.sql.gz | python3 -m bench.real.restore_cvefixes --db CVEfixes.db
    python3 -m bench.real.restore_cvefixes --sql CVEfixes.sql.gz --db CVEfixes.db

按 SQL 语句边界流式切分（用 `sqlite3.complete_statement` 判断，正确处理字符串
里的分号和换行），逐条执行；不把整个 dump 读进内存。dump 自带的
BEGIN/COMMIT 原样执行，所以这里用 autocommit，不再包一层事务。
"""
from __future__ import annotations

import argparse
import gzip
import sqlite3
import sys
import time
from pathlib import Path

CHUNK = 1 << 20


def iter_statements(lines, *, stats: dict | None = None):
    """从文本块迭代器切出完整 SQL 语句，逐条 yield（去掉首尾空白）。"""
    buf = ""
    pos = 0
    for chunk in lines:
        if not chunk:
            continue
        buf += chunk
        while True:
            idx = buf.find(";", pos)
            if idx < 0:
                pos = len(buf)
                break
            candidate = buf[: idx + 1]
            if sqlite3.complete_statement(candidate):
                stmt = candidate.strip()
                if stmt:
                    if stats is not None:
                        stats["statements"] = stats.get("statements", 0) + 1
                    yield stmt
                buf = buf[idx + 1 :]
                pos = 0
            else:
                pos = idx + 1
    tail = buf.strip()
    if tail:
        raise ValueError(f"dump 末尾有未闭合的 SQL（{len(tail)} 字符）：{tail[:120]!r}")


def _chunks(path: Path):
    if path.suffix.lower() in {".gz", ".gzip"}:
        with gzip.open(path, "rt", encoding="utf-8-sig", errors="strict") as f:
            while True:
                chunk = f.read(CHUNK)
                if not chunk:
                    return
                yield chunk
    with path.open("r", encoding="utf-8-sig", errors="strict") as f:
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                return
            yield chunk


def _stdin_chunks():
    while True:
        chunk = sys.stdin.read(CHUNK)
        if not chunk:
            return
        yield chunk


def restore(source, db_path: Path, *, force: bool = False, quiet: bool = False) -> dict:
    """把 source（文本块迭代器）执行进 db_path；返回统计。"""
    if db_path.exists():
        if not force:
            raise FileExistsError(f"目标库已存在：{db_path}（加 --force 覆盖）")
        db_path.unlink()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("PRAGMA journal_mode=OFF")
    conn.execute("PRAGMA synchronous=OFF")
    conn.execute("PRAGMA temp_store=MEMORY")
    conn.execute("PRAGMA cache_size=-200000")
    stats = {"statements": 0}
    started = time.perf_counter()
    try:
        for stmt in iter_statements(source, stats=stats):
            try:
                conn.execute(stmt)
            except sqlite3.DatabaseError as exc:
                raise RuntimeError(
                    f"第 {stats['statements']} 条语句失败：{exc}\n语句开头：{stmt[:200]!r}"
                ) from exc
            if not quiet and stats["statements"] % 100_000 == 0:
                print(
                    f"  {stats['statements']} 条语句，{time.perf_counter() - started:.0f}s",
                    file=sys.stderr,
                )
        tables = conn.execute(
            "SELECT count(*) FROM sqlite_master WHERE type='table'"
        ).fetchone()[0]
    finally:
        conn.close()
    stats.update(
        {
            "tables": tables,
            "db_bytes": db_path.stat().st_size if db_path.exists() else 0,
            "elapsed_s": round(time.perf_counter() - started, 1),
        }
    )
    return stats


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="流式还原 CVEfixes SQL dump 为 SQLite")
    ap.add_argument("--sql", type=Path, help="dump 路径（.sql/.sql.gz）；省略则读 stdin")
    ap.add_argument("--db", type=Path, required=True, help="目标 SQLite 路径")
    ap.add_argument("--force", action="store_true", help="目标已存在时覆盖")
    ap.add_argument("--quiet", action="store_true", help="不打印每 10 万条进度")
    args = ap.parse_args(argv)

    if args.sql is None:
        source = _stdin_chunks()
    elif not args.sql.exists():
        print(f"找不到 dump：{args.sql}", file=sys.stderr)
        return 2
    else:
        source = _chunks(args.sql)

    try:
        stats = restore(source, args.db, force=args.force, quiet=args.quiet)
    except (FileExistsError, ValueError, RuntimeError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(
        f"还原完成：{stats['statements']} 条语句，{stats['tables']} 张表，"
        f"{stats['db_bytes'] / 1e9:.2f} GB，{stats['elapsed_s']}s -> {args.db}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())