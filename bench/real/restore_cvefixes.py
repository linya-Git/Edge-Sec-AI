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
import re
import sqlite3
import sys
import time
from pathlib import Path

CHUNK = 1 << 20
BATCH = 1 << 20
CONTROL_RE = re.compile(
    r"^(?:BEGIN(?:\s+(?:TRANSACTION|DEFERRED|IMMEDIATE|EXCLUSIVE))?"
    r"|COMMIT(?:\s+TRANSACTION)?|END(?:\s+TRANSACTION)?)\s*;?$",
    re.IGNORECASE,
)


def iter_statements(lines, *, stats: dict | None = None):
    """从文本块迭代器切出完整 SQL 语句，逐条 yield（去掉首尾空白）。

    只做一次线性扫描：用 `find` 跳引号和分号，单引号串里的分号/换行不算语句边界。
    `sqlite3.complete_statement` 在每个候选分号上重扫前缀，遇到整文件源码这种
    含上千个分号的超长 INSERT 会退化成平方复杂度，实测只有 ~1 MB/s，所以不用它。
    """
    pending: list[str] = []
    in_quote = False
    carry = ""
    for chunk in lines:
        if not chunk:
            continue
        text = carry + chunk if carry else chunk
        carry = ""
        seg = 0
        pos = 0
        n = len(text)
        while pos < n:
            if not in_quote:
                q = text.find("'", pos)
                s = text.find(";", pos)
                if q < 0 and s < 0:
                    pos = n
                    break
                if s >= 0 and (q < 0 or s < q):
                    pending.append(text[seg : s + 1])
                    stmt = "".join(pending).strip()
                    pending = []
                    if stmt:
                        if stats is not None:
                            stats["statements"] = stats.get("statements", 0) + 1
                        yield stmt
                    pos = s + 1
                    seg = pos
                elif q == n - 1:
                    # 引号落在块尾，无法判断是开引号还是 '' 转义的前半，留到下一块
                    pending.append(text[seg:q])
                    carry = text[q:]
                    pos = n
                    seg = 0
                    break
                else:
                    in_quote = True
                    pos = q + 1
            else:
                q = text.find("'", pos)
                if q < 0:
                    pos = n
                    break
                if q == n - 1:
                    pending.append(text[seg:q])
                    carry = text[q:]
                    pos = n
                    seg = 0
                    break
                if text[q + 1] == "'":
                    pos = q + 2  # '' 转义，仍在字符串内
                else:
                    in_quote = False
                    pos = q + 1
        if not carry:
            pending.append(text[seg:])
    if carry:
        pending.append(carry)
    tail = "".join(pending).strip()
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
    stats = {"statements": 0, "batches": 0, "skipped_control": 0}
    started = time.perf_counter()
    batch: list[str] = []
    batch_bytes = 0
    try:
        for stmt in iter_statements(source, stats=stats):
            if CONTROL_RE.match(stmt):
                # dump 自带的 BEGIN/COMMIT 去掉：executescript 每批会自动提交，
                # 留着最后一条 COMMIT 会报 "no transaction is active"
                stats["skipped_control"] += 1
                continue
            batch.append(stmt)
            batch.append("\n")
            batch_bytes += len(stmt) + 1
            if batch_bytes >= BATCH:
                try:
                    conn.executescript("".join(batch))
                except sqlite3.DatabaseError as exc:
                    raise RuntimeError(
                        f"第 {stats['batches'] + 1} 批失败：{exc}\n"
                        f"批首语句：{batch[0][:200]!r}"
                    ) from exc
                stats["batches"] += 1
                batch = []
                batch_bytes = 0
                if not quiet and stats["batches"] % 20 == 0:
                    print(
                        f"  {stats['statements']} 条语句，"
                        f"{time.perf_counter() - started:.0f}s",
                        file=sys.stderr,
                    )
        if batch:
            conn.executescript("".join(batch))
            stats["batches"] += 1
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