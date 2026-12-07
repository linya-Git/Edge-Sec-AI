"""从 CVEfixes SQLite 库构建真实 CVE 修复对评测集（只读，不执行样本代码）。

数据：CVEfixes v1.0.8（DOI 10.5281/zenodo.4476563，数据 CC BY 4.0；代码 MIT）。
官方发布物是 `CVEfixes.sql.gz`，还原为 SQLite：

    gunzip -c CVEfixes.sql.gz | sqlite3 CVEfixes.db

本脚本**不自动下载**（数据数 GB，且院内环境默认离线）；只读本地库，产出与
`bench/real/fetch_cases.py` 同构的清单与语料：

- `bench/real/cvefixes-manifest.json`：来源、CVE/CWE、提交、路径、哈希、许可证，无源码；
- `bench/real/corpus-cvefixes/<id>/{vulnerable,fixed}.py`：本地语料，已在 `.gitignore` 排除。

筛选口径：
- `programming_language` 含 Python（先对齐现有 .py 管线）；
- `change_type=modified`，`code_before`/`code_after` 都存在且不同；
- 复用 OSV 管线的五类 CWE 映射、路径排除、diff 行号与关键词过滤；
- 同一 CVE 命中多类 CWE 时跳过，避免标签歧义；
- 可按 `(repo, commit, path)` 与现有 OSV 清单去重。

用法：
    python3 -m bench.real.fetch_cvefixes --db bench/real/.cache/cvefixes/CVEfixes.db \
        --per-type 15
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import sys
import time
from pathlib import Path

from bench.real.fetch_cases import (
    TYPE_ORDER,
    _case_id,
    is_candidate_path,
    map_type,
    matches_hint,
    parse_patch_lines,
)

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB = ROOT / "bench" / "real" / ".cache" / "cvefixes" / "CVEfixes.db"
DEFAULT_OUT = ROOT / "bench" / "real" / "cvefixes-manifest.json"
DEFAULT_CORPUS = ROOT / "bench" / "real" / "corpus-cvefixes"
DATASET_DOI = "10.5281/zenodo.4476563"
DATASET_VERSION = "v1.0.8"
REQUIRED_TABLES = ("cve", "fixes", "commits", "file_change", "cwe_classification")


class CvefixesError(RuntimeError):
    """本地库缺失或结构不符。"""


def _quote_table(name: str) -> str:
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        raise CvefixesError(f"非法表名：{name}")
    return f'"{name}"'


def table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    try:
        rows = conn.execute(f"PRAGMA table_info({_quote_table(table)})").fetchall()
    except sqlite3.DatabaseError as exc:
        raise CvefixesError(f"读取表 {table} 失败：{exc}") from exc
    return {row[1] for row in rows}


def check_schema(conn: sqlite3.Connection) -> dict[str, set[str]]:
    cols = {}
    for table in REQUIRED_TABLES:
        columns = table_columns(conn, table)
        if not columns:
            raise CvefixesError(f"缺少表 {table}；这不是 CVEfixes 官方还原库")
        cols[table] = columns
    required = {
        "fixes": {"cve_id", "hash", "repo_url"},
        "commits": {"hash", "parents"},
        "file_change": {
            "hash", "filename", "change_type", "diff",
            "code_before", "code_after", "programming_language",
        },
        "cwe_classification": {"cve_id", "cwe_id"},
    }
    for table, need in required.items():
        missing = need - cols[table]
        if missing:
            raise CvefixesError(
                f"表 {table} 缺列 {sorted(missing)}；实际列：{sorted(cols[table])}"
            )
    return cols


def normalize_cwe(value) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.upper().startswith("CWE-"):
        return text.upper()
    if text.isdigit():
        return f"CWE-{text}"
    return text


def decode_text(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8-sig", errors="replace")
    return str(value)


def encode_source(value) -> bytes | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value
    return str(value).encode("utf-8")


def repo_slug(repo_url: str) -> str:
    match = re.search(r"(?:github\.com|gitlab\.com)[/:]([^/\s]+)/([^/\s]+)", repo_url or "")
    if match:
        return f"{match.group(1)}/{match.group(2).removesuffix('.git')}"
    text = (repo_url or "unknown").rstrip("/").removesuffix(".git")
    return text.rsplit("/", 1)[-1]


def is_modify(change_type) -> bool:
    """CVEfixes 存的是枚举名（ModificationType.MODIFY），也兼容普通写法。"""
    text = str(change_type or "").strip().upper()
    if not text:
        return False
    leaf = text.rsplit(".", 1)[-1]
    return leaf in {"M", "MODIFY", "MODIFIED", "MODIFICATION"}


def parse_parents(value) -> list[str]:
    """commits.parents 是 Python 列表字面量的字符串，如 \"['abc', 'def']\"。"""
    text = str(value or "").strip()
    if not text or text in {"[]", "()"}:
        return []
    tokens = re.split(r"[,\s]+", text.strip("[]()"))
    return [token.strip("'\"") for token in tokens if token.strip("'\"")]


def _cwe_ids(conn: sqlite3.Connection, cve_id: str, cache: dict[str, list[str]]) -> list[str]:
    if cve_id not in cache:
        rows = conn.execute(
            "SELECT cwe_id FROM cwe_classification WHERE cve_id=?", (cve_id,)
        ).fetchall()
        cache[cve_id] = [c for c in (normalize_cwe(r[0]) for r in rows) if c]
    return cache[cve_id]


def _cve_text(conn: sqlite3.Connection, cols: set[str], cve_id: str, cache: dict[str, str]) -> str:
    if cve_id in cache:
        return cache[cve_id]
    field = "description" if "description" in cols else ("summary" if "summary" in cols else None)
    text = ""
    if field:
        row = conn.execute(
            f'SELECT "{field}" FROM cve WHERE cve_id=?', (cve_id,)
        ).fetchone()
        if row:
            text = decode_text(row[0]) or ""
    cache[cve_id] = text
    return text


def _existing_keys(manifest_path: Path | None) -> tuple[set, set]:
    if manifest_path is None or not manifest_path.exists():
        return set(), set()
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    by_commit_path = set()
    by_cve_path = set()
    for case in data.get("cases") or []:
        repo = case.get("repo") or ""
        commit = case.get("commit") or ""
        path = case.get("path") or ""
        by_commit_path.add((repo, commit, path))
        by_cve_path.add((case.get("advisory") or "", path))
    return by_commit_path, by_cve_path


def build_cases(
    conn: sqlite3.Connection,
    *,
    per_type: int,
    max_bytes: int,
    corpus_dir: Path,
    existing_manifest: Path | None = None,
    no_hints: bool = False,
    max_rows: int | None = None,
    dataset_version: str = DATASET_VERSION,
) -> tuple[list[dict], dict]:
    cols = check_schema(conn)
    existing_commit_path, existing_cve_path = _existing_keys(existing_manifest)
    stats = {
        "rows_examined": 0,
        "selected": 0,
        "cwe_multi": 0,
        "cwe_unmapped": 0,
        "path_skip": 0,
        "change_skip": 0,
        "hint_miss": 0,
        "dup_skip": 0,
        "too_large": 0,
        "existing_skip": 0,
    }
    by_type: dict[str, list[dict]] = {name: [] for name in TYPE_ORDER}
    seen: set[tuple[str, str, str]] = set()
    used_ids: set[str] = set()
    cwe_cache: dict[str, list[str]] = {}
    text_cache: dict[str, str] = {}

    sql = """
        SELECT f.cve_id, f.hash, f.repo_url,
               fc.filename, fc.old_path, fc.new_path, fc.change_type,
               fc.diff, fc.code_before, fc.code_after, fc.programming_language,
               c.parents, c.author_date
        FROM fixes f
        JOIN file_change fc ON fc.hash = f.hash
        JOIN commits c ON c.hash = f.hash AND c.repo_url = f.repo_url
        WHERE lower(fc.programming_language) LIKE '%python%'
        ORDER BY f.cve_id, f.hash, fc.filename
    """
    try:
        rows = conn.execute(sql)
    except sqlite3.DatabaseError as exc:
        raise CvefixesError(f"查询失败：{exc}") from exc

    for row in rows:
        (cve_id, commit_hash, repo_url, filename, old_path, new_path,
         change_type, diff, code_before, code_after, language,
         parents, author_date) = row
        stats["rows_examined"] += 1
        if max_rows is not None and stats["rows_examined"] > max_rows:
            break
        if sum(len(v) for v in by_type.values()) >= per_type * len(TYPE_ORDER):
            break
        if not is_modify(change_type):
            stats["change_skip"] += 1
            continue
        path = new_path or old_path or filename or ""
        if not is_candidate_path(path):
            stats["path_skip"] += 1
            continue
        cwe_ids = _cwe_ids(conn, cve_id, cwe_cache)
        vuln_type, cwe_hits = map_type(cwe_ids)
        if vuln_type is None:
            if len({c for c in cwe_ids if c}) > 1:
                stats["cwe_multi"] += 1
            else:
                stats["cwe_unmapped"] += 1
            continue
        if len(by_type[vuln_type]) >= per_type:
            continue
        parent_list = parse_parents(parents)
        if not parent_list:
            stats["change_skip"] += 1
            continue
        parent = parent_list[0]
        repo = repo_slug(repo_url)
        key = (repo, commit_hash, path)
        if key in seen:
            stats["dup_skip"] += 1
            continue
        seen.add(key)
        if key in existing_commit_path or (cve_id, path) in existing_cve_path:
            stats["existing_skip"] += 1
            continue
        vuln_bytes = encode_source(code_before)
        fixed_bytes = encode_source(code_after)
        if not vuln_bytes or not fixed_bytes or vuln_bytes == fixed_bytes:
            stats["change_skip"] += 1
            continue
        if min(len(vuln_bytes), len(fixed_bytes)) < 400:
            stats["change_skip"] += 1
            continue
        if max(len(vuln_bytes), len(fixed_bytes)) > max_bytes:
            stats["too_large"] += 1
            continue
        vuln_text = decode_text(vuln_bytes)
        fixed_text = decode_text(fixed_bytes)
        if vuln_text is None or fixed_text is None:
            continue
        old_lines, new_lines = parse_patch_lines(decode_text(diff) or "")
        if not old_lines:
            stats["change_skip"] += 1
            continue
        lines = vuln_text.count("\n") + 1
        if len(old_lines) + len(new_lines) > max(40, lines // 5):
            stats["change_skip"] += 1
            continue
        if not no_hints:
            text = _cve_text(conn, cols["cve"], cve_id, text_cache) + "\n" + (decode_text(diff) or "")
            if not matches_hint(vuln_type, text):
                stats["hint_miss"] += 1
                continue
        case_id = _case_id(vuln_type, repo, commit_hash, path, used_ids)
        case_dir = corpus_dir / case_id
        case_dir.mkdir(parents=True, exist_ok=True)
        (case_dir / "vulnerable.py").write_bytes(vuln_bytes)
        (case_dir / "fixed.py").write_bytes(fixed_bytes)
        by_type[vuln_type].append(
            {
                "id": case_id,
                "vuln_type": vuln_type,
                "cwe": cwe_hits,
                "advisory": cve_id,
                "aliases": [],
                "published": author_date or "",
                "summary": (_cve_text(conn, cols["cve"], cve_id, text_cache) or "")[:300],
                "repo": repo,
                "commit": commit_hash,
                "parent": parent,
                "path": path,
                "license": "UNKNOWN",
                "license_note": "CVEfixes 数据 CC BY 4.0；上游仓库许可未逐条核实",
                "vulnerable": {
                    "sha256": hashlib.sha256(vuln_bytes).hexdigest(),
                    "bytes": len(vuln_bytes),
                    "lines": lines,
                    "url": f"https://github.com/{repo}/blob/{parent}/{path}",
                },
                "fixed": {
                    "sha256": hashlib.sha256(fixed_bytes).hexdigest(),
                    "bytes": len(fixed_bytes),
                    "lines": fixed_text.count("\n") + 1,
                    "url": f"https://github.com/{repo}/blob/{commit_hash}/{path}",
                },
                "changed_lines": {
                    "vulnerable": sorted(set(old_lines)),
                    "fixed": sorted(set(new_lines)),
                },
                "labels": {"file": "vulnerable", "review": "pending"},
                "provenance": {
                    "source": "cvefixes",
                    "version": dataset_version,
                    "doi": DATASET_DOI,
                },
            }
        )
    stats["selected"] = sum(len(v) for v in by_type.values())
    cases = [case for name in TYPE_ORDER for case in by_type[name]]
    return cases, stats


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="从 CVEfixes 构建真实 CVE 修复对评测集")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--per-type", type=int, default=15, help="每类最多案例数")
    parser.add_argument("--max-bytes", type=int, default=200_000, help="单文件上限")
    parser.add_argument("--max-rows", type=int, help="最多扫描多少条 file_change")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument(
        "--existing-manifest",
        type=Path,
        default=ROOT / "bench" / "real" / "manifest.json",
        help="按 (repo, commit, path) 与现有 OSV 清单去重；文件不存在则忽略",
    )
    parser.add_argument("--no-hints", action="store_true", help="不按 CWE 关键词过滤")
    parser.add_argument(
        "--dataset-version", default=DATASET_VERSION,
        help="写进清单的数据版本（本地库实际版本，如 v1.0.7）",
    )
    args = parser.parse_args(argv)

    if not args.db.exists():
        print(
            f"找不到本地库：{args.db}\n"
            f"请从 https://doi.org/{DATASET_DOI} 下载 CVEfixes.sql.gz，"
            "用 `gunzip -c CVEfixes.sql.gz | sqlite3 CVEfixes.db` 还原后重跑。\n"
            "本脚本不自动联网下载。",
            file=sys.stderr,
        )
        return 2
    conn = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)
    started = time.perf_counter()
    try:
        cases, stats = build_cases(
            conn,
            per_type=args.per_type,
            max_bytes=args.max_bytes,
            corpus_dir=args.corpus,
            existing_manifest=args.existing_manifest,
            no_hints=args.no_hints,
            max_rows=args.max_rows,
            dataset_version=args.dataset_version,
        )
    except CvefixesError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    finally:
        conn.close()
    elapsed = time.perf_counter() - started
    manifest = {
        "version": 1,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "source": {
            "dataset": f"CVEfixes {args.dataset_version}",
            "doi": DATASET_DOI,
            "data_license": "CC BY 4.0",
            "code_license": "MIT",
            "code": "各上游仓库许可证未逐条核实；语料不入库",
        },
        "stats": {**stats, "elapsed_s": round(elapsed, 2)},
        "cases": cases,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(manifest["stats"], ensure_ascii=False, indent=2))
    print(f"wrote {args.out}（{len(cases)} 个案例）；语料在 {args.corpus}")
    return 0


if __name__ == "__main__":
    sys.exit(main())