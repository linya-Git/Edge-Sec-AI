"""从 OSV PyPI 公告构建真实 CVE 修复对评测集（只读，不执行样本代码）。

数据来源：
- OSV PyPI 全量公告（https://osv.dev，数据 CC BY 4.0）；
- 公告引用的 GitHub 修复提交及其父提交（代码版权归各仓库，按仓库许可证使用）。

产物：
- `bench/finetune/manifest.json`：只含来源、提交、路径、CWE、哈希与许可证，不含源码；
- `bench/finetune/corpus/<id>/vulnerable.py`、`fixed.py`：本地语料，已在 .gitignore 中排除。

用法：
    python3 bench/finetune/fetch_cve_pairs.py --osv-zip /tmp/osv-pypi/all.zip --per-type 5
    python3 bench/finetune/fetch_cve_pairs.py --download --per-type 10 --max-bytes 120000

脚本只读取公告与源码文本，不导入、不执行任何样本代码。
**需联网 + 已登录 gh**（读 GitHub 提交与许可证），只在开发机跑；院内离线只用已冻结的清单与语料。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT = ROOT / "bench" / "finetune" / "manifest.json"
DEFAULT_CACHE = ROOT / "bench" / "finetune" / ".cache"
OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"

# 五类标准类型与 CWE 的映射；一个公告命中多类时跳过，避免标签歧义。
CWE_TYPES = {
    "CWE-89": "SQL注入",
    "CWE-78": "命令注入",
    "CWE-77": "命令注入",
    "CWE-74": "命令注入",
    "CWE-94": "代码执行",
    "CWE-95": "代码执行",
    "CWE-96": "代码执行",
    "CWE-798": "硬编码凭证",
    "CWE-259": "硬编码凭证",
    "CWE-321": "硬编码凭证",
    "CWE-502": "不安全反序列化",
}
TYPE_ORDER = ("SQL注入", "命令注入", "代码执行", "硬编码凭证", "不安全反序列化")
# 公告摘要/详情里的关键词：CWE 标注偶有错配，先按类型语义过滤一遍，降低脏样本。
TYPE_HINTS = {
    "SQL注入": r"sql\s*inject|sql injection|sqli",
    "命令注入": r"command\s*inject|os command|shell inject|argument inject|command execution",
    "代码执行": r"code\s*inject|code execution|arbitrary code|unsafe eval|eval\(",
    "硬编码凭证": r"hardcod|hard-coded|credential|password|secret|api key|access token",
    "不安全反序列化": r"deserial|pickle|yaml\.load|marshal|unsafe load",
}
EXCLUDED_PARTS = {
    "test",
    "tests",
    "testing",
    "docs",
    "doc",
    "examples",
    "example",
    "benchmark",
    "benchmarks",
    "vendor",
    "vendored",
    "third_party",
    "third-party",
}
COMMIT_RE = re.compile(
    r"github\.com/(?P<owner>[^/\s]+)/(?P<repo>[^/\s]+)/commit/(?P<sha>[0-9a-f]{7,40})"
)
HUNK_RE = re.compile(r"^@@ -(?P<old>\d+)(?:,\d+)? \+(?P<new>\d+)(?:,\d+)? @@")


class FetchError(RuntimeError):
    """公告、提交或文件无法获取。"""


def map_type(cwe_ids) -> tuple[str | None, list[str]]:
    """返回 (标准类型, 命中的 CWE 列表)；命中多类时返回 None。"""
    hits = []
    for cwe in cwe_ids or ():
        if cwe in CWE_TYPES and CWE_TYPES[cwe] not in hits:
            hits.append(CWE_TYPES[cwe])
    if len(hits) != 1:
        return None, hits
    return hits[0], [c for c in cwe_ids or () if CWE_TYPES.get(c) == hits[0]]


def matches_hint(vuln_type: str, text: str) -> bool:
    return re.search(TYPE_HINTS[vuln_type], (text or "").lower()) is not None


def parse_commit_url(url: str):
    match = COMMIT_RE.search(url or "")
    if not match:
        return None
    return match.group("owner"), match.group("repo"), match.group("sha")


def parse_patch_lines(patch: str) -> tuple[list[int], list[int]]:
    """从 unified diff 提取被删除的旧行号与被新增的新行号。"""
    old_lines: list[int] = []
    new_lines: list[int] = []
    old_no = new_no = 0
    for line in (patch or "").splitlines():
        hunk = HUNK_RE.match(line)
        if hunk:
            old_no = int(hunk.group("old"))
            new_no = int(hunk.group("new"))
            continue
        if not old_no and not new_no:
            continue
        if line.startswith("-"):
            old_lines.append(old_no)
            old_no += 1
        elif line.startswith("+"):
            new_lines.append(new_no)
            new_no += 1
        elif line.startswith("\\"):
            # "\ No newline at end of file"：不占行号
            continue
        elif line.startswith(" "):
            old_no += 1
            new_no += 1
    return old_lines, new_lines


def is_candidate_path(path: str) -> bool:
    parts = [p.lower() for p in Path(path).parts]
    if not path.endswith(".py"):
        return False
    if any(part in EXCLUDED_PARTS for part in parts):
        return False
    name = parts[-1]
    if name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py":
        return False
    return True


def _run_gh(args: list[str], timeout: float = 30.0) -> str:
    try:
        proc = subprocess.run(
            ["gh", *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise FetchError("未找到 gh 命令，请先安装并登录 GitHub CLI") from exc
    if proc.returncode != 0:
        raise FetchError((proc.stderr or proc.stdout or "gh 调用失败").strip()[:300])
    return proc.stdout


def gh_json(path: str, cache: Path | None = None) -> dict:
    if cache is not None and cache.exists():
        return json.loads(cache.read_text(encoding="utf-8"))
    text = _run_gh(["api", path])
    data = json.loads(text)
    if cache is not None:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(text, encoding="utf-8")
    return data


def fetch_raw(owner: str, repo: str, sha: str, path: str, max_bytes: int) -> bytes:
    url = f"https://raw.githubusercontent.com/{owner}/{repo}/{sha}/{path}"
    request = urllib.request.Request(url, headers={"User-Agent": "edge-secai-finetune/0.1"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            data = response.read(max_bytes + 1)
    except (urllib.error.URLError, OSError) as exc:
        raise FetchError(f"下载失败：{exc}") from exc
    if len(data) > max_bytes:
        raise FetchError("文件超过上限")
    return data


def repo_license(owner: str, repo: str, cache_dir: Path) -> str:
    try:
        data = gh_json(
            f"repos/{owner}/{repo}/license",
            cache_dir / f"license_{owner}_{repo}.json",
        )
    except FetchError:
        return "UNKNOWN"
    return (data.get("license") or {}).get("spdx_id") or "UNKNOWN"


def _decode(data: bytes) -> str | None:
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None


def _case_id(vuln_type: str, repo: str, sha: str, path: str, used: set[str]) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", f"{repo}-{path}".lower()).strip("-")[:48]
    base = f"{TYPE_ORDER.index(vuln_type) + 1}-{sha[:8]}-{slug}"
    candidate = base
    n = 2
    while candidate in used:
        candidate = f"{base}-{n}"
        n += 1
    used.add(candidate)
    return candidate


def _pool(zip_path: Path, stats: dict) -> dict[str, list[tuple[str, dict, list[str]]]]:
    """先读全量公告，按类型分组并按发布时间倒序（优先新公告，降低训练集污染）。"""
    pool: dict[str, list[tuple[str, dict, list[str]]]] = {
        name: [] for name in TYPE_ORDER
    }
    with zipfile.ZipFile(zip_path) as archive:
        for name in archive.namelist():
            try:
                record = json.loads(archive.read(name))
            except (KeyError, json.JSONDecodeError):
                continue
            stats["advisories"] += 1
            vuln_type, _ = map_type(
                (record.get("database_specific") or {}).get("cwe_ids")
            )
            if not vuln_type:
                continue
            text = f"{record.get('summary') or ''}\n{(record.get('details') or '')[:2000]}"
            if not matches_hint(vuln_type, text):
                stats["hint_miss"] += 1
                continue
            urls = [
                ref.get("url", "")
                for ref in record.get("references") or []
                if parse_commit_url(ref.get("url", ""))
            ]
            if not urls:
                stats["no_commit"] += 1
                continue
            pool[vuln_type].append((record.get("published") or "", record, urls))
    for items in pool.values():
        items.sort(key=lambda item: item[0], reverse=True)
    return pool


def build_candidates(
    zip_path: Path,
    *,
    per_type: int,
    max_bytes: int,
    cache_dir: Path,
    out: Path,
    max_advisories: int | None = None,
    only_types: list[str] | None = None,
) -> tuple[list[dict], dict]:
    """从公告里挑选真实修复对，返回已抓取语料的清单（不含源码）。

    only_types 为空时抓全部 TYPE_ORDER；给定时只抓指定类型（补齐偏少类型用）。
    """
    cache_dir.mkdir(parents=True, exist_ok=True)
    corpus_dir = out.parent / "corpus"
    target_types = [t for t in TYPE_ORDER if not only_types or t in only_types]
    unknown = [t for t in (only_types or []) if t not in TYPE_ORDER]
    if unknown:
        raise ValueError(f"未知类型：{unknown}；可选：{TYPE_ORDER}")
    by_type: dict[str, list[dict]] = {name: [] for name in TYPE_ORDER}
    seen_files: set[tuple[str, str, str]] = set()
    seen_repos: dict[str, set[str]] = {name: set() for name in TYPE_ORDER}
    used_ids: set[str] = set()
    stats = {
        "advisories": 0,
        "hint_miss": 0,
        "no_commit": 0,
        "examined": 0,
        "files": 0,
        "errors": 0,
    }
    pool = _pool(zip_path, stats)

    for vuln_type in target_types:
        for published, record, urls in pool[vuln_type]:
            if len(by_type[vuln_type]) >= per_type:
                break
            if max_advisories is not None and stats["examined"] >= max_advisories:
                break
            stats["examined"] += 1
            for url in urls:
                if len(by_type[vuln_type]) >= per_type:
                    break
                parsed = parse_commit_url(url)
                if not parsed:
                    continue
                owner, repo, sha = parsed
                if repo.lower() in seen_repos[vuln_type]:
                    continue
                try:
                    commit = gh_json(
                        f"repos/{owner}/{repo}/commits/{sha}",
                        cache_dir / f"commit_{owner}_{repo}_{sha}.json",
                    )
                except FetchError:
                    stats["errors"] += 1
                    continue
                parents = commit.get("parents") or []
                if not parents:
                    continue
                parent = parents[0].get("sha")
                options = []
                for item in commit.get("files") or []:
                    path = item.get("filename") or ""
                    if item.get("status") != "modified" or not is_candidate_path(path):
                        continue
                    old_lines, new_lines = parse_patch_lines(item.get("patch") or "")
                    if not old_lines:
                        continue
                    options.append(
                        (
                            matches_hint(vuln_type, item.get("patch") or ""),
                            item,
                            old_lines,
                            new_lines,
                        )
                    )
                # 优先选 diff 里出现该类型关键词的文件，避免抓到同一提交里的无关改动。
                options.sort(key=lambda opt: opt[0], reverse=True)
                for _, item, old_lines, new_lines in options:
                    path = item.get("filename") or ""
                    key = (f"{owner}/{repo}", path, parent)
                    if key in seen_files:
                        continue
                    try:
                        vuln_raw = fetch_raw(owner, repo, parent, path, max_bytes)
                        fixed_raw = fetch_raw(owner, repo, sha, path, max_bytes)
                    except FetchError:
                        stats["errors"] += 1
                        continue
                    if vuln_raw == fixed_raw:
                        continue
                    vuln_text = _decode(vuln_raw)
                    fixed_text = _decode(fixed_raw)
                    if vuln_text is None or fixed_text is None:
                        continue
                    if min(len(vuln_raw), len(fixed_raw)) < 400:
                        continue
                    lines = vuln_text.count("\n") + 1
                    # 改动过大时行号映射不可靠，宁可不要。
                    if len(old_lines) + len(new_lines) > max(40, lines // 5):
                        continue
                    case_id = _case_id(vuln_type, f"{owner}/{repo}", sha, path, used_ids)
                    case_dir = corpus_dir / case_id
                    case_dir.mkdir(parents=True, exist_ok=True)
                    (case_dir / "vulnerable.py").write_bytes(vuln_raw)
                    (case_dir / "fixed.py").write_bytes(fixed_raw)
                    seen_files.add(key)
                    seen_repos[vuln_type].add(repo.lower())
                    stats["files"] += 1
                    by_type[vuln_type].append(
                        {
                            "id": case_id,
                            "vuln_type": vuln_type,
                            "cwe": map_type(
                                (record.get("database_specific") or {}).get("cwe_ids")
                            )[1],
                            "advisory": record.get("id"),
                            "aliases": record.get("aliases") or [],
                            "published": published,
                            "summary": (record.get("summary") or "")[:300],
                            "repo": f"{owner}/{repo}",
                            "commit": sha,
                            "parent": parent,
                            "path": path,
                            "license": repo_license(owner, repo, cache_dir),
                            "vulnerable": {
                                "sha256": hashlib.sha256(vuln_raw).hexdigest(),
                                "bytes": len(vuln_raw),
                                "lines": lines,
                                "url": f"https://raw.githubusercontent.com/{owner}/{repo}/{parent}/{path}",
                            },
                            "fixed": {
                                "sha256": hashlib.sha256(fixed_raw).hexdigest(),
                                "bytes": len(fixed_raw),
                                "lines": fixed_text.count("\n") + 1,
                                "url": f"https://raw.githubusercontent.com/{owner}/{repo}/{sha}/{path}",
                            },
                            "changed_lines": {
                                "vulnerable": sorted(set(old_lines)),
                                "fixed": sorted(set(new_lines)),
                            },
                            "labels": {"file": "vulnerable", "review": "pending"},
                        }
                    )
                    break
    stats["selected"] = sum(len(v) for v in by_type.values())
    cases = [case for name in TYPE_ORDER for case in by_type[name]]
    return cases, stats


def download_osv(dest: Path) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        return dest
    print(f"下载 OSV PyPI 公告：{OSV_URL}")
    request = urllib.request.Request(OSV_URL, headers={"User-Agent": "edge-secai-finetune/0.1"})
    with urllib.request.urlopen(request, timeout=120) as response, dest.open("wb") as fh:
        while True:
            chunk = response.read(1 << 20)
            if not chunk:
                break
            fh.write(chunk)
    return dest


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="构建真实 CVE 修复对评测集")
    parser.add_argument("--osv-zip", type=Path, help="OSV PyPI all.zip 路径")
    parser.add_argument("--download", action="store_true", help="自动下载 OSV 全量包")
    parser.add_argument("--per-type", type=int, default=5, help="每类最多案例数")
    parser.add_argument("--max-bytes", type=int, default=200_000, help="单文件上限")
    parser.add_argument("--max-advisories", type=int, help="最多扫描多少条公告")
    parser.add_argument("--only-type", action="append", dest="only_types", default=[],
                        metavar="TYPE",
                        help="只抓指定类型（可多次），如 SQL注入、硬编码凭证；缺省抓全部")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    args = parser.parse_args(argv)

    zip_path = args.osv_zip
    if zip_path is None:
        zip_path = args.cache / "osv-pypi-all.zip"
        if args.download or not zip_path.exists():
            zip_path = download_osv(zip_path)
    if not zip_path.exists():
        print(f"找不到 OSV 包：{zip_path}", file=sys.stderr)
        return 2

    started = time.perf_counter()
    cases, stats = build_candidates(
        zip_path,
        per_type=max(1, args.per_type),
        max_bytes=max(1_000, args.max_bytes),
        cache_dir=args.cache,
        out=args.out,
        max_advisories=args.max_advisories,
        only_types=args.only_types or None,
    )
    # 增量模式：与已有 manifest 按 (repo, commit, parent, path) 去重合并。
    # used_ids 每次运行从空开始，子集重跑会重生成 id 并覆盖同名 corpus 目录，
    # 因此不能用 id 判重，要用真实来源。
    if args.only_types:
        existing = []
        if args.out.is_file():
            old = json.loads(args.out.read_text(encoding="utf-8"))
            existing = old.get("cases") or []
        old_cases = existing
        new_cases = cases
        old_keys = {
            (c.get("repo"), c.get("commit"), c.get("parent"), c.get("path"))
            for c in existing
        }
        merged = list(existing)
        added = 0
        for case in new_cases:
            key = (case.get("repo"), case.get("commit"), case.get("parent"), case.get("path"))
            if key in old_keys:
                continue
            old_keys.add(key)
            merged.append(case)
            added += 1
        stats["merged_existing"] = len(existing)
        stats["merged_added"] = added
        stats["selected"] = len(merged)
        cases = merged
        counts = {}
        for case in cases:
            counts[case["vuln_type"]] = counts.get(case["vuln_type"], 0) + 1
        print(
            f"增量合并：已有 {len(existing)}，新增 {added}，总计 {len(cases)}"
            f"（本次只抓 {'、'.join(args.only_types)}）"
        )
    manifest = {
        "version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": {
            "advisories": "OSV PyPI bulk (https://osv.dev)，数据 CC BY 4.0",
            "code": "各仓库许可证，见每条 license；语料不入库",
        },
        "stats": stats,
        "cases": cases,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    elapsed = time.perf_counter() - started
    counts = {name: 0 for name in TYPE_ORDER}
    for case in cases:
        counts[case["vuln_type"]] += 1
    summary = "，".join(f"{name} {counts[name]}" for name in TYPE_ORDER)
    print(f"选中 {len(cases)} 条（{summary}）")
    print(
        f"公告扫描 {stats['advisories']} 条，语义不符 {stats['hint_miss']} 条，"
        f"无提交链接 {stats['no_commit']} 条，错误 {stats['errors']} 次，用时 {elapsed:.1f}s"
    )
    print(f"清单：{args.out}")
    print(f"语料：{args.out.parent / 'corpus'}")
    return 0 if cases else 1


if __name__ == "__main__":
    raise SystemExit(main())
