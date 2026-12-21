#!/usr/bin/env python3
"""检查同一次提交是否同时改了评测样例与评测逻辑。

用法：
    python3 scripts/check_eval_change.py --base <sha> --head <sha>   # 逐提交检查范围
    python3 scripts/check_eval_change.py --files a.json engine/casework/agent.py
    python3 scripts/check_eval_change.py --staged

范围模式按提交逐个判断：提交信息含 `Allow-Eval-Change: 原因` 时显式豁免并打印提示
（留可见痕迹，不会静默放行）。退出码：0 通过；1 有提交同时改动（拒绝）；2 参数或 git 失败。
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bench.agent_lite.guard import check, has_override


def _git_files(args: list[str]) -> list[str]:
    proc = subprocess.run(
        ["git", *args], cwd=ROOT, capture_output=True, text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "git 失败")
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def _commit_files(sha: str) -> list[str]:
    return _git_files(
        ["diff-tree", "--no-commit-id", "--name-only", "-r", "--root", sha])


def _commit_message(sha: str) -> str:
    proc = subprocess.run(
        ["git", "show", "-s", "--format=%B", sha], cwd=ROOT,
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "git show 失败")
    return proc.stdout


def check_range(base: str, head: str) -> int:
    if set(base) == {"0"}:
        return 0
    try:
        commits = _git_files(["log", "--format=%H", f"{base}..{head}"])
    except RuntimeError as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 2
    failed = False
    for sha in commits:
        try:
            files = _commit_files(sha)
            message = _commit_message(sha)
        except RuntimeError as exc:
            print(f"[error] {exc}", file=sys.stderr)
            return 2
        if has_override(message):
            print(f"[note] {sha[:12]} 使用 Allow-Eval-Change 显式豁免", file=sys.stderr)
            continue
        problems = check(files)
        if problems:
            failed = True
            print(f"[commit {sha[:12]}]", file=sys.stderr)
            for line in problems:
                print(line, file=sys.stderr)
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="评测样例与逻辑同改动守卫")
    parser.add_argument("--base", help="起始提交（不含）")
    parser.add_argument("--head", help="结束提交（含）")
    parser.add_argument("--staged", action="store_true", help="检查暂存区")
    parser.add_argument("--files", nargs="+", help="直接给文件列表")
    args = parser.parse_args(argv)

    if args.files:
        files = args.files
    elif args.staged:
        try:
            files = _git_files(["diff", "--cached", "--name-only"])
        except RuntimeError as exc:
            print(f"[error] {exc}", file=sys.stderr)
            return 2
    elif args.base and args.head:
        return check_range(args.base, args.head)
    else:
        parser.error("需要 --base/--head、--staged 或 --files")

    problems = check(files)
    if problems:
        for line in problems:
            print(line, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
