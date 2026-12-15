#!/usr/bin/env python3
"""目录扫描 CLI（`python3 -m codescan.cli`）：只读收集 `.py` → 分析 → 写报告。

不经过 HTTP 服务，不执行被扫描代码，也不写回被扫描目录。
报告默认写到当前目录；如果当前目录就是被扫描目录，会拒绝并提示用 --out
指定外部路径（只读分析红线）。

基线（--baseline / --write-baseline）只含指纹，不含源码：把上次的确认项
标为“已知”，--strict 只对新增确认项失败，便于在 CI 里只拦新问题。

用法（`python3 scripts/scan_dir.py` 是兼容转发；统一入口 `python3 -m engine.main scan`）：
    python3 -m codescan.cli examples --out /tmp/secai-report.md
    python3 -m codescan.cli . --collect-only
    python3 -m codescan.cli src --format json --no-llm --out /tmp/report.json
    python3 -m codescan.cli src --format html --out /tmp/report.html
    python3 -m codescan.cli src --format sarif --out /tmp/secai.sarif
    python3 -m codescan.cli src --baseline /tmp/old.json --strict
    python3 -m codescan.cli src --write-baseline /tmp/secai-baseline.json

退出码：0 成功；1 有文件执行失败（或 --strict 下有确认/新增确认告警，
或存在降级/无法判定/未研判的未完成判定候选）；2 参数/IO 错误。
"""
from __future__ import annotations

import argparse
import atexit
import json
import os
import shutil
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

BASE_DIR = Path(__file__).resolve().parent.parent

from codescan.baseline import (  # noqa: E402
    BaselineError,
    annotate,
    build_file,
    load_with_root as load_baseline,
)
from codescan.pipeline import analyze  # noqa: E402
from codescan.report import (  # noqa: E402
    FileReport,
    build_json,
    build_sarif,
    render_html,
    render_markdown,
    summarize,
)
from codescan.scanner import rules_digest  # noqa: E402
from codescan.tree import (  # noqa: E402
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_TOTAL_BYTES,
    TreeError,
    collect_python_files,
    read_source as _read_source,
)

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2


class CliError(RuntimeError):
    """参数或输出路径不合法。"""


class _NoModelJudge:
    """--no-llm：不调用模型，候选原样标为降级，避免假装判过。"""

    def judge(self, vuln_type: str, snippet: str) -> SimpleNamespace:
        return SimpleNamespace(
            verdict=None,
            latency_ms=None,
            note="未启用模型判定（--no-llm），直接展示原始告警。",
            degraded=True,
        )


def add_scan_arguments(parser: argparse.ArgumentParser) -> None:
    """scan 子命令的共享参数：`-m codescan.cli` 与 `engine.main scan` 共用一份。

    参数定义只在这里写一次；两处入口只差 prog/描述与 `scan` 字面量子命令。
    """
    parser.add_argument("target", help="要扫描的目录")
    parser.add_argument("--out", help="报告路径（默认写到当前目录）")
    parser.add_argument(
        "--format",
        choices=("md", "json", "html", "sarif"),
        help="报告格式（默认按 --out 后缀，未知后缀用 md）",
    )
    parser.add_argument("--collect-only", action="store_true", help="只列出将扫描的文件，不分析")
    parser.add_argument("--no-llm", action="store_true", help="不调用模型，候选标为降级")
    parser.add_argument("--explain", action="store_true", help="为确认项生成模型建议（较慢）")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="有确认告警或未完成判定的候选时退出码为 1；给了 --baseline 时只对新增确认项失败",
    )
    parser.add_argument(
        "--baseline",
        metavar="PATH",
        help="基线 JSON/指纹文件：其中已确认的条目视为已知，不算新增",
    )
    parser.add_argument(
        "--write-baseline",
        metavar="PATH",
        help="把本次确认项的指纹写成基线文件（不含源码）",
    )
    parser.add_argument("--force", action="store_true", help="覆盖已存在的报告")
    parser.add_argument("--quiet", action="store_true", help="不打印逐文件进度")
    parser.add_argument(
        "--max-files", type=int, default=DEFAULT_MAX_FILES, help="最多扫描文件数（默认 200）"
    )
    parser.add_argument(
        "--max-file-bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help="单文件字节上限（默认 200000）",
    )
    parser.add_argument(
        "--max-total-bytes",
        type=int,
        default=DEFAULT_MAX_TOTAL_BYTES,
        help="全部文件字节上限（默认 20000000）",
    )
    parser.add_argument("--max-findings", type=int, default=3, help="单文件最多研判条数")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codescan",
        description="Sec-AI 目录扫描（只读）：粗筛 → 判定 → 模板，输出 Markdown/JSON/HTML/SARIF 报告。",
        epilog="退出码：0 成功；1 有文件失败或 --strict 下有确认告警；2 参数/IO 错误。",
    )
    add_scan_arguments(parser)
    return parser


def _default_out(fmt: str, now: datetime) -> Path:
    return Path.cwd() / f"secai-report-{now:%Y%m%d-%H%M%S}.{fmt}"


def _check_out(out: Path, root: Path, *, label: str = "报告") -> Path:
    expanded = out.expanduser()
    if expanded.is_symlink():
        raise CliError(f"拒绝写入符号链接：{expanded}")
    resolved = expanded.resolve()
    try:
        resolved.relative_to(root)
    except ValueError:
        return resolved
    raise CliError(
        f"{label}不能写进被扫描目录（只读分析）：{resolved}；"
        "请用 --out / --write-baseline 指定目录外的路径"
    )


def _write_report(
    path: Path, text: str, *, force: bool, label: str = "报告"
) -> None:
    if path.is_symlink():
        raise CliError(f"拒绝写入符号链接：{path}")
    if path.exists() and not force:
        raise CliError(f"{label}已存在：{path}（用 --force 覆盖）")
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    flags |= os.O_TRUNC if force else os.O_EXCL
    fd = os.open(path, flags, 0o640)
    try:
        # --force 覆盖已有文件时不会套用 os.open 的 mode，显式收紧。
        os.fchmod(fd, 0o640)
        payload = text.encode("utf-8")
        while payload:
            written = os.write(fd, payload)
            payload = payload[written:]
    finally:
        os.close(fd)


def _scan_dir_for(root: Path) -> Path:
    """扫描临时目录；若默认目录在被扫描树内，改用系统临时目录（并自动清理）。"""
    base = Path(os.getenv("SCAN_DIR", str(BASE_DIR / "data" / "tmp")))
    try:
        base.resolve().relative_to(root)
    except ValueError:
        return base
    created = Path(tempfile.mkdtemp(prefix="secai-scan-"))
    atexit.register(shutil.rmtree, created, True)
    return created


def _build_scanner(root: Path):
    from codescan.scanner import Scanner

    scan_dir = _scan_dir_for(root)
    scan_dir.mkdir(parents=True, exist_ok=True)
    return Scanner(
        rules_dir=os.getenv("RULES_DIR"),  # None → Scanner 用包内置 codescan/rules
        scan_dir=str(scan_dir),
        semgrep_timeout=float(os.getenv("SEMGREP_TIMEOUT", "3")),
        bandit_timeout=float(os.getenv("BANDIT_TIMEOUT", "2")),
    )


def _build_llm():
    from codescan.llm import OllamaClient

    return OllamaClient()


def _lazy_retrieve(warn):
    """RAG 很重，只有出现确认项时才加载；加载失败只影响模板，不中断扫描。"""
    state: dict = {"fn": None, "failed": False}

    def retrieve(vuln_type: str):
        if state["failed"]:
            return None
        if state["fn"] is None:
            try:
                from codescan.rag import RagStore

                state["fn"] = RagStore(
                    persist_dir=os.getenv("CHROMA_DIR", str(BASE_DIR / "data" / "chroma")),
                    templates_path=os.getenv(
                        "TEMPLATES_PATH", str(BASE_DIR / "data" / "templates.json")
                    ),
                    model_name=os.getenv("EMBED_MODEL", "BAAI/bge-small-zh-v1.5"),
                ).retrieve
            except Exception as exc:
                state["failed"] = True
                warn(f"修复模板检索不可用，报告只保留告警：{type(exc).__name__}: {exc}")
                return None
        return state["fn"](vuln_type)

    return retrieve


def _prepare_scan(
    args: argparse.Namespace, plan, now: datetime, warn
) -> tuple[str, Path, set[str], Path | None]:
    """解析报告格式/路径、读基线、检查基线输出；失败抛 CliError 或 BaselineError。"""
    suffix = (args.out or "").lower()
    if args.format:
        fmt = args.format
    elif suffix.endswith(".json"):
        fmt = "json"
    elif suffix.endswith((".html", ".htm")):
        fmt = "html"
    elif suffix.endswith(".sarif"):
        fmt = "sarif"
    else:
        fmt = "md"
    out_path = Path(args.out) if args.out else _default_out(fmt, now)
    out_path = _check_out(out_path, plan.root)

    if args.explain and args.no_llm:
        raise CliError("--explain 需要模型，不能与 --no-llm 同时使用")

    known: set[str] = set()
    if args.baseline:
        known, baseline_root = load_baseline(args.baseline)
        if baseline_root and Path(baseline_root).name != plan.root.name:
            warn(
                f"基线来自目录 {baseline_root!r}，本次扫描 {plan.root.name!r}；"
                "指纹只按相对路径匹配，请确认是同一项目"
            )

    baseline_out: Path | None = None
    if args.write_baseline:
        baseline_out = _check_out(
            Path(args.write_baseline), plan.root, label="基线文件"
        )
        if baseline_out == out_path:
            raise CliError("--out 与 --write-baseline 不能是同一个文件")
        if baseline_out.exists() and not args.force:
            # 在预热和扫描之前就失败，避免白跑一遍。
            raise CliError(f"基线文件已存在：{baseline_out}（用 --force 覆盖）")

    return fmt, out_path, known, baseline_out


def _setup_analyzer(
    args: argparse.Namespace,
    root: Path,
    *,
    scanner=None,
    judge=None,
    retrieve=None,
    explain=None,
    model_name: str | None = None,
):
    """装配扫描器、判定函数与检索/解释；返回更新后的五个组件。"""
    if scanner is None:
        scanner = _build_scanner(root)
    if judge is None:
        if args.no_llm:
            judge = _NoModelJudge().judge
            model_name = model_name or "未启用（--no-llm）"
        else:
            llm = _build_llm()
            if not args.quiet:
                print("提示：正在预热模型（首次加载约 10–20 秒）", file=sys.stderr)
            # 冷启动第一次判定会撞上 3s 熔断，CLI 必须先预热，否则整批降级。
            llm.warmup()
            judge = llm.judge
            model_name = model_name or llm.model
            if args.explain:
                explain = llm.explain_stream
    if retrieve is None and not args.no_llm:
        retrieve = _lazy_retrieve(lambda message: print(f"提示：{message}", file=sys.stderr))
    return scanner, judge, retrieve, explain, model_name


def _scan_files(plan, args, scanner, judge, retrieve, explain, known) -> list[FileReport]:
    """逐文件分析；单文件失败只记错误，不中断整批。"""
    results: list[FileReport] = []
    total = len(plan.files)
    for position, source in enumerate(plan.files, start=1):
        code, error = _read_source(source.path, args.max_file_bytes)
        if error:
            results.append(FileReport(source.relative, source.size, {}, [], error=error))
        else:
            try:
                analysis = analyze(
                    code,
                    scanner=scanner,
                    judge=judge,
                    retrieve=retrieve,
                    explain=explain,
                    max_findings=args.max_findings,
                )
            except Exception as exc:  # 单文件失败不中断整批
                results.append(
                    FileReport(
                        source.relative,
                        source.size,
                        {},
                        [],
                        error=f"分析异常：{type(exc).__name__}: {exc}",
                    )
                )
            else:
                report = FileReport(
                    source.relative,
                    source.size,
                    analysis.summary,
                    analysis.findings,
                    error=analysis.error,
                )
                annotate(report.findings, source.relative, code, known)
                results.append(report)
        if not args.quiet:
            result = results[-1]
            state = (
                f"错误：{result.error}"
                if result.error
                else f"候选 {int(result.summary.get('total') or 0)}"
                f" · 确认 {int(result.summary.get('confirmed') or 0)}"
                f" · 降级 {int(result.summary.get('degraded') or 0)}"
            )
            print(f"[{position}/{total}] {source.relative}  {state}", file=sys.stderr)
    return results


def _check_baseline_complete(plan, summary) -> int | None:
    """不完整的扫描不能当基线：否则会把没判到的老问题写成“不存在”。"""
    problems = []
    if plan.truncated:
        problems.append("文件被截断")
    if summary["errors"]:
        problems.append(f"{summary['errors']} 个文件执行失败")
    if summary["degraded"]:
        problems.append(f"{summary['degraded']} 条候选降级")
    if not problems:
        return None
    print(
        f"错误：扫描不完整（{'、'.join(problems)}），拒绝写基线；"
        "请修复后重跑，或改用 --baseline 合并",
        file=sys.stderr,
    )
    return EXIT_USAGE


def _render_text(fmt: str, common: dict) -> str:
    if fmt == "json":
        return json.dumps(build_json(**common), ensure_ascii=False, indent=2) + "\n"
    if fmt == "sarif":
        return json.dumps(build_sarif(**common), ensure_ascii=False, indent=2) + "\n"
    if fmt == "html":
        return render_html(**common)
    return render_markdown(**common)


def _write_baseline_file(
    baseline_out: Path, results, plan, generated_at: str, *, force: bool
) -> int | None:
    current = {
        item["fingerprint"]
        for result in results
        for item in result.findings
        if item.get("status") == "confirmed" and item.get("fingerprint")
    }
    # 基线可能随仓库提交，只记目录名，不写绝对路径。
    payload = build_file(
        current,
        root=plan.root.name or str(plan.root),
        generated_at=generated_at,
    )
    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    try:
        _write_report(baseline_out, text, force=force, label="基线文件")
    except (CliError, OSError) as exc:
        print(f"错误：无法写入基线：{exc}", file=sys.stderr)
        return EXIT_USAGE
    return None


def _exit_code(summary: dict, args: argparse.Namespace) -> int:
    if summary["errors"]:
        return EXIT_FINDINGS
    if not args.strict:
        return EXIT_OK
    failing = summary["new_confirmed"] if args.baseline else summary["confirmed"]
    if failing:
        return EXIT_FINDINGS
    # 降级/无法判定/未研判的候选没有被证明安全；严格模式下不能静默放行，
    # 否则 --no-llm 或模型熔断时 CI 会把「没判过」当成「没问题」。
    unresolved = summary["degraded"] + summary["dropped"] + summary["unjudged"]
    if unresolved:
        print(
            f"严格模式：{unresolved} 条候选未完成判定"
            f"（降级 {summary['degraded']} · 无法判定 {summary['dropped']}"
            f" · 未研判 {summary['unjudged']}），视为未通过。",
            file=sys.stderr,
        )
        return EXIT_FINDINGS
    return EXIT_OK


def run(
    args: argparse.Namespace,
    *,
    scanner=None,
    judge=None,
    retrieve=None,
    explain=None,
    model_name: str | None = None,
    now: datetime | None = None,
) -> int:
    now = now or datetime.now()
    warn = lambda message: print(f"提示：{message}", file=sys.stderr)

    if args.collect_only and (args.baseline or args.write_baseline):
        print(
            "错误：--collect-only 只列文件，不能与 --baseline / --write-baseline 组合",
            file=sys.stderr,
        )
        return EXIT_USAGE

    try:
        plan = collect_python_files(
            args.target,
            max_files=args.max_files,
            max_file_bytes=args.max_file_bytes,
            max_total_bytes=args.max_total_bytes,
        )
    except TreeError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return EXIT_USAGE

    if args.collect_only:
        for source in plan.files:
            print(f"{source.size:>9}  {source.relative}")
        note = "（已达到上限，已截断）" if plan.truncated else ""
        print(f"共 {len(plan.files)} 个文件，{plan.total_bytes} 字节{note}")
        if plan.skipped:
            print(f"跳过：{plan.skipped}")
        return EXIT_OK

    try:
        fmt, out_path, known, baseline_out = _prepare_scan(args, plan, now, warn)
    except (CliError, BaselineError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return EXIT_USAGE

    scanner, judge, retrieve, explain, model_name = _setup_analyzer(
        args,
        plan.root,
        scanner=scanner,
        judge=judge,
        retrieve=retrieve,
        explain=explain,
        model_name=model_name,
    )
    results = _scan_files(plan, args, scanner, judge, retrieve, explain, known)

    meta = {
        "rules": scanner.rule_count(),
        "rules_sha256": rules_digest(scanner.rule_files()),
        "model": model_name or "—",
    }
    if args.baseline:
        meta["baseline"] = str(Path(args.baseline).expanduser())
        meta["baseline_known"] = len(known)
    generated_at = now.strftime("%Y-%m-%d %H:%M:%S")
    summary = summarize(results)

    if baseline_out is not None:
        error = _check_baseline_complete(plan, summary)
        if error:
            return error

    common = {
        "root": str(plan.root),
        "results": results,
        "meta": meta,
        "skipped": plan.skipped,
        "truncated": plan.truncated,
        "generated_at": generated_at,
    }
    text = _render_text(fmt, common)

    try:
        _write_report(out_path, text, force=args.force)
    except (CliError, OSError) as exc:
        print(f"错误：无法写入报告：{exc}", file=sys.stderr)
        return EXIT_USAGE

    if baseline_out is not None:
        error = _write_baseline_file(
            baseline_out, results, plan, generated_at, force=args.force
        )
        if error:
            return error

    confirmed_text = f"确认 {summary['confirmed']}"
    if args.baseline:
        confirmed_text += (
            f"（新增 {summary['new_confirmed']} · 已知 {summary['known_confirmed']}）"
        )
    print(
        f"扫描 {summary['files']} 个文件：{confirmed_text} · "
        f"降级 {summary['degraded']} · "
        f"误报/排除 {summary['false_positive'] + summary['suppressed']} · "
        f"无法判定 {summary['dropped']} · "
        f"未研判 {summary['unjudged']} · 执行错误 {summary['errors']}"
    )
    print(f"报告：{out_path}")
    if baseline_out is not None:
        print(f"基线：{baseline_out}")
    return _exit_code(summary, args)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
