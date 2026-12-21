"""靶场运行器：构建隔离容器 → 跑行为 → 采集 → 平台检测 → 清理。

设计要点：
- 只有 Docker 操作走 `subprocess`（且只作用于 `lab/docker-compose.yml` 这台一次性隔离
  靶场容器）；检测、采集解析全部复用平台自身模块，不在这里实现任何检测逻辑。
- 供命令行 `lab/run.sh` 与图形面板 `lab/panel.py` 共用，避免两套流程漂移。
- 默认先试 `debian:bookworm-slim`；构建失败且用户没指定镜像时，自动改用镜像站重试。
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
for _p in (str(ROOT_DIR), str(LAB_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

COMPOSE_FILE = LAB_DIR / "docker-compose.yml"
BEHAVIORS_DIR = LAB_DIR / "behaviors"
RUNS_DIR = LAB_DIR / "runs"
DEFAULT_BASE_IMAGE = "debian:bookworm-slim"
MIRROR_BASE_IMAGE = "docker.m.daocloud.io/library/debian:bookworm-slim"


class LabError(RuntimeError):
    """靶场运行失败（Docker 不可用、构建失败、容器未就绪等）。"""


@dataclass
class LabResult:
    ok: bool
    run_dir: Path | None = None
    report_html: Path | None = None
    report_md: Path | None = None
    summary: dict = field(default_factory=dict)
    error: str = ""


def available_behaviors() -> list[str]:
    """返回 behaviors 目录下按文件名排序的 *.sh 文件名列表。"""
    if not BEHAVIORS_DIR.is_dir():
        return []
    return sorted(p.name for p in BEHAVIORS_DIR.glob("*.sh") if p.is_file())


def behavior_label(name: str) -> str:
    """从行为脚本的注释里取一句人类可读说明；取不到就用文件名。"""
    path = BEHAVIORS_DIR / name
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return name
    for raw in lines[:6]:
        line = raw.strip()
        if line.startswith("#!"):
            continue
        if line.startswith("#"):
            text = line.lstrip("#").strip()
            if text:
                return text
    return name


# 内置场景的短标题（面板/网页更好读）；其余脚本取注释并截断。
SHORT_LABELS = {
    "10_start_plaintext_admin.sh": "暴露明文管理端口（23/telnet）",
    "20_web_sqli.sh": "Web SQL 注入尝试",
    "30_web_traversal.sh": "敏感文件 / 路径穿越请求",
    "40_web_sensitive.sh": "敏感路径探测 + sqlmap 扫描",
    "50_web_scan_404.sh": "目录扫描（大量 404）",
}


def behavior_title(name: str) -> str:
    """给界面用的短标题：内置场景用固定短名，其余取注释并截断。"""
    if name in SHORT_LABELS:
        return SHORT_LABELS[name]
    label = behavior_label(name)
    return label if len(label) <= 28 else label[:27] + "…"


def _docker(args: list[str], *, env: dict, timeout: int, log=None) -> subprocess.CompletedProcess:
    cmd = ["docker", "compose", "-f", str(COMPOSE_FILE), *args]
    try:
        return subprocess.run(
            cmd, capture_output=True, text=True, env=env, timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise LabError(f"Docker 命令超时：{' '.join(args)}") from exc
    except FileNotFoundError as exc:
        raise LabError("未找到 docker 命令，请先安装并启动 Docker。") from exc


def _tail(text: str, limit: int = 800) -> str:
    text = (text or "").strip()
    return text[-limit:] if len(text) > limit else text


def _select_behaviors(requested: list[str] | None, log) -> list[str]:
    all_names = available_behaviors()
    if requested is None:
        return all_names
    wanted = set(requested)
    chosen = [n for n in all_names if n in wanted]
    for name in requested:
        if name not in all_names:
            log(f"跳过不存在的行为脚本：{name}")
    return chosen


def _new_run_dir() -> Path:
    """创建唯一的运行目录，避免同一秒内并发/连续运行互相覆盖。"""
    stem = time.strftime("%Y%m%d-%H%M%S")
    for index in range(1000):
        candidate = RUNS_DIR / (stem if index == 0 else f"{stem}_{index}")
        try:
            candidate.mkdir(parents=True, exist_ok=False)
        except FileExistsError:
            continue
        return candidate
    raise LabError("无法创建唯一的运行目录：路径已被占用")


def _summary_line(summary: dict) -> str:
    domains = summary.get("domains", 0)
    findings = summary.get("findings", 0)
    by_domain = summary.get("by_domain") or {}
    if by_domain:
        detail = "、".join(f"{k} {v}" for k, v in by_domain.items())
        return f"{domains} 个域，{findings} 条候选发现（{detail}）"
    return f"{domains} 个域，{findings} 条候选发现"


def run_lab(
    *,
    behaviors: list[str] | None = None,
    base_image: str | None = None,
    log=print,
    keep: bool = False,
    run_dir: Path | None = None,
) -> LabResult:
    """执行一次完整靶场流程；失败抛 LabError。成功返回 LabResult。"""
    if shutil.which("docker") is None:
        raise LabError("未找到 docker 命令，请先安装并启动 Docker。")

    if run_dir is None:
        run_dir = _new_run_dir()
    else:
        run_dir = Path(run_dir)
        run_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    if base_image:
        env["BASE_IMAGE"] = base_image

    try:
        log("构建并启动靶场容器（首次需拉取镜像/安装依赖）…")
        build = _docker(["build"], env=env, timeout=1200)
        if build.returncode != 0 and not base_image:
            log("默认镜像构建失败，改用镜像站重试…")
            env["BASE_IMAGE"] = MIRROR_BASE_IMAGE
            build = _docker(["build"], env=env, timeout=1200)
        if build.returncode != 0:
            raise LabError(
                "镜像构建失败（可设置 BASE_IMAGE 指向可达镜像源）：\n"
                + _tail(build.stderr))
        up = _docker(["up", "-d"], env=env, timeout=180)
        if up.returncode != 0:
            raise LabError("容器启动失败：\n" + _tail(up.stderr))

        log("等待目标容器就绪…")
        ready = False
        for _ in range(30):
            probe = _docker(
                ["exec", "-T", "target", "curl", "-fsS", "-o", "/dev/null",
                 "http://127.0.0.1/"],
                env=env, timeout=20)
            if probe.returncode == 0:
                ready = True
                break
            time.sleep(1)
        if not ready:
            raise LabError("目标容器未在 30 秒内就绪。")

        selected = _select_behaviors(behaviors, log)
        log(f"执行行为脚本（{len(selected)} 个）…")
        for name in selected:
            log(f"  - {name}")
            proc = _docker(
                ["exec", "-T", "-w", "/", "target", "sh", f"/lab/behaviors/{name}"],
                env=env, timeout=120)
            if proc.returncode != 0:
                log(f"    行为失败：{name}（继续）")
            elif proc.stdout.strip():
                log("    " + proc.stdout.strip())
        time.sleep(1)

        log("采集容器监听端口与 Nginx 访问日志…")
        ss = _docker(["exec", "-T", "target", "ss", "-H", "-lntu"], env=env, timeout=60)
        (run_dir / "ss.txt").write_text(ss.stdout or "", encoding="utf-8")
        access = _docker(
            ["exec", "-T", "target", "cat", "/var/log/nginx/access.log"],
            env=env, timeout=60)
        (run_dir / "access.log").write_text(access.stdout or "", encoding="utf-8")

        import collect  # 同目录模块

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            collect.main([
                "--ss-file", str(run_dir / "ss.txt"),
                "--access-log", str(run_dir / "access.log"),
                "--out-dir", str(run_dir),
                "--hostname", "lab-target",
                "--os", "debian-bookworm (lab)",
                "--arch", platform.machine(),
            ])
        if buf.getvalue().strip():
            log(buf.getvalue().strip())

        log("运行平台离线检测…")
        from engine import main as engine_main

        report_html = run_dir / "report.html"
        report_md = run_dir / "report.md"
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.main([
                "overview",
                "--host", str(run_dir / "host.jsonl"),
                "--web", str(run_dir / "web.jsonl"),
                "--out-html", str(report_html),
                "--out-md", str(report_md),
                "--json",
            ])
        if code >= 2:
            raise LabError("检测失败：\n" + _tail(err.getvalue()))
        try:
            summary = json.loads(out.getvalue())
        except json.JSONDecodeError as exc:
            raise LabError("检测输出无法解析") from exc
        log("检测完成：" + _summary_line(summary.get("summary", {})))
        return LabResult(
            ok=True,
            run_dir=run_dir,
            report_html=report_html,
            report_md=report_md,
            summary=summary,
        )
    finally:
        if not keep:
            _docker(["down", "-v"], env=env, timeout=120)


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="lab/labrun.py",
        description="运行 Sec-AI 最小检测靶场（隔离容器，只读离线检测）。",
    )
    parser.add_argument(
        "--behaviors", default="",
        help="逗号分隔的行为脚本文件名；省略则跑全部 behaviors/*.sh",
    )
    parser.add_argument("--base-image", default=None,
                        help="基础镜像（默认 debian:bookworm-slim，失败自动改镜像站）")
    parser.add_argument("--keep", action="store_true", help="结束后保留容器便于排查")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    requested = [n.strip() for n in args.behaviors.split(",") if n.strip()]
    try:
        result = run_lab(
            behaviors=requested or None,
            base_image=args.base_image,
            keep=args.keep,
        )
    except LabError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1
    print(f"完成：{result.run_dir}")
    print(f"报告：{result.report_html}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
