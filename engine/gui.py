"""桌面一键体验：一个按钮启动内置示例，生成报告并打开浏览器。

只封装 `engine.main demo`，不新增检测逻辑、不联网、不执行处置；GUI 只负责
把“跑示例 → 写 HTML → 打开报告”串起来。缺少 tkinter 时回退提示命令行用法。
"""
from __future__ import annotations

import contextlib
import io
import json
import sys
import webbrowser
from pathlib import Path


def default_report_path() -> Path:
    """桌面按钮默认写到的报告路径：当前目录，方便用户直接看到文件。"""
    return Path.cwd() / "sec-ai-demo.html"


def run_demo_to_file(out_html: str | Path) -> tuple[int, dict | None, str]:
    """调用 demo 生成报告；返回（退出码、报告 dict、stderr 文本）。"""
    from .main import main

    out = Path(out_html)
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(["demo", "--json", "--out-html", str(out)])
    report = None
    if code == 0:
        try:
            report = json.loads(stdout.getvalue())
        except json.JSONDecodeError:
            report = None
    return code, report, stderr.getvalue()


def launch(*, open_browser: bool = True) -> int:
    """打开桌面窗口，按钮点击后生成报告。返回进程退出码。"""
    try:
        import tkinter as tk
        from tkinter import messagebox
    except ImportError as exc:  # pragma: no cover - 取决于运行环境
        print(
            "错误：当前 Python 缺少 tkinter，无法启动桌面窗口；"
            "可改用 python3 -m engine demo",
            file=sys.stderr,
        )
        return 2

    root = tk.Tk()
    root.title("Sec-AI 一键体验")
    root.geometry("580x330")
    root.minsize(520, 240)

    status = tk.StringVar(value="点击按钮：用内置示例跑通全部域，并打开 HTML 报告。")
    result_path: list[Path] = []

    def open_report() -> None:
        if not result_path:
            return
        out = result_path[0]
        if not out.exists():
            messagebox.showerror("报告不存在", f"找不到报告文件：{out}")
            return
        opened = webbrowser.open(out.as_uri())
        if not opened:
            messagebox.showinfo("报告已生成", f"浏览器未能自动打开，请手动打开：\n{out}")

    title = tk.Label(root, text="Sec-AI 一键体验", font=("Sans", 18, "bold"))
    title.pack(pady=(20, 6))
    note = tk.Label(
        root,
        text="只读、离线、不执行处置；发现均为 UNCONFIRMED 候选，需人工复核。",
        fg="#57606a",
        wraplength=520,
        justify="center",
    )
    note.pack(pady=(0, 14))

    def start() -> None:
        button.config(state="disabled", text="正在运行…")
        status.set("正在用内置示例跑通全部域，请稍候…")
        root.update_idletasks()
        out = default_report_path()
        code, report, err = run_demo_to_file(out)
        if code != 0 or report is None:
            status.set("演示失败")
            messagebox.showerror("演示失败", err.strip() or "未知错误")
            button.config(state="normal", text="重试")
            return
        summary = report["summary"]
        result_path[:] = [out]
        status.set(
            f"完成：{summary['domains']} 个域，{summary['findings']} 条候选发现\n"
            f"报告：{out}"
        )
        button.config(state="normal", text="重新生成并打开报告")
        open_button.config(state="normal")
        if open_browser:
            try:
                if not webbrowser.open(out.as_uri()):
                    messagebox.showinfo("报告已生成", f"请手动打开：\n{out}")
            except Exception:  # pragma: no cover - 浏览器异常不影响报告
                messagebox.showinfo("报告已生成", str(out))

    button = tk.Button(
        root,
        text="开始演示",
        font=("Sans", 14, "bold"),
        width=18,
        height=2,
        command=start,
    )
    button.pack(pady=6)
    open_button = tk.Button(
        root, text="打开报告", font=("Sans", 11), width=18,
        state="disabled", command=open_report,
    )
    open_button.pack(pady=(0, 4))
    status_label = tk.Label(
        root, textvariable=status, fg="#1f2328", wraplength=520, justify="center"
    )
    status_label.pack(pady=(10, 4))

    root.mainloop()
    return 0


__all__ = ["default_report_path", "launch", "run_demo_to_file"]
