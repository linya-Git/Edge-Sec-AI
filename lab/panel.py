"""Sec-AI 靶场操控面板（Tkinter）：勾选场景 → 一键运行 → 打开报告。

给不用代码的用户用：预置几个“高危行为”场景，勾选后点“运行检测”即可。
所有行为都在一次性隔离 Docker 容器内执行，检测只读离线、结果均为 UNCONFIRMED
候选，需人工复核；本面板不提供任何真实处置动作。

界面只做调度，具体流程在 lab/labrun.py（与命令行 `bash lab/run.sh` 共用）。
"""
from __future__ import annotations

import queue
import shutil
import sys
import threading
import webbrowser
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import labrun  # noqa: E402


def scenario_items() -> list[tuple[str, str]]:
    """返回（脚本文件名, 人类可读短标题）列表，供勾选。"""
    return [(name, labrun.behavior_title(name)) for name in labrun.available_behaviors()]


def launch() -> int:
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox, ttk
    except ImportError:  # pragma: no cover - 取决于运行环境
        print("错误：当前 Python 缺少 tkinter，无法打开操控面板。", file=sys.stderr)
        return 2

    root = tk.Tk()
    root.title("Sec-AI 靶场操控面板")
    root.geometry("720x720")
    root.minsize(600, 560)

    state: dict = {
        "vars": {},           # 文件名 -> BooleanVar
        "report": [],         # 最近报告路径
        "running": False,
    }
    q: "queue.Queue[tuple[str, object]]" = queue.Queue()

    title = tk.Label(root, text="Sec-AI 靶场操控面板", font=("Sans", 18, "bold"))
    title.pack(pady=(16, 2))
    subtitle = tk.Label(
        root,
        text="勾选要模拟的风险行为，点“运行检测”。全部在一次性隔离容器内完成，用后即删。",
        fg="#57606a", wraplength=660, justify="center",
    )
    subtitle.pack(pady=(0, 10))

    # —— 场景勾选区 ——
    scenario_box = ttk.LabelFrame(root, text="检测场景（可多选）")
    scenario_box.pack(fill="x", padx=16, pady=(0, 6))
    list_frame = tk.Frame(scenario_box)
    list_frame.pack(fill="x", padx=8, pady=8)

    def refresh_scenarios(keep_existing: bool = True) -> None:
        previous = {n: v.get() for n, v in state["vars"].items()} if keep_existing else {}
        for widget in list_frame.winfo_children():
            widget.destroy()
        state["vars"].clear()
        items = scenario_items()
        for i, (name, _label) in enumerate(items):
            var = tk.BooleanVar(value=previous.get(name, True))
            state["vars"][name] = var
            tk.Checkbutton(
                list_frame, text=labrun.behavior_title(name), variable=var, anchor="w",
                font=("Sans", 10), justify="left",
            ).grid(row=i, column=0, sticky="w", padx=6, pady=2)
        if not items:
            tk.Label(list_frame, text="（behaviors 目录下还没有脚本）", fg="#8c959f").grid(
                row=0, column=0, sticky="w")

    refresh_scenarios(keep_existing=False)

    # —— 选择辅助按钮 ——
    helper = tk.Frame(root)
    helper.pack(fill="x", padx=16)

    def select_all(value: bool) -> None:
        for var in state["vars"].values():
            var.set(value)

    def add_script() -> None:
        src = filedialog.askopenfilename(
            title="选择行为脚本（*.sh）",
            filetypes=[("Shell 脚本", "*.sh"), ("全部文件", "*")],
        )
        if not src:
            return
        src_path = Path(src)
        target = labrun.BEHAVIORS_DIR / f"custom_{src_path.name}"
        index = 1
        while target.exists():
            target = labrun.BEHAVIORS_DIR / f"custom_{index}_{src_path.name}"
            index += 1
        try:
            shutil.copyfile(src_path, target)
        except OSError as exc:
            messagebox.showerror("添加失败", str(exc))
            return
        refresh_scenarios(keep_existing=True)
        if target.name in state["vars"]:
            state["vars"][target.name].set(True)

    ttk.Button(helper, text="全选", command=lambda: select_all(True)).pack(side="left")
    ttk.Button(helper, text="全不选", command=lambda: select_all(False)).pack(side="left", padx=(6, 0))
    ttk.Button(helper, text="添加行为脚本…", command=add_script).pack(side="left", padx=(6, 0))

    # —— 运行 / 打开 ——
    actions = tk.Frame(root)
    actions.pack(fill="x", padx=16, pady=10)
    run_button = tk.Button(
        actions, text="运行检测", font=("Sans", 13, "bold"), width=14, height=2,
    )
    run_button.pack(side="left")
    open_button = tk.Button(
        actions, text="打开报告", font=("Sans", 11), width=12,
        state="disabled",
    )
    open_button.pack(side="left", padx=(10, 0))

    status = tk.StringVar(value="就绪。")
    tk.Label(root, textvariable=status, fg="#1f2328", anchor="w",
             wraplength=680, justify="left").pack(fill="x", padx=18)

    # —— 日志区 ——
    log_frame = tk.Frame(root)
    log_frame.pack(fill="both", expand=True, padx=16, pady=(6, 4))
    log_text = tk.Text(log_frame, height=12, wrap="word", state="disabled",
                       bg="#0d1117", fg="#c9d1d9", insertbackground="#c9d1d9")
    scrollbar = tk.Scrollbar(log_frame, command=log_text.yview)
    log_text.configure(yscrollcommand=scrollbar.set)
    log_text.pack(side="left", fill="both", expand=True)
    scrollbar.pack(side="right", fill="y")

    note = tk.Label(
        root,
        text="只读、离线、不执行处置；发现均为 UNCONFIRMED 候选，需人工复核。"
             "容器无外网出口、无特权，运行结束自动删除。",
        fg="#8c959f", wraplength=680, justify="center",
    )
    note.pack(pady=(0, 12))

    def append_log(text: str) -> None:
        log_text.configure(state="normal")
        log_text.insert("end", text.rstrip() + "\n")
        log_text.see("end")
        log_text.configure(state="disabled")

    def open_report() -> None:
        if not state["report"]:
            return
        path = Path(state["report"][0])
        if not path.exists():
            messagebox.showerror("报告不存在", f"找不到报告文件：\n{path}")
            return
        if not webbrowser.open(path.as_uri()):
            messagebox.showinfo("报告已生成", f"请手动打开：\n{path}")

    def finish(result: "labrun.LabResult") -> None:
        state["running"] = False
        run_button.config(state="normal", text="重新运行检测")
        summary = (result.summary or {}).get("summary", {})
        domains = summary.get("domains", 0)
        findings = summary.get("findings", 0)
        status.set(f"完成：{domains} 个域，{findings} 条候选发现。报告已生成。")
        append_log(f"报告：{result.report_html}")
        if result.report_html:
            state["report"][:] = [result.report_html]
            open_button.config(state="normal")

    def fail(message: str) -> None:
        state["running"] = False
        run_button.config(state="normal", text="重试")
        status.set("运行失败，请查看下方日志。")
        append_log(message)
        messagebox.showerror("运行失败", message)

    def worker(selected: list[str]) -> None:
        try:
            result = labrun.run_lab(
                behaviors=selected,
                log=lambda msg: q.put(("log", msg)),
            )
            q.put(("done", result))
        except Exception as exc:  # noqa: BLE001 - 面板需要兜底显示
            q.put(("error", str(exc)))

    def start() -> None:
        if not ready["ok"] or state["running"]:
            return
        selected = [name for name, var in state["vars"].items() if var.get()]
        if not selected:
            messagebox.showwarning("未选择场景", "请至少勾选一个检测场景。")
            return
        state["running"] = True
        run_button.config(state="disabled", text="运行中…")
        open_button.config(state="disabled")
        status.set("正在运行：构建容器 → 执行行为 → 采集 → 检测，请稍候…")
        append_log("—— 开始运行 ——")
        threading.Thread(target=worker, args=(selected,), daemon=True).start()

    def poll() -> None:
        try:
            while True:
                kind, payload = q.get_nowait()
                if kind == "log":
                    append_log(str(payload))
                elif kind == "done":
                    finish(payload)  # type: ignore[arg-type]
                elif kind == "error":
                    fail(str(payload))
        except queue.Empty:
            pass
        root.after(120, poll)

    run_button.config(command=start)
    open_button.config(command=open_report)
    # 窗口完全显示后再允许触发运行，避免某些窗口管理器在映射时投递按键事件。
    ready = {"ok": False}
    root.after(800, lambda: ready.__setitem__("ok", True))
    root.after(120, poll)
    root.mainloop()
    return 0


def main() -> int:
    return launch()


if __name__ == "__main__":
    raise SystemExit(main())
