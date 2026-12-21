"""Sec-AI 靶场本地 Web 操控台（标准库 http.server，仅监听 127.0.0.1）。

- 浏览器打开一个现代控制台页面：勾选场景 → 运行 → 看日志 → 打开报告；
- 运行逻辑复用 lab/labrun.py，本文件只做 HTTP 调度与作业状态管理；
- 不联网、无外部资源、无第三方依赖；脚本增删限于本地 behaviors 目录。
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

LAB_DIR = Path(__file__).resolve().parent
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import labrun  # noqa: E402

HERE = LAB_DIR
INDEX_HTML = HERE / "webui.html"
BEHAVIORS_DIR = labrun.BEHAVIORS_DIR

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.sh$")
_MAX_SCRIPT_BYTES = 64 * 1024

_LOCK = threading.Lock()
_STATE: dict = {
    "running": False,
    "log": [],
    "summary": None,
    "high": 0,
    "error": None,
    "report": None,
}
_SERVER: ThreadingHTTPServer | None = None


# ------------------------------ 纯函数（可单测） ------------------------------

def behavior_payload() -> dict:
    return {
        "behaviors": [
            {"name": name, "label": labrun.behavior_title(name)}
            for name in labrun.available_behaviors()
        ]
    }


def safe_script_name(raw: str) -> str:
    """校验并补全行为脚本文件名；不合法抛 ValueError。"""
    name = (raw or "").strip()
    if not name:
        raise ValueError("文件名不能为空")
    if "/" in name or "\\" in name or ".." in name:
        raise ValueError("文件名不能包含路径分隔符")
    if not name.endswith(".sh"):
        name += ".sh"
    if len(name) > 64:
        raise ValueError("文件名过长")
    if not _NAME_RE.match(name):
        raise ValueError("文件名只能包含字母、数字、点、下划线、短横线")
    return name


def save_behavior(raw_name: str, content: str, dest_dir: Path | None = None) -> str:
    """把一段脚本内容写入 behaviors 目录（默认），返回最终文件名。"""
    name = safe_script_name(raw_name)
    if not isinstance(content, str) or not content.strip():
        raise ValueError("脚本内容不能为空")
    if len(content.encode("utf-8")) > _MAX_SCRIPT_BYTES:
        raise ValueError("脚本内容过大")
    target_dir = Path(dest_dir) if dest_dir else BEHAVIORS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / name
    if target.exists():
        stem = target.stem
        index = 1
        while (target_dir / f"{stem}_{index}.sh").exists():
            index += 1
        target = target_dir / f"{stem}_{index}.sh"
    target.write_text(content if content.endswith("\n") else content + "\n",
                      encoding="utf-8")
    return target.name


def request_allowed(headers) -> tuple[bool, int, str]:
    """写请求的同源 / JSON 校验，返回 (是否允许, 拒绝状态码, 原因)。

    - 只接受 `application/json`（挡住跨站 no-cors 表单类简单请求，因为 json 会触发预检）；
    - 若带 `Origin`，必须与本机 Host 同源；
    - 若带 `Sec-Fetch-Site`，只允许 same-origin / none。
    """
    ctype = (headers.get("Content-Type") or "").split(";")[0].strip().lower()
    if ctype != "application/json":
        return False, 415, "Content-Type 必须是 application/json"
    origin = headers.get("Origin")
    host = headers.get("Host")
    if origin is not None and (not host or origin != f"http://{host}"):
        return False, 403, "跨站请求被拒绝"
    site = headers.get("Sec-Fetch-Site")
    if site and site not in ("same-origin", "none"):
        return False, 403, "跨站请求被拒绝"
    return True, 200, ""


def _high_count(report: dict) -> int:
    total = 0
    for domain in report.get("domains") or []:
        for row in domain.get("rows") or []:
            if str(row.get("severity", "")).lower() == "high":
                total += 1
    return total


def _snapshot() -> dict:
    with _LOCK:
        summary = _STATE["summary"]
        return {
            "running": _STATE["running"],
            "log": list(_STATE["log"]),
            "summary": summary,
            "high": _STATE["high"],
            "error": _STATE["error"],
            "report_ready": bool(_STATE["report"]),
        }


def _append_log(message: str) -> None:
    with _LOCK:
        _STATE["log"].append(str(message))


def _job_run(behaviors: list[str]) -> None:
    try:
        result = labrun.run_lab(behaviors=behaviors, log=_append_log)
        report = result.summary or {}
        with _LOCK:
            _STATE["summary"] = report.get("summary", {})
            _STATE["high"] = _high_count(report)
            _STATE["report"] = str(result.report_html) if result.report_html else None
    except Exception as exc:  # noqa: BLE001 - 作业失败要回显给页面
        with _LOCK:
            _STATE["error"] = str(exc)
    finally:
        with _LOCK:
            _STATE["running"] = False


def start_job(behaviors: list[str]) -> bool:
    """启动一次运行作业；已在运行则返回 False。"""
    with _LOCK:
        if _STATE["running"]:
            return False
        _STATE.update({
            "running": True, "log": [], "summary": None,
            "high": 0, "error": None, "report": None,
        })
    threading.Thread(target=_job_run, args=(list(behaviors),), daemon=True).start()
    return True


# ------------------------------ HTTP 处理 ------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "SecAI-Lab/1.0"

    def log_message(self, *args) -> None:  # 静默默认访问日志
        return

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, payload: dict) -> None:
        self._send(code, json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8")

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            return {}
        if length <= 0 or length > 1_000_000:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {}
        return data if isinstance(data, dict) else {}

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPServer 约定
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            if not INDEX_HTML.exists():
                self._send(500, b"webui.html missing", "text/plain; charset=utf-8")
                return
            self._send(200, INDEX_HTML.read_bytes(), "text/html; charset=utf-8")
        elif path == "/api/behaviors":
            self._json(200, behavior_payload())
        elif path == "/api/status":
            self._json(200, _snapshot())
        elif path == "/api/report":
            with _LOCK:
                report = _STATE["report"]
            target = Path(report) if report else None
            if target and target.exists():
                self._send(200, target.read_bytes(), "text/html; charset=utf-8")
            else:
                self._send(404, b"report not ready", "text/plain; charset=utf-8")
        else:
            self._send(404, b"not found", "text/plain; charset=utf-8")

    def do_POST(self) -> None:  # noqa: N802
        allowed, code, reason = request_allowed(self.headers)
        if not allowed:
            self._json(code, {"error": reason})
            return
        path = urlparse(self.path).path
        data = self._read_json()
        if path == "/api/run":
            behaviors = data.get("behaviors") or []
            if not isinstance(behaviors, list) or not all(isinstance(b, str) for b in behaviors):
                self._json(400, {"error": "behaviors 必须是字符串数组"})
                return
            if not behaviors:
                self._json(400, {"error": "请至少选择一个行为脚本"})
                return
            if not start_job(behaviors):
                self._json(409, {"error": "已有任务在运行"})
                return
            self._json(200, {"ok": True})
        elif path == "/api/behaviors":
            try:
                name = save_behavior(data.get("name", ""), data.get("content", ""))
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
                return
            self._json(200, {"ok": True, "name": name})
        else:
            self._send(404, b"not found", "text/plain; charset=utf-8")


def _bind(port: int) -> tuple[ThreadingHTTPServer, int]:
    last_error: Exception | None = None
    for candidate in range(port, port + 25):
        try:
            return ThreadingHTTPServer(("127.0.0.1", candidate), Handler), candidate
        except OSError as exc:  # 端口占用，换一个
            last_error = exc
    raise RuntimeError(f"找不到可用端口：{last_error}")


def serve(port: int = 8765, open_browser: bool = True) -> int:
    global _SERVER
    httpd, actual = _bind(port)
    _SERVER = httpd
    url = f"http://127.0.0.1:{actual}/"
    print(f"Sec-AI 靶场操控台已启动：{url}", flush=True)
    print("在浏览器里勾选场景、运行检测；按 Ctrl+C 结束服务。", flush=True)
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:  # pragma: no cover
            pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="lab/webui.py", description="Sec-AI 靶场本地 Web 操控台")
    parser.add_argument("--port", type=int, default=8765, help="起始端口（默认 8765）")
    parser.add_argument("--no-browser", action="store_true", help="不自动打开浏览器")
    args = parser.parse_args(argv)
    try:
        return serve(port=args.port, open_browser=not args.no_browser)
    except RuntimeError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
