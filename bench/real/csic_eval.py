"""CSIC 2010 HTTP 请求解析器（覆盖率对表用）。

文件形态：每个 HTTP 请求 = 请求行（GET/POST url HTTP/1.1）+ 头部 + 空行 + 可选 body，
请求之间以空行分隔。已知坑：镜像 README 称 attack 25065，GET/POST 行计数 24668，
差 397——本解析器按"请求行起始"重数并把差异落在统计里，不猜测原因。

只解析，不评测；评测（规则覆盖率）在 csic_rules_eval.py。
"""
import sys
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, unquote_plus, urlsplit


@dataclass
class Request:
    method: str
    url: str
    version: str
    headers: dict = field(default_factory=dict)
    body: str = ""

    @property
    def path(self):
        try:
            return urlsplit(self.url).path or "/"
        except ValueError:
            return "/"

    @property
    def query(self):
        try:
            return urlsplit(self.url).query or ""
        except ValueError:
            return ""

    @property
    def decoded_text(self):
        """URL 解码后的 path?query(+body)，给文本规则匹配用。

        path 用 unquote（'+' 是字面量）；query/body 用 unquote_plus（表单编码里
        '+' 是空格），还原成规则能匹配的形态。
        """
        text = unquote(self.path) + "?" + unquote_plus(self.query)
        if self.body:
            text += "\n" + unquote_plus(self.body)
        return text


_HTTP_METHODS = ("GET ", "POST ", "PUT ", "DELETE ", "HEAD ",
                 "OPTIONS ", "PATCH ", "TRACE ", "CONNECT ")


def _is_request_line(line):
    # 不强制带 " HTTP/"，让缺版本的请求行也能被识别并计数（防御性）
    return line.startswith(_HTTP_METHODS)


def parse_requests(path):
    """流式解析，返回 (requests 列表, stats dict)。

    边界规则：请求行（任意标准方法的 `METHOD url HTTP/x` 形态）总是开新请求；
    "--" 分隔线收尾。空行有两种含义：头与 body 之间的分隔，或请求末尾的尾随
    空行——先收进当前请求占位，收尾时剥掉。
    397 差额之谜已解：镜像 README 数的是全部请求行，其中有 397 个 PUT 请求；
    只数 GET/POST 会少 397。
    """
    requests = []
    stats = {
        "request_lines": 0,
        "requests": 0,
        "empty_method_lines": 0,
        "requests_without_version": 0,
        "with_body": 0,
        "methods": {},
    }
    cur_lines = None
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.rstrip("\r\n")
            if _is_request_line(line):
                if cur_lines is not None:
                    while cur_lines and cur_lines[-1] == "":
                        cur_lines.pop()
                    requests.append(_finish(cur_lines, stats))
                cur_lines = [line]
                stats["request_lines"] += 1
                continue
            if cur_lines is None:
                if line.strip() and line != "--":
                    stats["empty_method_lines"] += 1
                continue
            if line == "--":
                while cur_lines and cur_lines[-1] == "":
                    cur_lines.pop()
                requests.append(_finish(cur_lines, stats))
                cur_lines = None
                continue
            cur_lines.append(line)
    if cur_lines is not None:
        while cur_lines and cur_lines[-1] == "":
            cur_lines.pop()
        requests.append(_finish(cur_lines, stats))
    stats["requests"] = len(requests)
    return requests, stats


def _finish(lines, stats):
    first = lines[0]
    parts = first.split(" ")
    method = parts[0]
    stats["methods"][method] = stats["methods"].get(method, 0) + 1
    version = parts[-1] if parts[-1].startswith("HTTP/") else ""
    if not version:
        stats["requests_without_version"] += 1
    url = parts[1] if len(parts) >= 3 else " ".join(parts[1:])
    headers, body_lines, in_body = {}, [], False
    for line in lines[1:]:
        if in_body:
            body_lines.append(line)
            continue
        if line == "":
            in_body = True
            continue
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip()] = v.strip()
    body = "\n".join(body_lines)
    if body:
        stats["with_body"] += 1
    return Request(method, url, version, headers, body)


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        reqs, stats = parse_requests(arg)
        print(arg, "->", stats)
