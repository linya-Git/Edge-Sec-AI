"""评测执行器：逐题调用检测器、打分并写入排行榜。

三种评测模式：
  builtin   直接跑内置 Sec-AI 流水线（评测模式跳过解释生成，只测检出链路）
  model     不给规则候选，直接把代码交给小模型判断类型和行号
  endpoint  把题目 POST 给自定义检测端点，按统一协议收回 findings

端点协议（POST，JSON）：
  请求  {"id": "case-01", "language": "python", "code": "..."}
  响应  {"findings": [{"vuln_type": "SQL注入", "line": 6, "status": "confirmed"}]}
  兼容  {"vulnerable": true, "vuln_type": "SQL注入", "line": 6}

排行榜条目的 team 字段即“评测名称”，每名称保留最好成绩。
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import socket
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

from .scoring import aggregate, score_case

log = logging.getLogger("secai.bench")

# 检测端点响应最多读 1 MiB，防止对端返回超大响应拖垮内存。
MAX_ENDPOINT_BYTES = 1_000_000
# 单题端点总时限：连接 3s + 读 15s 管不住“每 14s 吐一个字节”的连接。
ENDPOINT_TOTAL_TIMEOUT = 20.0
# 默认拒绝回环/内网/保留地址；院内自建端点需显式开启（BENCH_ALLOW_PRIVATE_ENDPOINTS=1）。
ALLOW_PRIVATE_ENDPOINTS = os.getenv(
    "BENCH_ALLOW_PRIVATE_ENDPOINTS", ""
).strip().lower() in ("1", "true", "yes", "on")


class BenchError(RuntimeError):
    """评测执行失败（端点不可达、协议错误、内置流水线异常）。"""


def _now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _error_case(case: dict, message: str) -> dict:
    expected = case["expected"]
    return {
        "id": case["id"],
        "title": case.get("title", ""),
        "difficulty": case.get("difficulty", ""),
        "points": 0,
        "max_points": 12 if expected["vulnerable"] else 5,
        "outcome": "error",
        "outcome_label": "执行错误",
        "detail": message,
        "expected": expected,
        "observed": [],
        "line_error": None,
        "matched_type": "",
        "flagged": False,
        "findings_count": 0,
        "degraded_count": 0,
    }


def _run_builtin(pipeline, case: dict) -> tuple[list[dict], dict]:
    findings: list[dict] = []
    summary: dict = {}

    for event in pipeline(case["code"], explain=False):
        kind = event.get("event")
        if kind == "finding":
            finding = event.get("finding") or {}
            findings.append(
                {
                    "vuln_type": finding.get("vuln_type"),
                    "line": finding.get("line"),
                    "status": finding.get("status"),
                }
            )
        elif kind == "summary":
            summary = event
        elif kind == "error":
            raise BenchError(str(event.get("message") or "内置流水线返回错误"))

    metrics = {
        "scan_ms": summary.get("scan_ms"),
        "ttft_ms": summary.get("ttft_ms"),
        "total_ms": summary.get("total_ms"),
    }
    return findings, metrics


def _run_model(classifier, case: dict) -> tuple[list[dict], dict]:
    result = classifier(case["code"])
    metrics = {
        "scan_ms": None,
        "ttft_ms": result.latency_ms or None,
        "total_ms": result.latency_ms or None,
    }
    if result.degraded:
        return [], metrics
    if result.verdict is True:
        return (
            [
                {
                    "vuln_type": result.vuln_type,
                    "line": result.line,
                    "status": "confirmed",
                }
            ],
            metrics,
        )
    return [], metrics


def _resolve_addresses(host: str) -> list[str]:
    """把主机名解析成 IP，用于在发请求前做地址策略检查。"""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise BenchError(f"检测端点无法解析：{exc}") from exc
    return sorted({str(info[4][0]).split("%")[0] for info in infos})


def _blocked_address(address) -> bool:
    """链路本地/未指定/组播永远拒绝；回环、内网、保留地址按开关拒绝。"""
    # ::ffff:169.254.169.254 这类 IPv4-mapped 地址要按 IPv4 规则判断。
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    if address.is_link_local or address.is_unspecified or address.is_multicast:
        return True
    if ALLOW_PRIVATE_ENDPOINTS:
        return False
    return (
        address.is_loopback
        or address.is_private
        or address.is_reserved
        or getattr(address, "is_site_local", False)
    )


def _validate_endpoint_pinned(endpoint: str) -> tuple[str, str]:
    """校验端点并返回 (endpoint, 已校验 IP)；调用方钉住该 IP 发请求，防 DNS 重绑定。"""
    endpoint = (endpoint or "").strip()
    parsed = urlparse(endpoint)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise BenchError("检测端点必须是 http(s)://host[:port]/path")
    if parsed.username or parsed.password:
        raise BenchError("检测端点不能携带用户名/密码")

    addresses: list = []
    try:
        addresses.append(ipaddress.ip_address(parsed.hostname))
    except ValueError:
        for raw in _resolve_addresses(parsed.hostname):
            try:
                addresses.append(ipaddress.ip_address(raw))
            except ValueError:
                raise BenchError(f"检测端点解析到非法地址：{raw}") from None

    pinned = ""
    for address in addresses:
        if _blocked_address(address):
            hint = (
                "（院内自建端点请设置 BENCH_ALLOW_PRIVATE_ENDPOINTS=1）"
                if not ALLOW_PRIVATE_ENDPOINTS
                else ""
            )
            raise BenchError(f"检测端点指向受限地址 {address}{hint}")
        if not pinned:
            pinned = str(address)
    return endpoint, pinned


def validate_endpoint(endpoint: str) -> str:
    """校验端点并返回规范化 URL（保持旧签名）；IP 钉定见 _validate_endpoint_pinned。"""
    return _validate_endpoint_pinned(endpoint)[0]


def validate_request(
    team: str, mode: str, endpoint: str = ""
) -> tuple[str, str, str, str]:
    """在发送响应头之前校验参赛信息，避免流已开始才报错。

    返回 (team, mode, endpoint, pinned_ip)；endpoint 模式下 pinned_ip 是已校验的
    解析地址，供 _run_endpoint 直连（防 DNS 重绑定）。
    """
    team = (team or "").strip()[:32]
    if not team:
        raise BenchError("请先填写队伍名称")

    mode = (mode or "builtin").strip().lower()
    if mode not in ("builtin", "model", "endpoint"):
        raise BenchError("评测模式只能是 builtin、model 或 endpoint")

    if mode == "endpoint":
        endpoint, pinned = _validate_endpoint_pinned(endpoint)
    else:
        endpoint, pinned = "", ""
    return team, mode, endpoint, pinned


def _normalize_endpoint_findings(payload) -> list[dict]:
    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict):
        if isinstance(payload.get("findings"), list):
            items = payload["findings"]
        elif payload.get("vulnerable") is True:
            items = [
                {
                    "vuln_type": payload.get("vuln_type"),
                    "line": payload.get("line"),
                    "status": "confirmed",
                }
            ]
        else:
            items = []
    else:
        raise BenchError("端点响应不是 JSON 对象或数组")

    findings: list[dict] = []
    for raw in items:
        if not isinstance(raw, dict):
            continue
        findings.append(
            {
                "vuln_type": raw.get("vuln_type")
                or raw.get("type")
                or raw.get("cwe")
                or raw.get("rule_id")
                or "",
                "line": raw.get("line") or 0,
                "status": raw.get("status") or "confirmed",
            }
        )
    return findings


def _pin_resolution(host: str, addresses: list[str]):
    """上下文管理器：请求期间把 host 的 DNS 解析钉到已校验地址，防 DNS 重绑定。

    保留 URL 主机名（TLS SNI / 证书校验仍按主机名），只替换 socket 层的解析结果，
    避免校验与请求两次解析之间的 TOCTOU 换记录。
    """
    original = socket.getaddrinfo
    target = (host or "").lower()

    def patched(host_arg, port, family=0, type=0, proto=0, flags=0):
        if not (isinstance(host_arg, str) and host_arg.lower() == target):
            return original(host_arg, port, family, type, proto, flags)
        results = []
        for addr in addresses:
            fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
            if family not in (0, fam):
                continue
            results.append((
                fam,
                type or socket.SOCK_STREAM,
                proto or socket.IPPROTO_TCP,
                "",
                (addr, port if isinstance(port, int) else int(port or 0)),
            ))
        return results or original(host_arg, port, family, type, proto, flags)

    @contextmanager
    def _ctx():
        socket.getaddrinfo = patched
        try:
            yield
        finally:
            socket.getaddrinfo = original

    return _ctx()


def _run_endpoint(endpoint: str, case: dict, pinned: str = "") -> tuple[list[dict], dict]:
    started = time.perf_counter()
    host = urlparse(endpoint).hostname or ""
    try:
        with _pin_resolution(host, [pinned] if pinned else []):
            resp = requests.post(
                endpoint,
                json={
                    "id": case["id"],
                    "language": case.get("language", "python"),
                    "code": case["code"],
                },
                timeout=(3, 15),
                allow_redirects=False,
                stream=True,
            )
    except requests.RequestException as exc:
        raise BenchError(f"检测端点请求失败：{exc}") from exc

    try:
        if resp.status_code != 200:
            raise BenchError(f"检测端点返回 HTTP {resp.status_code}")

        declared = resp.headers.get("content-length")
        if declared is not None:
            try:
                if int(declared) > MAX_ENDPOINT_BYTES:
                    raise BenchError("检测端点响应超过 1 MB")
            except ValueError:
                raise BenchError("检测端点响应 Content-Length 不合法") from None

        deadline = time.monotonic() + ENDPOINT_TOTAL_TIMEOUT
        body = bytearray()
        for chunk in resp.iter_content(64 * 1024):
            if time.monotonic() > deadline:
                raise BenchError(
                    f"检测端点超过 {ENDPOINT_TOTAL_TIMEOUT:.0f}s 总时限"
                )
            body.extend(chunk)
            if len(body) > MAX_ENDPOINT_BYTES:
                raise BenchError("检测端点响应超过 1 MB")
        total_ms = round((time.perf_counter() - started) * 1000)
    finally:
        resp.close()

    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BenchError("检测端点响应不是合法 JSON") from exc

    return _normalize_endpoint_findings(payload), {
        "scan_ms": None,
        "ttft_ms": None,
        "total_ms": total_ms,
    }


def run_bench(
    payload: dict,
    pipeline,
    team: str,
    mode: str = "builtin",
    endpoint: str = "",
    leaderboard=None,
    meta: dict | None = None,
    classifier=None,
):
    """生成评测事件流（NDJSON）。"""
    team, mode, endpoint, pinned = validate_request(team, mode, endpoint)

    cases = payload["cases"]
    max_points = payload["max_points"]
    meta = meta or {}
    started = time.perf_counter()

    yield {
        "event": "bench_start",
        "team": team,
        "mode": mode,
        "total": len(cases),
        "max_points": max_points,
        "model": meta.get("model", ""),
        "rules": meta.get("rules"),
        "seed": meta.get("seed"),
        "started_at": _now(),
    }

    results: list[dict] = []
    for index, case in enumerate(cases, start=1):
        yield {
            "event": "case_start",
            "index": index,
            "id": case["id"],
            "title": case.get("title", ""),
            "difficulty": case.get("difficulty", ""),
        }

        try:
            if mode == "endpoint":
                findings, metrics = _run_endpoint(endpoint, case, pinned)
            elif mode == "model":
                if classifier is None:
                    raise BenchError("未提供小模型判定接口")
                findings, metrics = _run_model(classifier, case)
            else:
                findings, metrics = _run_builtin(pipeline, case)
            scored = score_case(case, findings)
            scored["observed"] = {
                "findings": scored.pop("observed"),
                **metrics,
            }
        except BenchError as exc:
            scored = _error_case(case, str(exc))
            scored["observed"] = {
                "findings": [],
                "scan_ms": None,
                "ttft_ms": None,
                "total_ms": None,
            }
        except Exception as exc:  # 单题异常不终止整卷
            scored = _error_case(case, f"{type(exc).__name__}: {exc}")
            scored["observed"] = {
                "findings": [],
                "scan_ms": None,
                "ttft_ms": None,
                "total_ms": None,
            }

        scored["index"] = index
        results.append(scored)
        # 标准答案只留在服务端算分；detail/matched_type/line_error 也会
        # 透露期望类型或与答案行的距离，一并从事件流里剔除。
        private = {"expected", "detail", "matched_type", "line_error"}
        public = {key: value for key, value in scored.items() if key not in private}
        yield {"event": "case_result", **public}

    duration_ms = round((time.perf_counter() - started) * 1000)
    result = aggregate(results, max_points)
    result.update(
        {
            "team": team,
            "mode": mode,
            "model": meta.get("model", ""),
            "rules": meta.get("rules"),
            "seed": meta.get("seed"),
            "duration_ms": duration_ms,
            "created_at": _now(),
        }
    )

    rank = None
    personal_best = True
    entries: list[dict] = []
    if leaderboard is not None:
        try:
            rank, personal_best, entries = leaderboard.submit(result)
        except OSError as exc:
            # 榜单目录只读/磁盘满时不要让整卷结果丢失。
            log.warning("排行榜写入失败：%s", exc)
            entries = []

    yield {
        "event": "bench_end",
        "result": result,
        "rank": rank,
        "personal_best": personal_best,
        "leaderboard": entries,
    }
