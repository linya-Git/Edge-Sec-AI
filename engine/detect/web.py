"""Web 访问日志确定性检测规则：跑 CPU，不调用模型。

口径：
- 输入是 `WebAccessRecord` 列表（离线访问日志快照，不抓包、不主动探测）；
- 规则只看访问记录的路径（URL 解码后小写）、HTTP 方法、状态码与 User-Agent；
- 命中即出候选 Finding，`verification_status` 固定 `UNCONFIRMED`
  （访问日志特征不等于攻击成功，需人工复核）；
- 聚合规则按源 IP 统计不同 404 路径数，达到阈值才命中；
- 建议只写人工核对文本，不生成或执行命令。
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from urllib.parse import unquote_plus

from engine.connectors.web import WebAccessRecord

_EVIDENCE_PATH_LIMIT = 160

_SQLI_MARKERS = (
    "' or ", "\" or ", " or 1=1", " or '1'='1", "' or '1'='1",
    "union select", "union all select", "sleep(", "benchmark(",
    "information_schema", "xp_cmdshell", "drop table", "'; --", "'--",
)
_TRAVERSAL_MARKERS = (
    "../", "..\\", "/etc/passwd", "/etc/shadow",
    "win.ini", "boot.ini",
)
_XSS_MARKERS = (
    "<script", "javascript:", "onerror=", "onload=", "alert(",
    "<svg", "document.cookie",
)
_SENSITIVE_PATH_MARKERS = (
    "/.env", "/.git/", "/.svn/", "/phpmyadmin", "/actuator/env",
    "/wp-config", "/server-status", "/.aws/credentials", "/.ds_store",
)
_SCANNER_UA_MARKERS = (
    "sqlmap", "nikto", "nuclei", "nmap", "masscan", "dirbuster",
    "gobuster", "wpscan", "acunetix", "nessus", "zgrab", "whatweb",
    "wfuzz", "feroxbuster",
)


def _normalize_path(path: str) -> str:
    """URL 解码两次并转小写，用于特征匹配（不修改原始路径）。"""
    decoded = unquote_plus(path)
    decoded = unquote_plus(decoded)
    return decoded.lower()


@dataclass(frozen=True)
class WebRule:
    rule_id: str
    category: str
    severity: str
    reason: str
    recommendation: str
    path_markers: tuple[str, ...] = ()
    user_agent_markers: tuple[str, ...] = ()
    threshold: int = 0

    def evidence(self, record: WebAccessRecord) -> str:
        """单条访问记录的规则命中依据；未命中返回空串。"""
        if self.threshold:
            return ""
        shown = record.path[:_EVIDENCE_PATH_LIMIT]
        if self.path_markers:
            normalized = _normalize_path(record.path)
            if "\x00" in normalized:
                return f"路径 {shown} 含空字节"
            for marker in self.path_markers:
                if marker in normalized:
                    return f"路径 {shown} 命中特征 {marker}"
        if self.user_agent_markers:
            agent = record.user_agent.lower()
            for marker in self.user_agent_markers:
                if marker in agent:
                    return f"User-Agent 命中扫描器特征 {marker}"
        return ""


WEB_RULES: tuple[WebRule, ...] = (
    WebRule(
        rule_id="web_sqli_path",
        category="Web 注入特征",
        severity="high",
        reason="请求路径命中 SQL 注入特征",
        recommendation="人工核对应用日志与参数处理；确认是否存在注入面与参数化缺失。",
        path_markers=_SQLI_MARKERS,
    ),
    WebRule(
        rule_id="web_path_traversal",
        category="路径穿越",
        severity="high",
        reason="请求路径命中路径穿越/敏感文件特征",
        recommendation="人工核对 Web 服务静态资源根目录与路径规范化；确认是否限制目录穿越。",
        path_markers=_TRAVERSAL_MARKERS,
    ),
    WebRule(
        rule_id="web_xss_path",
        category="跨站脚本特征",
        severity="medium",
        reason="请求路径命中跨站脚本特征",
        recommendation="人工核对输出编码与输入过滤；确认响应是否对参数做转义。",
        path_markers=_XSS_MARKERS,
    ),
    WebRule(
        rule_id="web_sensitive_path",
        category="敏感路径探测",
        severity="medium",
        reason="请求访问敏感文件或管理入口路径",
        recommendation="人工核对目标路径是否为合法运维访问；确认敏感文件不对外暴露。",
        path_markers=_SENSITIVE_PATH_MARKERS,
    ),
    WebRule(
        rule_id="web_scanner_ua",
        category="扫描器特征",
        severity="medium",
        reason="User-Agent 匹配已知扫描工具特征",
        recommendation="人工核对来源与授权情况；评估是否封禁或限速。",
        user_agent_markers=_SCANNER_UA_MARKERS,
    ),
    WebRule(
        rule_id="web_scan_404_aggregate",
        category="异常访问聚合",
        severity="high",
        reason="同一源地址访问多个不同路径均返回 404（疑似目录/路径扫描）",
        recommendation="人工核对来源是否为授权扫描或异常行为；评估是否限速或封禁。",
        threshold=10,
    ),
)


@dataclass(frozen=True)
class WebFinding:
    finding_id: str
    access_id: str
    rule_id: str
    category: str
    severity: str
    reason: str
    evidence: str
    src_ip: str
    method: str
    host: str
    path: str
    status: int
    user_agent: str
    recommendation: str
    verification_status: str = "UNCONFIRMED"

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "access_id": self.access_id,
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "reason": self.reason,
            "evidence": self.evidence,
            "src_ip": self.src_ip,
            "method": self.method,
            "host": self.host,
            "path": self.path,
            "status": self.status,
            "user_agent": self.user_agent,
            "recommendation": self.recommendation,
            "verification_status": self.verification_status,
        }


def _finding_id(seed: str, rule_id: str) -> str:
    digest = hashlib.sha256(f"{seed}|{rule_id}".encode("utf-8"))
    return "wf-" + digest.hexdigest()[:16]


def _make_finding(record: WebAccessRecord, rule: WebRule,
                  evidence: str) -> WebFinding:
    return WebFinding(
        finding_id=_finding_id(record.access_id, rule.rule_id),
        access_id=record.access_id,
        rule_id=rule.rule_id,
        category=rule.category,
        severity=rule.severity,
        reason=rule.reason,
        evidence=evidence,
        src_ip=record.src_ip,
        method=record.method,
        host=record.host,
        path=record.path,
        status=record.status,
        user_agent=record.user_agent,
        recommendation=rule.recommendation,
    )


def _make_aggregate_finding(src_ip: str, rule: WebRule, count: int,
                            sample_path: str) -> WebFinding:
    return WebFinding(
        finding_id=_finding_id(f"src:{src_ip}", rule.rule_id),
        access_id="",
        rule_id=rule.rule_id,
        category=rule.category,
        severity=rule.severity,
        reason=rule.reason,
        evidence=(
            f"源 {src_ip} 访问 {count} 个不同路径均返回 404"
            f"（阈值 {rule.threshold}）"
        ),
        src_ip=src_ip,
        method="",
        host="",
        path=sample_path[:_EVIDENCE_PATH_LIMIT],
        status=404,
        user_agent="",
        recommendation=rule.recommendation,
    )


def web_rules_fingerprint(rules: tuple[WebRule, ...] | None = None) -> str:
    rules = WEB_RULES if rules is None else tuple(rules)
    lines = [
        f"{rule.rule_id}|{rule.category}|{rule.severity}|"
        f"{','.join(rule.path_markers)}|{','.join(rule.user_agent_markers)}|"
        f"{rule.threshold}\n"
        for rule in rules
    ]
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()[:16]


class WebDetector:
    """对 Web 访问日志快照跑确定性规则；单条记录按规则表顺序，聚合命中按源 IP 排序。"""

    def __init__(self, rules: tuple[WebRule, ...] | None = None) -> None:
        self.rules = WEB_RULES if rules is None else tuple(rules)

    @property
    def count(self) -> int:
        return len(self.rules)

    @property
    def fingerprint(self) -> str:
        return web_rules_fingerprint(self.rules)

    def detect(self, records) -> tuple[WebFinding, ...]:
        findings: list[WebFinding] = []
        agg = [rule for rule in self.rules if rule.threshold]
        not_found: dict[str, set[str]] = {}
        for record in records:
            for rule in self.rules:
                if rule.threshold:
                    continue
                evidence = rule.evidence(record)
                if not evidence:
                    continue
                findings.append(_make_finding(record, rule, evidence))
            if record.status == 404:
                not_found.setdefault(record.src_ip, set()).add(record.path)
        for src_ip in sorted(not_found):
            paths = not_found[src_ip]
            for rule in agg:
                if len(paths) < rule.threshold:
                    continue
                sample = sorted(paths)[0]
                findings.append(_make_aggregate_finding(
                    src_ip, rule, len(paths), sample))
        return tuple(findings)


__all__ = [
    "WEB_RULES",
    "WebDetector",
    "WebFinding",
    "WebRule",
    "web_rules_fingerprint",
]
