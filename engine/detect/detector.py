"""规则检测引擎：确定性攻击特征匹配，CPU 毫秒级，秒级预算 <50ms。

规则来自 rules/*.json（可热载）；引擎不调用模型，只做正则匹配与类别召回。
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from urllib.parse import unquote

from engine.ingest.ingest import Alert


@dataclass(frozen=True)
class Rule:
    name: str
    category: str
    pattern: re.Pattern[str]
    reason: str
    severity: str = "high"

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "category": self.category,
            "reason": self.reason,
            "severity": self.severity,
        }


# 内置 16 类规则（与旧项目候选资产一致，可被 rules/*.json 覆盖）
_DEFAULT_RULES: list[dict] = [
    {"name": "brute_force", "category": "暴力破解",
     "pattern": r"failed password|authentication failure|invalid user|failed login|failed sudo|brute force|credential stuffing",
     "reason": "多次失败认证"},
    {"name": "sqli", "category": "SQL 注入",
     "pattern": r"union\s+select|or\s+1\s*=\s*1|sqlmap|sql injection|information_schema",
     "reason": "SQL 注入特征"},
    # Web 攻击规则放在通用命令/路径规则之前：WebShell、XXE 样本同时含 eval(/etc/passwd
    # 等通用特征，先匹配更具体的类别才不会误判成「代码执行/路径遍历」。
    {"name": "webshell", "category": "WebShell",
     "pattern": r"(?:eval|assert|system|passthru|shell_exec)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)|\\x[0-9a-f]{2}|%0a\s*(?:cat|ls|id|whoami|uname)\b|cmd=whoami|cmd=id\b|cmd=uname",
     "reason": "WebShell 命令执行特征"},
    {"name": "xxe", "category": "XXE",
     "pattern": r"<!DOCTYPE[^>]*\[|<!ENTITY\s+%?\s*\w+\s+SYSTEM|<!DOCTYPE\s+\w+\s*\[<!ENTITY|file:///etc/passwd|php://filter|expect://",
     "reason": "XXE 外部实体特征"},
    {"name": "file_inclusion", "category": "文件包含",
     "pattern": r"\.\./\.\./\.\./etc/passwd|/proc/self/environ|php://input|data://text|php://filter/convert",
     "reason": "文件包含/目录穿越深层特征"},
    {"name": "xss", "category": "XSS",
     "pattern": r"<script\b|javascript:|onerror\s*=|onload\s*=|<img\s[^>]*onerror|<svg\b.*<script|document\.cookie",
     "reason": "XSS 注入特征"},
    {"name": "ssrf", "category": "SSRF",
     "pattern": r"file://|gopher://|dict://|ftp://.*@|169\.254\.169\.254|metadata\.google|169\.254\.170\.2",
     "reason": "SSRF 探测特征"},
    {"name": "path_traversal", "category": "路径遍历",
     "pattern": r"\.\./|%2e%2e|/etc/passwd|path traversal",
     "reason": "目录穿越特征"},
    {"name": "code_exec", "category": "代码执行",
     "pattern": r"powershell.*-enc|cmd\.exe|/bin/sh|os\.system|eval\(|base64\s+-d|runtime\.getruntime\(\)\.exec|processbuilder",
     "reason": "命令/代码执行特征"},
    {"name": "port_scan", "category": "端口扫描",
     "pattern": r"port scan|syn scan|nmap|masscan",
     "reason": "端口扫描特征"},
    {"name": "malware", "category": "恶意软件",
     "pattern": r"malware|trojan|ransomware|coinminer|beacon|c2 server",
     "reason": "恶意软件特征"},
    {"name": "persistence", "category": "持久化/提权",
     "pattern": r"new (local )?user|useradd|sudoers|scheduled task|cron.*added|privilege escalation",
     "reason": "持久化或提权特征"},
    {"name": "exfil", "category": "数据外传",
     "pattern": r"exfil|large (outbound|upload)|data transfer.*(gb|mb)",
     "reason": "外传特征"},
    {"name": "credentials", "category": "凭证暴露",
     "pattern": r"\b(password|passwd|pwd|token|api[_-]?key|secret)\s*[:=]",
     "reason": "告警含凭据字段"},
    {"name": "lateral", "category": "横向移动",
     "pattern": r"psexec|wmiexec|smbexec|atexec|dcomexec|pass\.the\.hash|pass\.the\.ticket|kerberoast|\\c\$|\\admin\$|\\ipc\$|ntlm.*relay|wmic\s+/node:|powershell.*invoke-command\s+-computername|psexec\s+\\\\",
     "reason": "横向移动工具/协议特征"},
    {"name": "normal_pubkey", "category": "正常公钥登录",
     "pattern": r"successful publickey auth|accepted publickey",
     "reason": "正常公钥认证事件", "severity": "low"},
]


def _compile(spec: dict) -> Optional[Rule]:
    try:
        return Rule(
            name=spec["name"],
            category=spec["category"],
            pattern=re.compile(spec["pattern"], re.I),
            reason=spec.get("reason", spec["category"]),
            severity=spec.get("severity", "high"),
        )
    except (KeyError, re.error):
        return None


DEFAULT_RULES: tuple[Rule, ...] = tuple(
    compiled for compiled in (_compile(s) for s in _DEFAULT_RULES) if compiled
)


@dataclass
class Detection:
    rule: str
    category: str
    reason: str
    severity: str

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "category": self.category,
            "reason": self.reason,
            "severity": self.severity,
        }


class Detector:
    """规则检测器：可加载默认规则或从目录加载 JSON 规则；支持热替换。"""

    def __init__(self, rules: Optional[Iterable[Rule]] = None) -> None:
        self._rules: tuple[Rule, ...] = tuple(rules) if rules else DEFAULT_RULES

    @classmethod
    def from_dir(cls, path: Path) -> "Detector":
        """从目录加载 *.json 规则文件（每文件一个数组）；非法文件忽略。"""
        rules: list[Rule] = []
        if not path.is_dir():
            return cls()
        for file in sorted(path.glob("*.json")):
            try:
                specs = json.loads(file.read_text(encoding="utf-8"))
                if not isinstance(specs, list):
                    continue
                for spec in specs:
                    compiled = _compile(spec)
                    if compiled:
                        rules.append(compiled)
            except (ValueError, OSError):
                continue
        return cls(rules or DEFAULT_RULES)

    @property
    def count(self) -> int:
        return len(self._rules)

    def detect(self, alert: Alert) -> Optional[Detection]:
        """按规则顺序匹配；命中即返回首个 Detection，未命中返回 None。"""
        text = f"{alert.message}\n{alert.raw}"
        decoded = unquote(text)
        for rule in self._rules:
            if rule.pattern.search(text) or rule.pattern.search(decoded):
                return Detection(
                    rule=rule.name,
                    category=rule.category,
                    reason=rule.reason,
                    severity=rule.severity,
                )
        return None

    def reload(self, rules: Iterable[Rule]) -> None:
        """热替换规则集（用于规则库更新）。"""
        self._rules = tuple(rules)


__all__ = ["DEFAULT_RULES", "Detection", "Detector", "Rule"]
