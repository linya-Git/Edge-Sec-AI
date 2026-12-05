"""规则检测引擎：确定性攻击特征匹配，CPU 毫秒级，秒级预算 <50ms。

规则来自 rules/*.json（可热载）；引擎不调用模型，只做正则匹配与类别召回。
"""
from __future__ import annotations

import json
import logging
import multiprocessing
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from urllib.parse import unquote

from engine.ingest.ingest import Alert

log = logging.getLogger("edge-secai.detect")

_MAX_PATTERN_CHARS = 1024
_MAX_RULES_PER_FILE = 512
_PROBE_TEXT_CHARS = 2048
_PROBE_TIMEOUT_S = 1.0


def _regex_probe_worker(connection, specs: list[dict]) -> None:
    """子进程入口：只用有界对抗样本探测规则，不在服务进程中试跑。"""
    try:
        for spec in specs:
            pattern = re.compile(spec["pattern"], re.I)
            candidates = []
            for char in spec["pattern"]:
                if char.isalnum() and char not in candidates:
                    candidates.append(char)
            for char in ("a", "0", "x", " "):
                if char not in candidates:
                    candidates.append(char)
            for char in candidates[:6]:
                pattern.search(char * _PROBE_TEXT_CHARS + "!")
        connection.send((True, ""))
    except Exception as exc:
        connection.send((False, type(exc).__name__))
    finally:
        connection.close()


def _probe_rules_isolated(specs: list[dict]) -> tuple[bool, str]:
    """隔离进程限时探测一组规则；通过只代表样本未触发超时，不是安全证明。"""
    context = multiprocessing.get_context("spawn")
    parent, child = context.Pipe(duplex=False)
    process = context.Process(target=_regex_probe_worker, args=(child, specs))
    try:
        process.start()
        child.close()
        process.join(_PROBE_TIMEOUT_S)
        if process.is_alive():
            process.terminate()
            process.join()
            return False, "probe_timeout"
        if process.exitcode != 0:
            return False, f"probe_exit_{process.exitcode}"
        if parent.poll():
            return parent.recv()
        return False, "probe_no_result"
    except Exception as exc:
        if process.is_alive():
            process.terminate()
            process.join()
        return False, f"probe_error_{type(exc).__name__}"
    finally:
        parent.close()
        child.close()
        if process.pid is not None:
            process.close()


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
    if not isinstance(spec, dict):
        log.warning("规则格式非法：每条规则必须是 JSON 对象")
        return None
    name = spec.get("name", "<unnamed>")
    raw_pattern = spec.get("pattern")
    category = spec.get("category")
    if not isinstance(raw_pattern, str) or not isinstance(category, str) or not category:
        log.warning("规则 %s 缺少有效 pattern/category，拒绝加载", name)
        return None
    if len(raw_pattern) > _MAX_PATTERN_CHARS:
        log.warning("规则 %s 正则超过 %s 字符，拒绝加载", name, _MAX_PATTERN_CHARS)
        return None
    try:
        compiled = re.compile(raw_pattern, re.I)
    except re.error as exc:
        log.warning("规则 %s 正则编译失败（%s），拒绝加载", name, exc)
        return None
    return Rule(
        name=str(name),
        category=category,
        pattern=compiled,
        reason=str(spec.get("reason", category)),
        severity=str(spec.get("severity", "high")),
    )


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
        """从目录加载 *.json 规则文件；隔离进程的探测通过后才在主进程编译。"""
        rules: list[Rule] = []
        if not path.is_dir():
            log.warning("规则目录不存在，使用内置规则：%s", path)
            return cls()
        for file in sorted(path.glob("*.json")):
            try:
                specs = json.loads(file.read_text(encoding="utf-8"))
            except (ValueError, OSError) as exc:
                log.warning("规则文件读取/解析失败，跳过 %s（%s）", file.name, type(exc).__name__)
                continue
            if not isinstance(specs, list):
                log.warning("规则文件顶层不是数组，跳过：%s", file.name)
                continue
            if not specs:
                log.warning("规则文件没有规则，跳过：%s", file.name)
                continue
            if len(specs) > _MAX_RULES_PER_FILE:
                log.error("规则文件含 %s 条规则，超过上限 %s，拒绝加载：%s",
                          len(specs), _MAX_RULES_PER_FILE, file.name)
                continue
            valid: list[tuple[dict, Rule]] = []
            for spec in specs:
                compiled = _compile(spec)
                if compiled:
                    valid.append((spec, compiled))
            if not valid:
                log.error("规则文件没有有效规则：%s", file.name)
                continue
            # 该探测只覆盖有限样本。它可筛除触发了超时的规则组，不能证明其余
            # Python re 模式对任意输入都安全；生产环境仍应信任规则目录来源。
            passed, reason = _probe_rules_isolated([spec for spec, _ in valid])
            if not passed:
                names = [rule.name for _, rule in valid]
                log.error("规则文件隔离探测失败（%s），整组拒绝加载：%s；rules=%s",
                          reason, file.name, ",".join(names))
                continue
            rules.extend(rule for _, rule in valid)
        if not rules:
            log.warning("没有加载到有效外部规则，使用内置规则")
            return cls()
        return cls(rules)

    @property
    def count(self) -> int:
        return len(self._rules)

    @property
    def rules_snapshot(self) -> tuple[Rule, ...]:
        """返回不可变规则快照，供一个批次内的并发检测保持规则版本一致。"""
        return self._rules

    def detect(self, alert: Alert, *, rules: tuple[Rule, ...] | None = None) -> Optional[Detection]:
        """按规则顺序匹配；命中即返回首个 Detection，未命中返回 None。

        检测保持串行；标准库 re 在运行期没有可靠的 C 层超时抢占。
        自定义规则只在加载期做隔离子进程有限样本筛查，不构成安全证明。
        """
        text = f"{alert.message}\n{alert.raw}"
        decoded = unquote(text)
        rules = self._rules if rules is None else rules
        for rule in rules:
            hit = rule.pattern.search(text) or rule.pattern.search(decoded)
            if hit:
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
