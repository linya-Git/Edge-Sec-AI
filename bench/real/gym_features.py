"""Security-Gym 评测用特征抽取：文本统计（去泄漏）与 eBPF 结构化特征。

为什么单独一层：`raw_line` 自带一套内嵌时间戳（如 `2026-03-01T22:46:20Z open ...`），
它与 `events.timestamp` 的标签口径无关，且在数据里与恶意/良性高度相关——
恶意事件的 raw 时间几乎固定落在 `2026-03-01T22:4x`，背景落在 `2026-03-21`。
任何把原文当字符串喂给模型的路径都可能吃进这个时间戳，属于标签泄漏。
因此这里所有特征都先剥掉内嵌时间戳，并且**不使用**内嵌时间、绝对 pid、绝对事件时刻。

三类特征（顺序固定，训练/推理一致）：
- `text`：原文长度、字符比例、IP 计数、关键词计数（不含小时）；
- `ebpf`：从 eBPF 事件行解析 action/comm/parent_comm/args/path/flags/uid/exit/dst；
- `hybrid`：两者拼接。

纯 Python、无模型依赖；只读数据行，不做解释执行。
"""
from __future__ import annotations

import re

# 行首内嵌时间戳：`2026-03-01T22:46:20.174445Z `（可选 Z、可选小数秒）
_LEADING_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\s+")
_LINE = re.compile(r"^(\S+)\s*(.*)$")
_KV = re.compile(r"(\w+)=(\S+)")

ACTIONS = ("open", "execve", "connect", "accept", "exit")
COMM_BUCKETS = (
    ("sshd", ("sshd",)),
    ("sshd_session", ("sshd-session", "sshd-auth")),
    ("systemd", ("systemd", "systemd-journal", "systemd-machine", "systemd-logind")),
    ("shell", ("sh", "bash", "dash", "zsh")),
    ("admin", ("sudo", "su")),
    ("net_daemon", ("transmission-da", "ntpd", "exim4", "samba-dcerpcd", "samba", "rpcd_lsad")),
    ("other", ()),
)
PARENT_BUCKETS = ("sshd", "sshd-session", "systemd", "shell")
_PARENT_TABLE = tuple((b, (b,)) for b in PARENT_BUCKETS)
PATH_BUCKETS = (
    ("lib", "/lib"),
    ("proc", "/proc"),
    ("etc", "/etc"),
    ("var_journal", "/var/log/journal"),
    ("var", "/var"),
    ("usr", "/usr"),
    ("run", "/run"),
    ("dev", "/dev"),
    ("tmp", "/tmp"),
    ("home", "/home"),
)

# 攻击/良性关键词沿用引擎定义；用在剥掉时间戳后的文本上
ATTACK_KEYWORDS = (
    "failed password", "authentication failure", "invalid user", "maximum authentication",
    "union select", "or '1'='1", "../", "etc/passwd", "<script", "document.cookie",
    "cmd=", "cat%20", "port scan", "syn flood", "brute force", "authentication attempts",
)
BENIGN_KEYWORDS = (
    "accepted publickey", "accepted password", "session opened", "connection closed",
    "/api/health", "200 ok", "304 -", "accept ",
)


def strip_embedded_ts(raw: str) -> str:
    """剥掉行首内嵌时间戳；没有则原样返回。"""
    return _LEADING_TS.sub("", raw or "", count=1)


def parse_ebpf(raw: str) -> tuple[str, dict[str, str]]:
    """解析 `[ts] action k=v ...`；unknown/坏行回落到 ('other', {})。"""
    m = _LINE.match(strip_embedded_ts(raw))
    if not m:
        return "other", {}
    action = m.group(1)
    if action not in ACTIONS:
        action = "other"
    return action, dict(_KV.findall(m.group(2)))


def _bucket(value: str, table: tuple[tuple[str, tuple[str, ...]], ...]) -> str:
    """按「最长命中」归桶。

    comm 名会被内核截断到 15 字符，所以用前缀匹配；但必须取最长匹配，否则
    `sshd-session` 会被更短的 `sshd` 抢先归桶，导致 comm_sshd_session/pcomm 特征恒为 0。
    """
    lowered = (value or "").lower()
    best = "other"
    best_len = -1
    for name, members in table:
        for mm in members:
            if (lowered == mm or lowered.startswith(mm)) and len(mm) > best_len:
                best = name
                best_len = len(mm)
    return best


def _looks_private(ip: str) -> bool:
    if ip.startswith("10.") or ip.startswith("192.168."):
        return True
    if ip.startswith("172."):
        try:
            return 16 <= int(ip.split(".")[1]) <= 31
        except (IndexError, ValueError):
            return False
    return False


def _ratios(text: str) -> tuple[float, float, float]:
    if not text:
        return 0.0, 0.0, 0.0
    digits = sum(1 for c in text if c.isdigit()) / len(text)
    special = sum(1 for c in text if not c.isalnum() and not c.isspace()) / len(text)
    ip_tokens = sum(1 for c in text if c == ".") // 3
    return digits, special, float(ip_tokens)


def text_vector(row: dict) -> list[float]:
    """去泄漏文本统计特征。不含内嵌时间、绝对小时。"""
    text = strip_embedded_ts(row.get("raw_line", ""))
    digits, special, ips = _ratios(text)
    lowered = text.lower()
    src = row.get("source", "")
    return [
        1.0 if src == "ebpf_file" else 0.0,
        1.0 if src == "ebpf_process" else 0.0,
        1.0 if src == "ebpf_network" else 0.0,
        float(len(text)),
        digits,
        special,
        ips,
        float(sum(1 for k in ATTACK_KEYWORDS if k in lowered)),
        float(sum(1 for k in BENIGN_KEYWORDS if k in lowered)),
    ]


TEXT_NAMES: tuple[str, ...] = (
    "t_src_file", "t_src_process", "t_src_network",
    "t_len", "t_digit_ratio", "t_special_ratio", "t_ip_count",
    "t_attack_kw", "t_benign_kw",
)


def ebpf_vector(row: dict) -> list[float]:
    """eBPF 结构化特征：只用事件字段语义，不用时间与 pid。"""
    action, kv = parse_ebpf(row.get("raw_line", ""))
    src = row.get("source", "")
    comm = kv.get("comm", "")
    parent = kv.get("parent_comm", "")
    args = kv.get("args", "")
    path = kv.get("path", "")
    flags = kv.get("flags", "")
    uid = kv.get("uid")
    code = kv.get("code")
    dst = kv.get("dst", "")

    v: list[float] = [
        1.0 if src == "ebpf_file" else 0.0,
        1.0 if src == "ebpf_process" else 0.0,
        1.0 if src == "ebpf_network" else 0.0,
    ]
    for a in ACTIONS:
        v.append(1.0 if action == a else 0.0)
    v.append(1.0 if action == "other" else 0.0)

    v += [1.0 if uid is not None else 0.0,
          1.0 if uid == "0" else 0.0]

    for name, _ in COMM_BUCKETS:
        v.append(1.0 if comm and _bucket(comm, COMM_BUCKETS) == name else 0.0)
    v.append(1.0 if not comm else 0.0)                       # comm 缺失（exit 行）

    v += [1.0 if parent and _bucket(parent, _PARENT_TABLE) == b else 0.0
          for b in PARENT_BUCKETS]
    v.append(1.0 if not parent else 0.0)

    args_base = args.rsplit("/", 1)[-1] if args else ""
    v += [1.0 if args_base == "sshd" else 0.0,
          1.0 if args_base in ("sshd-auth", "sshd-session") else 0.0,
          1.0 if args_base in ("sh", "bash") else 0.0,
          1.0 if args_base and args_base not in ("sshd", "sshd-auth", "sshd-session", "sh", "bash") else 0.0,
          1.0 if not args_base else 0.0]

    for name, prefix in PATH_BUCKETS:
        v.append(1.0 if path.startswith(prefix) else 0.0)
    v.append(1.0 if path and not any(path.startswith(p) for _, p in PATH_BUCKETS) else 0.0)
    v.append(1.0 if not path else 0.0)

    v += [1.0 if ".so" in path else 0.0,
          1.0 if "passwd" in path or "shadow" in path else 0.0,
          1.0 if "ld.so.cache" in path else 0.0,
          float(path.count("/")),
          float(min(len(path), 200))]

    v += [1.0 if flags else 0.0,
          1.0 if "O_RDONLY" in flags else 0.0,
          1.0 if ("O_WRONLY" in flags or "O_RDWR" in flags or "O_CREAT" in flags) else 0.0]

    v += [1.0 if code is not None else 0.0,
          1.0 if code == "0" else 0.0,
          1.0 if code == "255" else 0.0]

    host, _, port = dst.rpartition(":")
    v += [1.0 if dst else 0.0,
          1.0 if port == "22" else 0.0,
          1.0 if port.isdigit() and int(port) < 1024 and port != "22" else 0.0,
          1.0 if host and _looks_private(host) else 0.0,
          1.0 if host == "0.0.0.0" else 0.0]
    return v


EBPF_NAMES: tuple[str, ...] = (
    "src_file", "src_process", "src_network",
    *(f"act_{a}" for a in ACTIONS), "act_other",
    "uid_present", "uid_root",
    *(f"comm_{n}" for n, _ in COMM_BUCKETS), "comm_missing",
    *(f"pcomm_{b}" for b in PARENT_BUCKETS), "pcomm_missing",
    "args_sshd", "args_sshd_session", "args_shell", "args_other", "args_missing",
    *(f"path_{n}" for n, _ in PATH_BUCKETS), "path_other", "path_missing",
    "path_so", "path_passwd", "path_ldcache", "path_depth", "path_len",
    "flags_present", "flags_rdonly", "flags_writeish",
    "code_present", "code_zero", "code_255",
    "dst_present", "dst_port_22", "dst_port_low", "dst_private", "dst_zero",
)

assert len(EBPF_NAMES) == len(ebpf_vector({})), "EBPF_NAMES 与向量长度不一致"
assert len(TEXT_NAMES) == len(text_vector({})), "TEXT_NAMES 与向量长度不一致"


def vector(row: dict, mode: str = "hybrid") -> list[float]:
    if mode == "text":
        return text_vector(row)
    if mode == "ebpf":
        return ebpf_vector(row)
    if mode == "hybrid":
        return text_vector(row) + ebpf_vector(row)
    raise ValueError(f"未知特征模式：{mode}")


def feature_names(mode: str) -> tuple[str, ...]:
    return {
        "text": TEXT_NAMES,
        "ebpf": EBPF_NAMES,
        "hybrid": TEXT_NAMES + EBPF_NAMES,
    }[mode]


__all__ = [
    "EBPF_NAMES", "TEXT_NAMES", "ebpf_vector", "feature_names",
    "parse_ebpf", "strip_embedded_ts", "text_vector", "vector",
]