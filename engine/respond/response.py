"""处置层：把研判结论变成可审阅、可回滚的**防御性干跑计划**。

边界（不可违反）：
- 只生成计划与命令文本，**不执行**；本模块不导入 subprocess/os.system，
  真执行由后续院内环境适配器承担；
- 只含防御动作（封禁 IP/锁账号/隔离主机/杀进程/开单/通知），不含任何攻击能力；
- 目标先校验（防注入、防误封回环/组播），受保护网段命中后升为高风险并禁自动；
- 默认 L1（人工确认），仅低风险内部动作可 L2；不存在 L3（医疗误杀不可承担）。
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Iterable, Optional

LEVEL_ADVICE = "L0"
LEVEL_CONFIRM = "L1"
LEVEL_AUTO = "L2"
RISKS = ("low", "medium", "high")
STATUSES = ("pending", "approved", "rejected", "executed", "rolled_back")

_TRANSITIONS: dict[str, tuple[tuple[str, ...], str]] = {
    "approve": (("pending",), "approved"),
    "reject": (("pending", "approved"), "rejected"),
    "execute": (("approved",), "executed"),
    "rollback": (("executed",), "rolled_back"),
}

_ACCOUNT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,253}$")


class InvalidTarget(ValueError):
    """目标格式不合法；拒绝生成命令，避免注入或误封。"""


@dataclass(frozen=True)
class ActionSpec:
    name: str
    label: str
    risk: str
    level: str
    reversible: bool
    target_kind: str  # ip / account / host / process / none


ACTIONS: dict[str, ActionSpec] = {
    "create_ticket": ActionSpec("create_ticket", "生成处置工单", "low", LEVEL_AUTO, False, "none"),
    "notify": ActionSpec("notify", "通知值班人", "low", LEVEL_AUTO, False, "none"),
    "block_ip": ActionSpec("block_ip", "限时封禁源 IP", "medium", LEVEL_CONFIRM, True, "ip"),
    "lock_account": ActionSpec("lock_account", "临时锁定账号", "medium", LEVEL_CONFIRM, True, "account"),
    "isolate_host": ActionSpec("isolate_host", "主机网络隔离", "high", LEVEL_CONFIRM, True, "host"),
    "kill_process": ActionSpec("kill_process", "终止可疑进程", "high", LEVEL_CONFIRM, False, "process"),
}

BLAST_RADIUS = {
    "create_ticket": "无处置副作用，仅生成待办",
    "notify": "无处置副作用，仅通知值班人",
    "block_ip": "仅封禁该源 IP 的入站连接；院内其它资产不受影响",
    "lock_account": "该账号暂时无法登录，需确认不是值班/业务账号",
    "isolate_host": "该主机将暂时脱离网络，可能影响其上的业务",
    "kill_process": "进程被终止且不可恢复；需确认不是业务进程",
}

# 类别 → 主处置动作 + 理由；未列出的攻击类别默认 block_ip；
# 「正常公钥登录」不做处置，只留痕。
CATEGORY_ACTIONS: dict[str, tuple[Optional[str], str]] = {
    "暴力破解": ("block_ip", "同一源 IP 短时间内多次失败认证，限时封禁并核查被爆破账号"),
    "SQL 注入": ("block_ip", "请求含 SQL 注入特征，封禁攻击源并转代码复核"),
    "路径遍历": ("block_ip", "请求含目录穿越特征，封禁攻击源并核查受影响服务"),
    "代码执行": ("block_ip", "请求含命令/代码执行特征，封禁攻击源并核查主机"),
    "XSS": ("block_ip", "请求含 XSS 特征，封禁攻击源并核查受影响页面"),
    "SSRF": ("block_ip", "请求含 SSRF/内网探测特征，封禁攻击源并核查出网访问"),
    "XXE": ("block_ip", "请求含 XML 外部实体特征，封禁攻击源并核查 XML 解析服务"),
    "WebShell": ("block_ip", "请求含 WebShell 特征，封禁攻击源并排查落地文件"),
    "文件包含": ("block_ip", "请求含文件包含特征，封禁攻击源并核查受影响应用"),
    "端口扫描": ("block_ip", "同一源 IP 出现端口扫描特征，限时封禁并核查资产暴露面"),
    "恶意软件": ("isolate_host", "告警指向恶意软件活动，建议隔离主机后人工取证"),
    "持久化/提权": ("isolate_host", "告警指向持久化或提权，建议隔离主机后人工取证"),
    "横向移动": ("isolate_host", "告警指向横向移动，建议隔离主机并核查凭据"),
    "数据外传": ("isolate_host", "存在外传特征，建议隔离主机并核查外联通道"),
    "凭证暴露": ("create_ticket", "告警含凭据字段，转人工确认并轮换凭据"),
    "正常公钥登录": (None, "正常公钥认证事件，不做处置"),
}


@dataclass
class ActionPlan:
    action: str
    label: str
    target: str
    reason: str
    evidence: list[str]
    confidence: str
    risk: str
    level: str
    requires_approval: bool
    reversible: bool
    blast_radius: str
    rollback: str = ""
    commands: list[str] = field(default_factory=list)
    manual_steps: list[str] = field(default_factory=list)
    note: str = ""
    dry_run: bool = True
    status: str = "pending"

    def to_dict(self) -> dict:
        return {
            "action": self.action,
            "label": self.label,
            "target": self.target,
            "reason": self.reason,
            "evidence": list(self.evidence),
            "confidence": self.confidence,
            "risk": self.risk,
            "level": self.level,
            "requires_approval": self.requires_approval,
            "reversible": self.reversible,
            "blast_radius": self.blast_radius,
            "rollback": self.rollback,
            "commands": list(self.commands),
            "manual_steps": list(self.manual_steps),
            "note": self.note,
            "dry_run": self.dry_run,
            "status": self.status,
        }


def extract_ipv4(text: str) -> str:
    """从告警文本取第一个合法 IPv4；取不到返回空串。"""
    for match in re.finditer(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text or ""):
        try:
            return str(ipaddress.IPv4Address(match.group(0)))
        except ValueError:
            continue
    return ""


# 内网/保留地址：告警原文里的这些地址可能是院内关键设备或 NAT 后的源，
# 仅凭正则提取就封禁风险很高，必须升级为高风险并强制人工核对资产归属。
_INTERNAL_NETS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "100.64.0.0/10",  # CGNAT
        "fc00::/7",       # IPv6 唯一本地地址
        "fe80::/10",      # IPv6 链路本地
    )
)


def _is_internal_ip(target: str) -> bool:
    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        return False
    return any(ip in net for net in _INTERNAL_NETS)


def _distinct_ipv4(text: str) -> list[str]:
    seen: list[str] = []
    for match in re.finditer(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text or ""):
        try:
            ip = str(ipaddress.IPv4Address(match.group(0)))
        except ValueError:
            continue
        if ip not in seen:
            seen.append(ip)
    return seen


def validate_target(kind: str, target: str) -> str:
    """校验并规范化目标；不合法抛 InvalidTarget。"""
    target = (target or "").strip()
    if not target:
        raise InvalidTarget("缺少目标")
    if kind == "ip":
        try:
            ip = ipaddress.ip_address(target)
        except ValueError as exc:
            raise InvalidTarget(f"非法 IP：{target}") from exc
        if ip.is_unspecified or ip.is_multicast or ip.is_loopback:
            raise InvalidTarget(f"不可封禁的 IP：{target}")
        return str(ip)
    if kind == "account":
        if not _ACCOUNT_RE.match(target):
            raise InvalidTarget(f"非法账号名：{target}")
        return target
    if kind == "host":
        if _HOST_RE.match(target):
            try:
                return str(ipaddress.ip_address(target))
            except ValueError:
                if ".." in target or target.endswith("."):
                    raise InvalidTarget(f"非法主机名：{target}")
                return target
        raise InvalidTarget(f"非法主机名：{target}")
    if kind == "process":
        # 只接受 PID；进程名需人工换算，避免杀错进程。
        if not target.isdigit():
            raise InvalidTarget(f"进程需为 PID：{target}")
        pid = int(target)
        if pid < 2:
            raise InvalidTarget(f"不可终止的 PID：{pid}")
        return str(pid)
    return target


def _is_protected(target: str, protected: Iterable[str]) -> bool:
    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        return False
    for net in protected:
        try:
            if ip in ipaddress.ip_network(net, strict=False):
                return True
        except ValueError:
            continue
    return False


def _confidence(verdict: str, category: str) -> str:
    if category == "正常公钥登录":
        return "high"
    if verdict == "attack":
        return "medium"  # 规则召回优先，仍可能误报，不给 high
    return "low"


def _ticket_only(reason: str, evidence: list[str], verdict: str, note: str = "") -> ActionPlan:
    spec = ACTIONS["create_ticket"]
    return ActionPlan(
        action=spec.name,
        label=spec.label,
        target="",
        reason=reason,
        evidence=list(evidence),
        confidence=_confidence(verdict, ""),
        risk=spec.risk,
        level=spec.level,
        requires_approval=False,
        reversible=False,
        blast_radius=BLAST_RADIUS[spec.name],
        manual_steps=["生成工单并指派值班人复核"],
        note=note or "未生成可执行处置，仅登记人工复核",
    )


def _no_action(reason: str, evidence: list[str]) -> ActionPlan:
    return ActionPlan(
        action="none",
        label="无处置",
        target="",
        reason=reason,
        evidence=list(evidence),
        confidence="high",
        risk="low",
        level=LEVEL_ADVICE,
        requires_approval=False,
        reversible=False,
        blast_radius="无处置副作用",
        note="正常事件，不做处置；如需留痕由值班人决定",
    )


def _build_commands(plan: ActionPlan) -> tuple[list[str], str, list[str]]:
    """生成动作命令与回滚方式（只生成文本，不执行）。"""
    if plan.action == "block_ip":
        ip = validate_target("ip", plan.target)
        add = f"iptables -I INPUT -s {ip} -j DROP -m comment --comment edge-secai"
        remove = f"iptables -D INPUT -s {ip} -j DROP -m comment --comment edge-secai"
        return [add], remove, ["封禁为临时措施，确认后按院内防火墙策略设置到期时间"]
    if plan.action == "lock_account":
        user = validate_target("account", plan.target)
        return [f"passwd -l {user}"], f"passwd -u {user}", ["AD 域环境改用域控的账号禁用/启用"]
    if plan.action == "isolate_host":
        host = validate_target("host", plan.target)
        # 隔离实施点在交换机或防火墙，厂商命令因设备而异；这里不生成通用命令，
        # 只把人工步骤结构化，并补上当前缺失的回滚路径。
        return [], f"恢复 {host} 原 VLAN / 端口状态，确认业务恢复", [
            f"实施点：接入交换机或防火墙（按院内拓扑确认；不对 {host} 直接下发命令）",
            "前置：确认该主机承载的业务、责任人、带外管理通道，先通知业务方",
            f"操作：在交换机/防火墙侧对 {host} 做 VLAN 隔离或端口 shutdown",
            "验证：其它网段到该主机的连接应失败；管理通道按院内策略保留",
            f"回滚：恢复 {host} 原 VLAN/端口状态，验证业务恢复",
        ]
    if plan.action == "kill_process":
        pid = validate_target("process", plan.target)
        # kill 不可逆：先留进程快照、核对 PID 未复用，再终止。
        return [
            f"ps -o pid,ppid,user,lstart,cmd -p {pid}",
            f"ps -p {pid} -o cmd=",
            f"kill -TERM {pid}",
        ], "不可逆，无自动回滚；如误杀由业务方按运维手册重启服务", [
            "先执行前两行：留进程快照，并核对命令行与告警/业务确认一致",
            "PID 可能被复用；命令行不符或无法确认归属时停手，转业务方确认",
            "进程终止后不可恢复；快照用于事后追溯",
        ]
    return [], "", []


def plan_for_alert(alert, detection, protected: Iterable[str] = (), *, verdict: str = "attack") -> ActionPlan:
    """按告警与检测结果合成处置计划（干跑）。

    verdict 是研判结论：非 attack（benign/unknown/正常事件）不做处置，
    只留痕或转人工；只有判定为攻击才按类别映射到防御动作。
    """
    category = (getattr(detection, "category", "") or "").strip()
    evidence: list[str] = []
    if getattr(alert, "source", ""):
        evidence.append(f"告警来源：{alert.source}")
    if getattr(alert, "timestamp", ""):
        evidence.append(f"告警时间：{alert.timestamp}")
    if getattr(detection, "reason", ""):
        evidence.append(f"规则命中：{detection.reason}")

    if verdict != "attack":
        return _no_action("研判结论非攻击，不做处置", evidence)

    action, default_reason = CATEGORY_ACTIONS.get(
        category, ("create_ticket", "模型研判为攻击但无规则佐证类别，转人工确认")
    )
    reason = default_reason or f"告警类别：{category or '未分类'}"

    if action is None:
        return _no_action(reason, evidence)

    spec = ACTIONS[action]
    target = ""
    if spec.target_kind in ("ip", "host", "account", "process"):
        try:
            if spec.target_kind in ("ip", "host"):
                # 封禁/隔离都指向告警里的源地址
                raw_text = f"{getattr(alert, 'message', '')}\n{getattr(alert, 'raw', '')}"
                raw_ip = extract_ipv4(raw_text)
                target = validate_target(spec.target_kind, raw_ip)
                if target:
                    distinct = _distinct_ipv4(raw_text)
                    if len(distinct) > 1:
                        evidence.append(
                            f"告警含 {len(distinct)} 个 IP，已取第一个（{target}）作源地址，"
                            "审批前请核实源/目的方向，避免封错对象"
                        )
                    evidence.append(
                        "目标 IP 来自告警原文正则提取，非结构化字段，审批前请核实"
                    )
            else:
                # 账号/进程由人工确认后填，自动流程不猜
                target = ""
        except InvalidTarget as exc:
            return _ticket_only(reason, evidence, "attack", note=f"目标不可用（{exc}），转人工复核")

    plan = ActionPlan(
        action=spec.name,
        label=spec.label,
        target=target,
        reason=reason,
        evidence=evidence,
        confidence=_confidence("attack", category),
        risk=spec.risk,
        level=spec.level,
        requires_approval=spec.level != LEVEL_AUTO,
        reversible=spec.reversible,
        blast_radius=BLAST_RADIUS[spec.name],
    )
    if target and _is_protected(target, protected):
        plan.risk = "high"
        plan.level = LEVEL_CONFIRM
        plan.requires_approval = True
        plan.blast_radius += "；目标在受保护资产清单内，禁止自动处置"
    # 受保护清单可能为空（默认就是空）；只要目标是内网/保留地址，也必须升级，
    # 避免「正则取到的第一个 IP」恰好是院内关键设备或 NAT 源时被顺手批准封禁。
    internal = bool(target) and _is_internal_ip(target)
    if internal:
        plan.risk = "high"
        plan.level = LEVEL_CONFIRM
        plan.requires_approval = True
        plan.blast_radius += (
            "；目标是内网/保留地址，封禁可能命中院内关键设备或 NAT 源，"
            "必须先核对资产归属与业务影响"
        )

    if target:
        # 账号/进程或隔离目标为空时留人工填，不生成命令，避免空目标抛错或误执行。
        plan.commands, plan.rollback, plan.manual_steps = _build_commands(plan)
    elif spec.target_kind != "none":
        # 任何需要目标但告警未提供可用标识的动作，都留人工确认，避免空计划死角。
        plan.manual_steps = ["目标待人工确认（告警未提供可用标识）"]
    else:
        plan.manual_steps = []
    plan.note = (
        "防御性动作，需值班人确认后执行；仅供参考，需人工复核"
        if plan.level == LEVEL_CONFIRM
        else "低风险内部动作；仍记录审计并可人工撤销"
    )
    if internal:
        plan.note = "目标为内网/保留地址，禁止未经资产核对直接执行；" + plan.note
    return plan


def dry_run_commands(plan: ActionPlan) -> list[str]:
    """返回计划的命令文本；该函数自身不执行任何命令。"""
    if plan.action in ("create_ticket", "notify", "none"):
        return []
    return list(plan.commands)


def transition(status: str, event: str) -> str:
    """审批状态机：pending→approved→executed→rolled_back，或 pending→rejected。"""
    if status not in STATUSES:
        raise ValueError(f"未知状态：{status}")
    allowed, nxt = _TRANSITIONS.get(event, ((), ""))
    if status not in allowed:
        raise ValueError(f"状态 {status} 不允许事件 {event}")
    return nxt


@dataclass
class Outcome:
    verdict: str
    recommendation: str
    detail: str


def evaluate_outcome(
    action: str,
    *,
    post_alert_count: int = 0,
    asset_reachable: bool = True,
    target_whitelisted: bool = False,
) -> Outcome:
    """反馈层：判断处置是否生效/误封，给出下一步建议（不自动回滚）。"""
    if action in ("create_ticket", "notify", "none"):
        return Outcome("n/a", "none", "该动作无需回查")
    if target_whitelisted:
        return Outcome("misblock", "rollback", "目标在白名单内，疑似误封，建议回滚")
    if action in ("block_ip", "isolate_host") and not asset_reachable:
        return Outcome("business_impact", "rollback", "处置后目标不可达，疑似影响业务，建议回滚")
    if int(post_alert_count) > 0:
        return Outcome("ineffective", "escalate", f"处置后仍有 {int(post_alert_count)} 条同类告警")
    return Outcome("effective", "keep", "处置后未再观察同类告警")


def render_plan(plan: ActionPlan) -> str:
    """给报告/CLI 用的 Markdown 片段。"""
    lines = [
        f"**处置建议：{plan.label}**（{plan.level}，风险：{plan.risk}）",
        f"- 目标：{plan.target or '无'}",
        f"- 依据：{plan.reason}",
        f"- 影响面：{plan.blast_radius}",
    ]
    if plan.evidence:
        lines.append("- 证据：" + "；".join(plan.evidence))
    if plan.commands:
        lines.append("- 干跑命令（不执行）：")
        lines.extend(f"  - `{cmd}`" for cmd in plan.commands)
    if plan.manual_steps:
        lines.append("- 人工步骤：" + "；".join(plan.manual_steps))
    if plan.rollback:
        lines.append(f"- 回滚：`{plan.rollback}`")
    lines.append(f"- 说明：{plan.note}")
    return "\n".join(lines)


__all__ = [
    "ACTIONS",
    "ActionPlan",
    "ActionSpec",
    "CATEGORY_ACTIONS",
    "InvalidTarget",
    "LEVEL_ADVICE",
    "LEVEL_AUTO",
    "LEVEL_CONFIRM",
    "Outcome",
    "dry_run_commands",
    "evaluate_outcome",
    "extract_ipv4",
    "plan_for_alert",
    "render_plan",
    "transition",
    "validate_target",
]
