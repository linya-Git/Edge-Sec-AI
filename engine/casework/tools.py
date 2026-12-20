"""只读工具的注册与校验：Phase A 不接模型，先把「工具边界」落到代码。

工具只读当前告警、检测结果、干跑计划；关联告警/资产/代码扫描在数据源未接入时
返回 `unavailable`，不伪造结果。所有调用先过 schema 与路径校验，未知工具直接拒绝。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, Protocol

from engine.ingest.ingest import Alert, mask_secrets
from engine.policy.whitelist import ToolWhitelist
from engine.redact import redact_quoted

MAX_FIELD_CHARS = 400
MAX_FINDINGS = 8
MAX_PATH_CHARS = 240
MAX_LINE = 1_000_000

# 供 Phase B 的模型工具调用复用；Phase A 只用同一份 schema 做校验。
TOOL_SPECS = [
    {
        "type": "function",
        "function": {
            "name": "get_alert_context",
            "description": "取当前告警的元数据与脱敏内容预览。无参数。",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_detection",
            "description": "取当前告警命中的规则、类别与理由。无参数。",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_plan_preview",
            "description": "取当前告警的干跑处置建议。无参数，不执行。",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_related_alerts",
            "description": "取关联告警；当前数据源未接入时返回 unavailable。",
            "parameters": {
                "type": "object",
                "properties": {"limit": {"type": "integer"}},
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_asset",
            "description": "取资产信息；当前数据源未接入时返回 unavailable。",
            "parameters": {
                "type": "object",
                "properties": {"target": {"type": "string"}},
                "required": ["target"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_code_findings",
            "description": "按文件名片段和可选行号查询代码扫描结果；"
                           "path_contains 只填文件名或相对片段（如 vulnerable.py），"
                           "不能以 / 开头或含 ..。",
            "parameters": {
                "type": "object",
                "properties": {
                    "path_contains": {"type": "string"},
                    "line": {"type": "integer"},
                },
                "required": ["path_contains"],
            },
        },
    },
]
TOOL_NAMES = tuple(t["function"]["name"] for t in TOOL_SPECS)
# 案件工作流的只读工具白名单：与 TOOL_SPECS 同源，未列出的一律拒绝。
TOOL_WHITELIST = ToolWhitelist("casework-readonly", TOOL_NAMES)


@dataclass(frozen=True)
class ToolResult:
    ok: bool
    evidence_id: str = ""
    summary: str = ""
    data: dict = field(default_factory=dict)
    error: str = ""
    details: tuple[str, ...] = ()
    unavailable: bool = False


@dataclass(frozen=True)
class ToolCall:
    name: str
    arguments: dict
    ok: bool
    evidence_id: str = ""
    error: str = ""
    details: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "arguments": dict(self.arguments),
            "ok": self.ok,
            "evidence_id": self.evidence_id,
            "error": self.error,
            "details": list(self.details),
        }


class CodeFindingProvider(Protocol):
    """Phase A 可选代码扫描接口；返回项只需含 rule_id/line 等元数据。"""

    def query(self, path_contains: str, line: Optional[int]) -> list[dict]: ...


def _clip(text: str, limit: int = MAX_FIELD_CHARS) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[:limit] + "…"


def _path_errors(value: object) -> list[str]:
    if not isinstance(value, str):
        return ["bad_type:path_contains"]
    path = value.strip()
    if not path:
        return ["empty:path_contains"]
    if len(path) > MAX_PATH_CHARS:
        return ["too_long:path_contains"]
    if "\x00" in path:
        return ["nul:path_contains"]
    if "\\" in path:
        return ["backslash:path_contains"]
    if path.startswith("/") or path.startswith("~"):
        return ["absolute_path:path_contains"]
    if ":" in path:
        return ["drive_or_scheme:path_contains"]
    if any(part in ("", ".", "..") for part in path.split("/")):
        return ["path_traversal:path_contains"]
    return []


def validate_tool_call(name: str, arguments: dict) -> tuple[str, ...]:
    """按 schema 校验工具名与参数；返回错误元组，空表示通过。"""
    if not TOOL_WHITELIST.check(name):
        return (f"unknown_tool:{name}",)
    if not isinstance(arguments, dict):
        return ("arguments_not_object",)
    spec = next(t["function"] for t in TOOL_SPECS if t["function"]["name"] == name)
    props = spec["parameters"].get("properties", {})
    required = spec["parameters"].get("required", [])
    errors: list[str] = []
    for key in required:
        if key not in arguments:
            errors.append(f"missing_arg:{key}")
    for key in arguments:
        if key not in props:
            errors.append(f"extra_arg:{key}")
    for key, value in arguments.items():
        if key not in props:
            continue
        typ = props[key].get("type")
        if typ == "string" and not isinstance(value, str):
            errors.append(f"bad_type:{key}")
        elif typ == "integer" and (isinstance(value, bool) or not isinstance(value, int)):
            errors.append(f"bad_type:{key}")
    if name == "get_code_findings":
        if "path_contains" in arguments:
            errors.extend(_path_errors(arguments["path_contains"]))
        if "line" in arguments:
            line = arguments["line"]
            if isinstance(line, int) and not isinstance(line, bool):
                if line < 1 or line > MAX_LINE:
                    errors.append("out_of_range:line")
    if name == "get_related_alerts" and "limit" in arguments:
        limit = arguments["limit"]
        if isinstance(limit, int) and not isinstance(limit, bool):
            if limit < 1 or limit > 50:
                errors.append("out_of_range:limit")
    if name == "get_asset" and "target" in arguments:
        target = arguments["target"]
        if isinstance(target, str) and (not target.strip() or len(target) > 128):
            errors.append("bad_value:target")
    return tuple(errors)


class ToolBox:
    """绑定一条告警的只读工具集合；不执行任何处置。"""

    def __init__(
        self,
        alert: Alert,
        detection: Optional[dict],
        plan: dict,
        *,
        code_provider: Optional[CodeFindingProvider] = None,
    ) -> None:
        self.alert = alert
        self.detection = detection
        self.plan = plan
        self.code_provider = code_provider

    def call(self, name: str, arguments: Optional[dict] = None) -> ToolResult:
        errors = validate_tool_call(name, {} if arguments is None else arguments)
        args = arguments if isinstance(arguments, dict) else {}
        if errors:
            return ToolResult(ok=False, error="invalid_arguments", details=errors)
        try:
            if name == "get_alert_context":
                return self._alert_context()
            if name == "get_detection":
                return self._detection()
            if name == "get_plan_preview":
                return self._plan_preview()
            if name == "get_related_alerts":
                return self._unavailable(
                    "ev-related", "关联告警数据未接入（unavailable）"
                )
            if name == "get_asset":
                return self._unavailable(
                    "ev-asset", "资产数据未接入（unavailable）"
                )
            return self._code_findings(args)
        except Exception as exc:  # noqa: BLE001 - 工具失败要显式返回，不静默
            return ToolResult(
                ok=False, error=f"tool_failed:{type(exc).__name__}",
                details=(_clip(redact_quoted(mask_secrets(str(exc)))),),
            )

    def _alert_context(self) -> ToolResult:
        preview = redact_quoted(self.alert.message or "")
        preview = _clip(preview)
        summary = (
            f"来源={self.alert.source or '未知'}；级别={self.alert.severity or '未知'}；"
            f"时间={self.alert.timestamp or '未知'}；内容预览={preview}"
        )
        return ToolResult(
            ok=True, evidence_id="ev-alert", summary=summary,
            data={
                "source": self.alert.source,
                "severity": self.alert.severity,
                "timestamp": self.alert.timestamp,
                "message_preview": preview,
            },
        )

    def _detection(self) -> ToolResult:
        detection = self.detection
        if not detection:
            return ToolResult(
                ok=True, evidence_id="ev-det",
                summary="规则未命中；证据不足，不能据此判正常",
                data={"hit": False},
            )
        rule = detection.get("rule") or "未知规则"
        category = detection.get("category") or "未分类"
        severity = detection.get("severity") or "未知"
        reason = detection.get("reason") or ""
        summary = f"规则 {rule} 命中；类别={category}；级别={severity}"
        if reason:
            summary += f"；理由={_clip(reason)}"
        return ToolResult(
            ok=True, evidence_id="ev-det", summary=summary,
            data={"hit": True, **{k: detection.get(k) for k in
                                 ("rule", "category", "severity", "reason")}},
        )

    def _plan_preview(self) -> ToolResult:
        plan = self.plan or {}
        action = plan.get("action") or "none"
        level = plan.get("level") or "L0"
        label = plan.get("label") or "无处置"
        target = plan.get("target") or "待人工确认"
        if action == "none":
            summary = f"处置建议：无动作（{level}）；不执行"
        else:
            summary = (
                f"处置建议：{label}（{action}，{level}）；"
                f"目标={target}；干跑，不执行"
            )
        return ToolResult(
            ok=True, evidence_id="ev-plan", summary=summary,
            data={
                "action": action,
                "label": label,
                "target": plan.get("target") or "",
                "level": level,
                "risk": plan.get("risk") or "",
                "reversible": bool(plan.get("reversible")),
                "requires_approval": bool(plan.get("requires_approval")),
                "reason": _clip(plan.get("reason") or ""),
                "dry_run": True,
            },
        )

    @staticmethod
    def _unavailable(evidence_id: str, summary: str) -> ToolResult:
        return ToolResult(
            ok=True, evidence_id=evidence_id, summary=summary,
            data={"available": False}, unavailable=True,
        )

    def _code_findings(self, args: dict) -> ToolResult:
        path = args["path_contains"].strip()
        line = args.get("line")
        if self.code_provider is None:
            return self._unavailable(
                "ev-code", "代码扫描后端未接入（unavailable）；不能据此判安全"
            )
        raw = self.code_provider.query(path, line)
        findings = []
        for item in (raw or [])[:MAX_FINDINGS]:
            if not isinstance(item, dict):
                continue
            findings.append({
                "rule_id": _clip(item.get("rule_id") or ""),
                "vuln_type": _clip(item.get("vuln_type") or ""),
                "severity": _clip(item.get("severity") or ""),
                "line": item.get("line") if isinstance(item.get("line"), int) else 0,
                "end_line": item.get("end_line") if isinstance(item.get("end_line"), int) else 0,
            })
        if findings:
            lines = ",".join(str(f["line"]) for f in findings if f["line"])
            summary = f"在 {path} 找到 {len(findings)} 条扫描发现；行号={lines or '未知'}"
        else:
            summary = f"在 {path} 未找到扫描发现；不能据此判安全"
        return ToolResult(
            ok=True, evidence_id="ev-code", summary=summary,
            data={"path_contains": path, "line": line, "findings": findings},
        )