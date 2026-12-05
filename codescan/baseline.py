"""扫描基线：用稳定指纹标记“上次已确认”的问题，重复扫描只突出新增。

指纹只由「相对路径 / 规则 / 类型 / 命中行文本」决定，**不含行号**，
所以代码上下移动不会把老问题误判成新问题；行内容被修改则视为新问题。

基线文件可以是上一次的 JSON 报告，也可以是 `--write-baseline` 生成的
纯指纹文件。纯指纹文件不含源码，适合放进版本库做 CI 门禁；JSON 报告本身
含代码上下文，应按敏感资料保管。

本模块不读源码、不写文件，纯函数便于单测。
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from engine.ingest.redact import redact_quoted

FINGERPRINT_LEN = 16
BASELINE_TOOL = "sec-ai-baseline"
BASELINE_VERSION = 1
BASELINE_STATUSES = frozenset({"confirmed"})

_WS = re.compile(r"\s+")


class BaselineError(ValueError):
    """基线文件不存在、格式不对，或旧报告里没有指纹。"""


def normalize_line(text: str) -> str:
    """折叠空白：缩进或空格调整不应改变指纹。"""
    return _WS.sub(" ", (text or "").strip())


def _line_for_hash(vuln_type: str, text: str) -> str:
    # 凭证行先掩码再哈希：报告里片段已掩码，指纹也不能成为口令校验器。
    if vuln_type == "硬编码凭证":
        return redact_quoted(text)
    return text


def fingerprint(
    relative: str,
    rule_id: str,
    vuln_type: str,
    line_text: str,
    occurrence: int = 0,
) -> str:
    """计算一条告警的稳定指纹（16 位十六进制）。

    `occurrence` 用于区分同一文件里完全相同的多行：第一处为 0，之后依次递增。
    这样新增一条重复行会被判为“新增”，而不是复用老指纹。
    """
    payload = "\n".join(
        (
            relative.replace("\\", "/"),
            rule_id or "",
            vuln_type or "",
            normalize_line(_line_for_hash(vuln_type, line_text)),
        )
    )
    if occurrence > 0:
        payload += f"\n#{int(occurrence)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:FINGERPRINT_LEN]


def _strings(value: object) -> set[str]:
    if not isinstance(value, list):
        return set()
    return {item for item in value if isinstance(item, str) and item}


def _report_findings(data: object) -> list[dict]:
    if not isinstance(data, dict):
        return []
    files = data.get("files")
    if not isinstance(files, list):
        return []
    out: list[dict] = []
    for item in files:
        if not isinstance(item, dict):
            continue
        findings = item.get("findings")
        if isinstance(findings, list):
            out.extend(finding for finding in findings if isinstance(finding, dict))
    return out


def fingerprints_from_report(data: object) -> set[str]:
    """从 JSON 报告里取「已确认」条目的指纹；其它状态不算已知问题。"""
    out: set[str] = set()
    for finding in _report_findings(data):
        if finding.get("status") not in BASELINE_STATUSES:
            continue
        value = finding.get("fingerprint")
        if isinstance(value, str) and value:
            out.add(value)
    return out


def _known_from_data(data: object) -> set[str]:
    if isinstance(data, dict) and (
        "runs" in data or "sarif" in str(data.get("$schema", ""))
    ):
        # SARIF 含 partialFingerprints，但当前不把它当基线，避免静默按“全新增”处理。
        raise BaselineError(
            "SARIF 报告不能当基线；请用 --write-baseline 生成纯指纹文件，"
            "或使用 Sec-AI 的 JSON 报告"
        )
    if isinstance(data, dict) and "files" in data:
        findings = _report_findings(data)
        # 有告警却一个指纹字段都没有，说明是旧版报告，不能可靠匹配；
        # 新报告即使零确认（或全部降级）也带 fingerprint 字段，应视为空基线。
        if findings and not any("fingerprint" in finding for finding in findings):
            raise BaselineError(
                "基线报告里没有指纹，请用当前版本重新生成 JSON 报告，"
                "或改用 --write-baseline 生成的纯指纹文件"
            )
        return fingerprints_from_report(data)
    if isinstance(data, dict):
        return _strings(data.get("fingerprints"))
    return _strings(data)


def _read(path: Path | str) -> object:
    target = Path(path).expanduser()
    try:
        raw = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise BaselineError(f"无法读取基线 {target}：{exc.strerror or exc}") from exc
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise BaselineError(f"基线不是合法 JSON：{exc}") from exc


def load_with_root(path: Path | str) -> tuple[set[str], str]:
    """读取基线，返回（已知指纹集合, 生成时的目录名）。"""
    data = _read(path)
    root = ""
    if isinstance(data, dict) and isinstance(data.get("root"), str):
        root = data["root"]
    return _known_from_data(data), root


def load(path: Path | str) -> set[str]:
    """读取基线，返回已知指纹集合。

    支持三种形式：Sec-AI JSON 报告、`{"fingerprints": [...]}`、纯字符串数组。
    """
    return load_with_root(path)[0]


def annotate(
    findings: list[dict], relative: str, code: str, known: set[str]
) -> None:
    """就地给告警补 `fingerprint` 与 `known`，供报告展示与门禁判断。

    同一文件里完全相同的多行按行号依次编号，避免新增的重复行复用老指纹。
    """
    # semgrep 按换行符计行；splitlines() 还会在换页符、行分隔符处分行，口径不一致。
    lines = code.split("\n")
    groups: dict[str, tuple[tuple, list[tuple[int, int, dict]]]] = {}
    for order, item in enumerate(findings):
        line = item.get("line")
        line_no = line if isinstance(line, int) and line > 0 else 0
        text = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
        args = (
            relative,
            str(item.get("rule_id") or ""),
            str(item.get("vuln_type") or ""),
            text,
        )
        base = fingerprint(*args)
        groups.setdefault(base, (args, []))[1].append((line_no, order, item))

    for base, (args, entries) in groups.items():
        entries.sort(key=lambda entry: (entry[0], entry[1]))
        for occurrence, (_, _, item) in enumerate(entries):
            value = (
                base
                if occurrence == 0
                else fingerprint(*args, occurrence=occurrence)
            )
            item["fingerprint"] = value
            item["known"] = value in known


def build_file(
    known: list[str] | set[str], *, root: str, generated_at: str
) -> dict:
    """生成纯指纹基线文件（不含源码、片段或提示词）。"""
    return {
        "tool": BASELINE_TOOL,
        "version": BASELINE_VERSION,
        "root": root,
        "generated_at": generated_at,
        "fingerprints": sorted(set(known)),
    }
