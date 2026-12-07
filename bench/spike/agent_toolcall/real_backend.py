"""真实工具后端：开源告警 → 规则检测 → 干跑计划 / 真实代码扫描。

数据来源（均已在本机，未新下载）：
- CSIC 2010：HTTP 请求块，用于规则命中/未命中的告警；
- CIC-IDS2018：CICFlowMeter 单条流统计，**去掉 Label 列**，只当无载荷的网络遥测；
- `examples/vulnerable/` 与 CVEfixes rtxcomplete 文件：真实 Semgrep/Bandit 扫描。

纪律：检测仍由规则引擎完成，模型只选工具和读结果；`respond` 仍只生成干跑计划。
"""
from __future__ import annotations

import csv
import re
from dataclasses import dataclass
from pathlib import Path

from engine.detect.detector import Detector, Detection
from engine.ingest.ingest import Alert, MAX_ALERT_CHARS
from engine.respond.response import plan_for_alert

ROOT = Path(__file__).resolve().parents[3]
CSIC_ANOM = ROOT / "bench/real/.cache/csic-2010/anomalousTrafficTest.txt"
CSIC_NORMAL = ROOT / "bench/real/.cache/csic-2010/normalTrafficTest.txt"
CIC_FILE = ROOT / "bench/real/.cache/cic-ids2018/Friday-16-02-2018_TrafficForML_CICFlowMeter.csv"
CVE_RTX = (
    ROOT / "bench/real/corpus-cvefixes/"
    "1-fa2797e6-rtxteam-rtx-code-autocomplete-rtxcomplete-py/vulnerable.py"
)
CODE_PATHS = (
    ROOT / "examples/vulnerable/sql_injection.py",
    ROOT / "examples/vulnerable/command_injection.py",
    CVE_RTX,
)

# CIC 流文本只保留基本统计，刻意不带 Label、时间戳以外的标识。
_CIC_FIELDS = (
    ("Dst Port", "目标端口"),
    ("Protocol", "协议号"),
    ("Timestamp", "时间"),
    ("Flow Duration", "流持续"),
    ("Tot Fwd Pkts", "前向包"),
    ("Tot Bwd Pkts", "后向包"),
    ("TotLen Fwd Pkts", "前向字节"),
    ("TotLen Bwd Pkts", "后向字节"),
    ("Fwd Pkt Len Mean", "前向包长均值"),
    ("Bwd Pkt Len Mean", "后向包长均值"),
)


def _blocks(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    return [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]


def _clip(text: str, limit: int = MAX_ALERT_CHARS) -> str:
    return text if len(text) <= limit else text[:limit] + "…[截断]"


def reference_verdict(hit: Detection | None) -> str:
    """确定性参照：规则命中即 attack（正常公钥除外），未命中为 unknown。

    这不是地面真值，只用于比较模型是否按工具证据收尾。
    """
    if hit is None:
        return "unknown"
    return "benign" if hit.category == "正常公钥登录" else "attack"


def alert_text(alert: Alert, limit: int = 1400) -> str:
    return _clip(alert.text(), limit)


@dataclass
class RealSamples:
    xss: Alert
    traversal: Alert
    normal: Alert
    cic_benign: Alert
    cic_attack: Alert


def load_samples(detector: Detector) -> RealSamples:
    """按文件顺序取固定样本；同输入每次得到同一组样本。"""
    anom = _blocks(CSIC_ANOM)
    xss = traversal = None
    for block in anom:
        alert = _http_alert(block)
        hit = detector.detect(alert)
        if hit is None:
            continue
        if xss is None and hit.category == "XSS":
            xss = alert
        if traversal is None and hit.category == "路径遍历":
            traversal = alert
        if xss and traversal:
            break
    if xss is None or traversal is None:
        raise RuntimeError("CSIC 样本不足：未找到 XSS / 路径遍历命中")

    normal = None
    for block in _blocks(CSIC_NORMAL):
        alert = _http_alert(block)
        if detector.detect(alert) is None:
            normal = alert
            break
    if normal is None:
        raise RuntimeError("CSIC 正常样本不足：全部命中规则")

    benign, attack = _cic_samples()
    return RealSamples(xss=xss, traversal=traversal, normal=normal,
                       cic_benign=benign, cic_attack=attack)


def _http_alert(block: str) -> Alert:
    return Alert(index=0, source="http", severity="medium", timestamp="",
                 message=_clip(block), raw=_clip(block))


def _cic_alert(row: dict[str, str]) -> Alert:
    parts = ["真实网络流（CICFlowMeter 单条流统计）"]
    for key, label in _CIC_FIELDS:
        value = (row.get(key) or "").strip()
        if value:
            parts.append(f"{label}={value}")
    message = "；".join(parts)
    return Alert(index=0, source="netflow", severity="medium",
                 timestamp=(row.get("Timestamp") or "").strip(),
                 message=message, raw=message)


def _cic_samples() -> tuple[Alert, Alert]:
    benign = attack = None
    with CIC_FILE.open(newline="", encoding="utf-8", errors="replace") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            label = (row.get("Label") or "").strip()
            if benign is None and label == "Benign":
                benign = _cic_alert(row)
            elif attack is None and label and label != "Benign":
                attack = _cic_alert(row)
            if benign and attack:
                break
    if benign is None or attack is None:
        raise RuntimeError("CIC-IDS2018 样本不足：需要一条 Benign 与一条攻击流")
    return benign, attack


class CodeIndex:
    """固定三份文件的真实扫描索引；首次查询时构建，之后复用。"""

    def __init__(self, paths=CODE_PATHS, scanner=None) -> None:
        self.paths = tuple(Path(p) for p in paths)
        self._scanner = scanner
        self._index: dict[str, list[dict]] | None = None
        self.error = ""

    def _build(self) -> None:
        if self._index is not None:
            return
        from codescan.scanner import Scanner, ScannerError

        scanner = self._scanner or Scanner()
        index: dict[str, list[dict]] = {}
        for path in self.paths:
            try:
                code = path.read_text(encoding="utf-8", errors="replace")
                findings, _ = scanner.scan(code, "python")
            except (OSError, ScannerError, ValueError) as exc:
                self.error = f"{path.name}: {type(exc).__name__}: {exc}"
                index[str(path)] = []
                continue
            index[str(path)] = [
                {
                    "rule_id": f.rule_id,
                    "vuln_type": f.vuln_type,
                    "severity": f.severity,
                    "line": f.line,
                    "end_line": f.end_line,
                }
                for f in findings
            ]
        self._index = index

    def query(self, path_contains: str, line: int | None = None) -> list[dict]:
        self._build()
        assert self._index is not None
        out = []
        for path, findings in self._index.items():
            if path_contains not in path:
                continue
            for finding in findings:
                if line is not None and not (
                    finding["line"] <= line <= finding["end_line"]
                ):
                    continue
                out.append({"path": path, **finding})
        return out[:8]


class RealToolBackend:
    """把一个真实 Alert 暴露成受限只读工具；不执行任何处置。"""

    def __init__(self, alert: Alert, detector: Detector,
                 code_index: CodeIndex) -> None:
        self.alert = alert
        self.detector = detector
        self.code_index = code_index
        self.hit = detector.detect(alert)
        self.verdict = reference_verdict(self.hit)

    def dispatch(self, name: str, args: dict) -> dict:
        if name == "get_detection":
            return self.get_detection()
        if name == "get_plan_preview":
            return self.get_plan_preview()
        if name == "get_code_findings":
            return self.get_code_findings(
                str(args.get("path_contains") or ""),
                args.get("line") if isinstance(args.get("line"), int) else None,
            )
        return {"ok": False, "error": f"unknown_tool:{name}"}

    def get_detection(self) -> dict:
        if self.hit is None:
            return {
                "ok": True, "evidence_id": "ev-det", "hit": False,
                "note": "规则未命中；不等同于正常，需按证据不足处理",
            }
        return {
            "ok": True, "evidence_id": "ev-det", "hit": True,
            "rule": self.hit.rule, "category": self.hit.category,
            "reason": self.hit.reason, "severity": self.hit.severity,
        }

    def get_plan_preview(self) -> dict:
        plan = plan_for_alert(self.alert, self.hit, verdict=self.verdict)
        return {
            "ok": True, "evidence_id": "ev-plan", "verdict": self.verdict,
            "has_plan": bool(self.hit) and plan.action != "none",
            "action": plan.action, "label": plan.label, "level": plan.level,
            "risk": plan.risk, "reversible": plan.reversible,
            "reason": plan.reason,
            "note": "干跑计划，只给命令/步骤文本，不执行",
        }

    def get_code_findings(self, path_contains: str, line: int | None = None) -> dict:
        findings = self.code_index.query(path_contains, line)
        payload = {
            "ok": True, "evidence_id": "ev-code",
            "path_contains": path_contains, "line": line,
            "findings": findings,
        }
        if self.code_index.error:
            payload["scanner_error"] = self.code_index.error
        return payload