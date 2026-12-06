"""小模型研判：规则未命中或需二次判定时，交本地小模型做 1-token 分类。

两个后端：
- ollama：开发机 HTTP 推理（Qwen2.5-Coder 等），超时即降级为「无法判定」；
- rknn：RK3588 NPU 本地推理（int8/w4），M1 到板后接 rknn-toolkit2 运行时。
真执行不在研判层；研判只产出 verdict 与置信度。

判定只用极短输出（True/False 或类别 id），保证进 600ms 预算；
长解释若需要，另走异步，不在热路径。
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Optional, Protocol

from engine.ingest.ingest import Alert

VERDICTS = ("attack", "benign", "unknown")


@dataclass
class Adjudication:
    verdict: str
    confidence: str  # high / medium / low
    category: str
    summary: str
    backend: str
    latency_ms: int
    degraded: bool = False
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "confidence": self.confidence,
            "category": self.category,
            "summary": self.summary,
            "backend": self.backend,
            "latency_ms": self.latency_ms,
            "degraded": self.degraded,
            "note": self.note,
        }


def _degraded(backend: str, reason: str, elapsed_ms: int) -> Adjudication:
    return Adjudication(
        verdict="unknown",
        confidence="low",
        category="",
        summary=f"研判降级：{reason}",
        backend=backend,
        latency_ms=elapsed_ms,
        degraded=True,
        note="模型超时或不可用；规则命中时以规则结论为准，未命中需人工复核。",
    )


class Backend(Protocol):
    """研判后端接口：实现 adjudicate(alert) -> Adjudication。"""

    name: str

    def adjudicate(self, alert: Alert) -> Adjudication: ...


_TRUE_RE = re.compile(r"^\s*(true|1|attack|yes|y)\b", re.I)
_FALSE_RE = re.compile(r"^\s*(false|0|benign|no|n)\b", re.I)


def _parse_verdict(text: str) -> Optional[str]:
    head = (text or "").strip().splitlines()[0] if (text or "").strip() else ""
    if _TRUE_RE.match(head):
        return "attack"
    if _FALSE_RE.match(head):
        return "benign"
    return None


class OllamaBackend:
    """开发机 Ollama HTTP 后端：1-token 判定，超时降级。"""

    name = "ollama"

    def __init__(
        self,
        *,
        base_url: str = "http://127.0.0.1:11434",
        model: str = "qwen2.5-coder:1.5b",
        num_ctx: int = 1024,
        timeout_s: float = 3.0,
        options: dict | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.num_ctx = num_ctx
        self.timeout_s = timeout_s
        self.options = options or {"temperature": 0, "num_predict": 1}

    def _prompt(self, alert: Alert) -> str:
        return (
            "你是安全研判引擎。判断下面告警是否为真实攻击。"
            "只回答一个词：True 表示攻击，False 表示正常或误报。\n\n"
            f"{alert.text()}\n\nAnswer (True/False):"
        )

    def adjudicate(self, alert: Alert) -> Adjudication:
        payload = {
            "model": self.model,
            "prompt": self._prompt(alert),
            "stream": False,
            "raw": False,
            "options": {"temperature": 0, "num_predict": 1, "num_ctx": self.num_ctx},
        }
        request = urllib.request.Request(
            f"{self.base_url}/api/generate",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        start = time.monotonic()
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_s) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            return _degraded(self.name, str(exc)[:120], int((time.monotonic() - start) * 1000))
        latency = int((time.monotonic() - start) * 1000)
        text = str(body.get("response", ""))
        verdict = _parse_verdict(text)
        if verdict is None:
            return Adjudication(
                verdict="unknown",
                confidence="low",
                category="",
                summary="模型输出不是 True/False，需人工复核",
                backend=self.name,
                latency_ms=latency,
                degraded=True,
                note="建议：仅供人工复核",
            )
        return Adjudication(
            verdict=verdict,
            confidence="medium",
            category="",
            summary="模型研判：" + ("疑似攻击" if verdict == "attack" else "更像正常/误报"),
            backend=self.name,
            latency_ms=latency,
            note="仅供参考，需人工复核",
        )


class RknnBackend:
    """RK3588 NPU 后端：M1 到板后接入 rknn-toolkit2；当前是显式占位。"""

    name = "rknn"

    def __init__(self, model_path: str, *, timeout_s: float = 1.0) -> None:
        self.model_path = model_path
        self.timeout_s = timeout_s
        self._runner = None

    def _ensure_runner(self) -> None:
        if self._runner is not None:
            return
        try:
            from rknn.api import RKNN  # type: ignore
        except Exception as exc:  # pragma: no cover - 目标板运行时
            raise RuntimeError(f"RKNN 运行时不可用：{exc}") from exc
        # 真实初始化在到板后按 RKNN Toolkit2 API 补齐（模型已 int8/w4 量化）。
        raise RuntimeError("RKNN 推理初始化待到板实现（M1 spike）")

    def adjudicate(self, alert: Alert) -> Adjudication:
        start = time.monotonic()
        try:
            self._ensure_runner()
        except RuntimeError as exc:
            return _degraded(self.name, str(exc)[:120], int((time.monotonic() - start) * 1000))
        return _degraded(self.name, "not implemented", 0)


class GBDTBackend:
    """GBDT 低层分类后端（本机适配支线 dev-only）。

    惰性 import `bench.spike.gbdt.classifier`，避免引擎默认路径导入 sklearn。
    模型文件缺失或加载失败时显式降级 unknown——不崩溃、也不假装判过，与
    CpuBackend/RknnBackend 的「无模型可用」语义同构。

    约束：sklearn 是 spike/开发机依赖，不进 requirements.txt；L1 阶段需验证能否
    导出纯 numpy/小树推理，使边缘运行时不含 sklearn（见 docs/本机适配支线-设计参考.md）。
    """

    name = "gbdt"

    def __init__(self, model_path: str | None = None, *, threshold: float = 0.5,
                 timeout_s: float = 1.0) -> None:
        self.model_path = model_path
        self.threshold = threshold
        self.timeout_s = timeout_s
        self._impl = None
        self._load_error = ""

    def _ensure(self):
        if self._impl is not None:
            return self._impl
        if self._load_error:
            raise RuntimeError(self._load_error)
        try:
            from pathlib import Path

            if not self.model_path:
                raise RuntimeError("未配置 GBDT 模型路径（GBDT_MODEL_PATH）")
            p = Path(self.model_path)
            if not p.exists() or p.is_dir():
                raise RuntimeError(f"GBDT 模型文件不存在：{self.model_path}")
            if p.suffix == ".npz":
                # L1b：可移植格式，纯 numpy 推理，不依赖 sklearn、不依赖 bench。
                from engine.adjudicate.gbdt_runtime import PortableGBDT

                impl = PortableGBDT(p, threshold=self.threshold)
            else:
                from bench.spike.gbdt.classifier import GBDTAdjudicator

                impl = GBDTAdjudicator(threshold=self.threshold)
                impl.load(p)
                # load() 会用存档里的阈值覆盖构造参数；显式以后端配置的阈值为准，
                # 让「同一模型、不同工作点」可控（阈值扫描依赖这一点）。
                impl.threshold = self.threshold
            self._impl = impl
            return impl
        except Exception as exc:  # 缺 sklearn/文件/反序列化失败都走降级
            self._load_error = str(exc)[:160]
            raise RuntimeError(self._load_error) from exc

    def adjudicate(self, alert: Alert) -> Adjudication:
        start = time.monotonic()
        try:
            impl = self._ensure()
        except RuntimeError as exc:
            return _degraded(self.name, str(exc)[:120], int((time.monotonic() - start) * 1000))
        result = impl.adjudicate(alert)
        result.backend = self.name
        if result.latency_ms > self.timeout_s * 1000:
            result.degraded = True
            result.note = (result.note + "；超预算").strip()
        return result


class RuleFirstAdjudicator:
    """规则优先的研判器：规则命中直接出结论，未命中才交模型。

    这样既保住秒级预算（多数告警规则即判），也让模型只处理规则未覆盖的部分。
    """

    def __init__(self, detector, backend: Backend, *, timeout_ms: int = 600) -> None:
        self.detector = detector
        self.backend = backend
        self.timeout_ms = timeout_ms

    def adjudicate(self, alert: Alert) -> Adjudication:
        return self.adjudicate_detected(alert, self.detector.detect(alert))

    def adjudicate_detected(self, alert: Alert, hit) -> Adjudication:
        """复用管线已完成的检测结果，避免重复跑规则并保持批次规则快照。"""
        if hit is not None:
            verdict = "benign" if hit.category == "正常公钥登录" else "attack"
            return Adjudication(
                verdict=verdict,
                confidence="medium",
                category=hit.category,
                summary=f"规则命中：{hit.reason}",
                backend="rule",
                latency_ms=0,
                note="确定性规则命中，仅供参考，需人工复核",
            )
        result = self.backend.adjudicate(alert)
        if result.latency_ms > self.timeout_ms:
            result.degraded = True
            result.note = (result.note + "；超预算").strip()
        return result


class CpuBackend:
    """纯规则/CPU 后端：规则未命中时不调任何模型服务，直接降级 unknown 供人工复核。

    与 RknnBackend 同构（都是"无模型可用时的兜底"），但语义明确：
    - RknnBackend 是"想调模型但 NPU 运行时还没到板"，显式占位；
    - CpuBackend 是"这个部署根本不接模型服务"，检测全靠确定性规则，
      未命中就交给人工。符合「检测不交给模型」「离线优先」两条硬约束。
    """

    name = "cpu"

    def adjudicate(self, alert: Alert) -> Adjudication:
        # 纯规则模式：规则层未命中时没有模型可问，显式降级而不是假装判过。
        return Adjudication(
            verdict="unknown",
            confidence="low",
            category="",
            summary="纯规则模式（backend=cpu）：规则未命中，无模型研判",
            backend=self.name,
            latency_ms=0,
            degraded=True,
            note="未命中规则且未接模型后端；需人工复核。要自动研判请用 ollama/rknn 后端。",
        )


def build_backend(*, backend: str, model_path: str = "models", **kwargs) -> Backend:
    """按配置装配后端；rknn 未到板时降级为 unknown 而不是崩溃。"""
    if backend == "ollama":
        return OllamaBackend(
            base_url=kwargs.get("base_url", "http://127.0.0.1:11434"),
            model=kwargs.get("model", "qwen2.5-coder:1.5b"),
            num_ctx=kwargs.get("num_ctx", 1024),
            timeout_s=kwargs.get("timeout_s", 3.0),  # 已支持，之前没人传
        )
    if backend == "rknn":
        return RknnBackend(model_path, timeout_s=kwargs.get("timeout_s", 1.0))
    if backend == "cpu":
        return CpuBackend()
    if backend == "gbdt":
        return GBDTBackend(
            kwargs.get("gbdt_model_path"),
            threshold=kwargs.get("gbdt_threshold", 0.5),
            timeout_s=kwargs.get("timeout_s", 1.0),
        )
    raise ValueError(f"未知后端：{backend}")


__all__ = [
    "Adjudication",
    "Backend",
    "OllamaBackend",
    "RknnBackend",
    "GBDTBackend",
    "RuleFirstAdjudicator",
    "VERDICTS",
    "build_backend",
]
