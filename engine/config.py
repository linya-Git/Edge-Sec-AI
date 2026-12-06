"""引擎配置：开发机（x86+GPU+Ollama）与边缘板（RK3588 NPU）双 profile。

秒级预算按阶段拆（采集/检测/研判/呈现），研判后端由 profile 决定：
dev 用 Ollama HTTP，edge 用 RKNN 本地推理。真执行不在引擎内，
处置计划只生成命令文本（干跑）。
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


class ConfigError(ValueError):
    """配置不合法。"""


PROFILES = ("dev", "edge", "prod")
# gbdt 是「本机适配支线」引入的 dev-only 可选后端：默认 profile 不选它，
# 只有显式 MODEL_BACKEND=gbdt 才启用；模型缺失时后端自身降级 unknown。
BACKENDS = ("cpu", "ollama", "rknn", "gbdt")
PROFILE_BACKEND = {"dev": "ollama", "edge": "rknn", "prod": "rknn"}

# 秒级端到端预算（毫秒）；超出的阶段要在日志里标出来，不悄悄吞掉。
BUDGET_MS = {
    "ingest": 100,
    "detect": 50,
    "adjudicate": 600,
    "present": 50,
}
END_TO_END_MS = sum(BUDGET_MS.values())
assert END_TO_END_MS <= 1000, "秒级预算被突破，需先调整阶段预算"


@dataclass(frozen=True)
class Config:
    profile: str = "dev"
    backend: str = "cpu"
    model_path: Path = field(default_factory=lambda: Path("models"))
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5-coder:1.5b"
    adjudicate_timeout_ms: int = BUDGET_MS["adjudicate"]
    max_context: int = 1024
    batch_lines: int = 20
    batch_seconds: float = 3.0
    dedupe_seconds: float = 0.0
    protected_nets: tuple[str, ...] = ()
    dry_run: bool = True
    # 本机适配支线：gbdt 后端（dev-only）用的模型文件与判定阈值；默认不启用。
    gbdt_model_path: Path | None = None
    gbdt_threshold: float = 0.5

    @property
    def uses_local_model(self) -> bool:
        return self.backend in ("rknn", "cpu", "gbdt")


def _as_int(name: str, raw: str, default: int) -> int:
    if raw is None or not str(raw).strip():
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} 必须是整数：{raw}") from exc


def _as_float(name: str, raw: str, default: float) -> float:
    if raw is None or not str(raw).strip():
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} 必须是数字：{raw}") from exc


def parse_protected(spec: str) -> tuple[str, ...]:
    """解析受保护网段（逗号/空格分隔 CIDR）；非法项在这里不校验，由消费方负责。"""
    return tuple(token for token in (spec or "").replace(",", " ").split() if token)


def load(env: dict[str, str] | None = None) -> Config:
    """装配配置：读 os.environ，再用 env 里的显式覆盖（如 CLI 参数）叠加。"""
    source = dict(os.environ)
    if env:
        source.update({key: str(value) for key, value in env.items()})

    profile = (source.get("EDGE_PROFILE") or "dev").strip().lower()
    if profile not in PROFILES:
        raise ConfigError(f"EDGE_PROFILE 必须是 {'/'.join(PROFILES)}：{profile}")

    backend = (source.get("MODEL_BACKEND") or PROFILE_BACKEND[profile]).strip().lower()
    if backend not in BACKENDS:
        raise ConfigError(f"MODEL_BACKEND 必须是 {'/'.join(BACKENDS)}：{backend}")

    return Config(
        profile=profile,
        backend=backend,
        model_path=Path(source.get("MODEL_PATH") or "models"),
        ollama_base_url=source.get("OLLAMA_BASE_URL", "http://127.0.0.1:11434"),
        ollama_model=source.get("OLLAMA_MODEL", "qwen2.5-coder:1.5b"),
        adjudicate_timeout_ms=_as_int(
            "ADJUDICATE_TIMEOUT_MS",
            source.get("ADJUDICATE_TIMEOUT_MS"),
            BUDGET_MS["adjudicate"],
        ),
        max_context=_as_int("MODEL_MAX_CONTEXT", source.get("MODEL_MAX_CONTEXT"), 1024),
        batch_lines=_as_int("BATCH_LINES", source.get("BATCH_LINES"), 20),
        batch_seconds=_as_float("BATCH_SECONDS", source.get("BATCH_SECONDS"), 3.0),
        dedupe_seconds=_as_float("DEDUPE_SECONDS", source.get("DEDUPE_SECONDS"), 0.0),
        protected_nets=parse_protected(source.get("SECAI_PROTECTED_NETS", "")),
        dry_run=(source.get("SECAI_DRY_RUN", "1").strip() != "0"),
        gbdt_model_path=(
            Path(source["GBDT_MODEL_PATH"]) if source.get("GBDT_MODEL_PATH") else None
        ),
        gbdt_threshold=_as_float("GBDT_THRESHOLD", source.get("GBDT_THRESHOLD"), 0.5),
    )


def stage_budgets() -> dict[str, int]:
    """返回各阶段预算（毫秒），供延迟统计与熔断使用。"""
    return dict(BUDGET_MS)


def in_budget(stage: str, elapsed_ms: float) -> bool:
    """检查某阶段是否在预算内；未知阶段抛错，避免静默放行。"""
    if stage not in BUDGET_MS:
        raise ConfigError(f"未知阶段：{stage}")
    return elapsed_ms <= BUDGET_MS[stage]


__all__ = [
    "BACKENDS",
    "BUDGET_MS",
    "END_TO_END_MS",
    "PROFILE_BACKEND",
    "PROFILES",
    "Config",
    "ConfigError",
    "in_budget",
    "load",
    "parse_protected",
    "stage_budgets",
]
