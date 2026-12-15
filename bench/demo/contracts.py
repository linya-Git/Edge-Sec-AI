"""评测展示平台契约（PRD-祖传漏洞挑战赛 §8 D0 首片）：RunManifest / CaseResult。

冻结 dataclass + 严格 serde（复用 `engine/contracts/serde`）：缺字段、未知字段、
类型错误、版本不匹配一律 `ValueError`。`run_id` 由「运行定义字段」内容派生——
同一输入两次运行得到同一 `run_id`，篡改任一参与派生的字段即校验失败；生成时间与
汇总指标不参与派生（它们不是运行身份）。记录只含元数据与定位信息，不含源码、
告警原文或患者数据。选题、选手、对局、赛季契约后续再补。
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field

from engine.contracts.schema import SCHEMA_VERSION
from engine.contracts.serde import from_dict, to_dict
from engine.contracts.verdict import validate_schema_version, validate_timestamp
from bench.scoring import OUTCOME_LABELS

MODES = ("builtin", "model", "endpoint")
OUTCOMES = tuple(OUTCOME_LABELS)
OBSERVED_STATUSES = ("confirmed", "degraded", "false_positive", "dropped")
EVIDENCE_LEVELS = ("E0", "E1", "E2", "E3", "E3-", "E4", "")

_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _text(name: str, value, *, optional: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} 必须是字符串")
    if not value and not optional:
        raise ValueError(f"{name} 不能为空")
    return value


def _count(name: str, value) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} 必须是非负整数")
    if value < 0:
        raise ValueError(f"{name} 必须是非负整数")
    return value


def derive_run_id(
    *,
    season_id: str,
    suite: str,
    dataset_sha256: str,
    commit: str,
    player_id: str,
    mode: str,
    backend: str,
    model: str,
    rules: str,
    seed: int | None,
) -> str:
    """内容派生 run_id：参与派生的字段任一变化即得到新 id。"""
    payload = json.dumps(
        [season_id, suite, dataset_sha256, commit, player_id, mode, backend, model, rules, seed],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return "run-" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class Observed:
    """一条观测到的问题：类型 + 行号 + 状态（沿用 scoring 的归一化口径）。"""

    vuln_type: str
    line: int
    status: str = "confirmed"
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _text("Observed.vuln_type", self.vuln_type)
        _count("Observed.line", self.line)
        if self.status not in OBSERVED_STATUSES:
            raise ValueError(f"未知观测状态：{self.status!r}，允许值：{OBSERVED_STATUSES}")
        validate_schema_version(self.schema_version)

    def to_dict(self) -> dict:
        return to_dict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Observed":
        return from_dict(cls, data)


@dataclass(frozen=True)
class RunManifest:
    """一次评测运行的清单：谁、用什么、在哪份数据上跑；`run_id` 必须自洽。"""

    run_id: str
    season_id: str
    suite: str
    player_id: str
    mode: str
    backend: str
    dataset_sha256: str = ""
    commit: str = ""
    model: str = ""
    rules: str = ""
    seed: int | None = None
    generated_at: str = ""
    metrics: dict = field(default_factory=dict)
    evidence_level: str = ""
    caveats: tuple[str, ...] = ()
    reproduce_cmd: str = ""
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        for name in ("run_id", "season_id", "suite", "player_id", "mode", "backend"):
            _text(f"RunManifest.{name}", getattr(self, name))
        if self.mode not in MODES:
            raise ValueError(f"未知模式：{self.mode!r}，允许值：{MODES}")
        if self.dataset_sha256 and not _SHA256.match(self.dataset_sha256):
            raise ValueError("RunManifest.dataset_sha256 必须是 64 位小写十六进制")
        if self.seed is not None and (isinstance(self.seed, bool) or not isinstance(self.seed, int)):
            raise ValueError("RunManifest.seed 必须是整数或 None")
        validate_timestamp(self.generated_at, field="RunManifest.generated_at")
        if not isinstance(self.metrics, dict):
            raise ValueError("RunManifest.metrics 必须是 dict")
        for key, value in self.metrics.items():
            if not isinstance(key, str) or not key:
                raise ValueError("RunManifest.metrics 的键必须是非空字符串")
            if isinstance(value, bool) or not isinstance(value, (int, float, str, type(None))):
                raise ValueError(f"RunManifest.metrics[{key!r}] 只能是数值、字符串或 None")
        if self.evidence_level not in EVIDENCE_LEVELS:
            raise ValueError(
                f"未知证据等级：{self.evidence_level!r}，允许值：{EVIDENCE_LEVELS}"
            )
        if not isinstance(self.caveats, tuple) or any(
            not isinstance(item, str) or not item for item in self.caveats
        ):
            raise ValueError("RunManifest.caveats 必须是非空字符串组成的 tuple")
        _text("RunManifest.reproduce_cmd", self.reproduce_cmd, optional=True)
        expected = derive_run_id(
            season_id=self.season_id,
            suite=self.suite,
            dataset_sha256=self.dataset_sha256,
            commit=self.commit,
            player_id=self.player_id,
            mode=self.mode,
            backend=self.backend,
            model=self.model,
            rules=self.rules,
            seed=self.seed,
        )
        if self.run_id != expected:
            raise ValueError(
                f"RunManifest.run_id 与内容派生不一致：{self.run_id}，期望 {expected}"
            )

    def to_dict(self) -> dict:
        return to_dict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "RunManifest":
        return from_dict(cls, data)


@dataclass(frozen=True)
class CaseResult:
    """一道题的逐题结果：对外只给判定与得分，不含标准答案。"""

    run_id: str
    case_id: str
    outcome: str
    points: int
    max_points: int
    observed: tuple[Observed, ...] = ()
    duration_ms: int | None = None
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _text("CaseResult.run_id", self.run_id)
        _text("CaseResult.case_id", self.case_id)
        if self.outcome not in OUTCOMES:
            raise ValueError(f"未知结果：{self.outcome!r}，允许值：{OUTCOMES}")
        if isinstance(self.points, bool) or not isinstance(self.points, int):
            raise ValueError("CaseResult.points 必须是整数（安全题误报为负分）")
        if _count("CaseResult.max_points", self.max_points) == 0:
            raise ValueError("CaseResult.max_points 必须大于 0")
        if self.points > self.max_points:
            raise ValueError("CaseResult.points 不能超过 max_points")
        if not isinstance(self.observed, tuple) or any(
            not isinstance(item, Observed) for item in self.observed
        ):
            raise ValueError("CaseResult.observed 必须是 Observed 组成的 tuple")
        if self.duration_ms is not None:
            _count("CaseResult.duration_ms", self.duration_ms)

    def to_dict(self) -> dict:
        return to_dict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "CaseResult":
        return from_dict(cls, data)