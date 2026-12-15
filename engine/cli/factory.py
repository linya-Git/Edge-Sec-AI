"""管线装配与输入读取（从 engine/main.py 抽出，行为不变）。"""
from __future__ import annotations

import sys
from engine.adjudicate.adjudicator import RuleFirstAdjudicator, build_backend
from engine.detect.detector import Detector
from engine.pipeline import Pipeline
from pathlib import Path


def _load_input(arg: str | None) -> str:
    if arg is None or arg == "-":
        return sys.stdin.read()
    path = Path(arg)
    if not path.is_file():
        print(f"错误：文件不存在：{path}", file=sys.stderr)
        raise _InputError(str(path))
    return path.read_text(encoding="utf-8", errors="replace")


class _InputError(Exception):
    """输入文件不可用；由 run() 统一转成 EXIT_USAGE。"""


def _build_pipeline(config, rules_dir):
    """按配置装配管线；单批与 follow 共用。"""
    detector = Detector.from_dir(Path(rules_dir)) if rules_dir else Detector()
    backend = build_backend(
        backend=config.backend,
        base_url=config.ollama_base_url,
        model=config.ollama_model,
        num_ctx=config.max_context,
        model_path=str(config.model_path),
        timeout_s=config.adjudicate_timeout_ms / 1000,  # 把预算真正传给后端
        gbdt_model_path=str(config.gbdt_model_path) if config.gbdt_model_path else None,
        gbdt_threshold=config.gbdt_threshold,
    )
    adjudicator = RuleFirstAdjudicator(
        detector=detector,
        backend=backend,
        timeout_ms=config.adjudicate_timeout_ms,
    )
    return Pipeline(detector=detector, adjudicator=adjudicator, config=config)
