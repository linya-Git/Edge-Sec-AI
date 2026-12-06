"""研判后端注册表：把"选哪个后端"从一串 if-else 变成可注册的插件。

借鉴 FlagOS/vllm-plugin-FL 的"多后端插件化"思路：新增一个后端只要 `@register_backend`
注册一个工厂，不必改 `build_backend` 的分支。工厂签名统一为
`factory(model_path=..., **kwargs) -> Backend`。

注意：注册表只管"装配"，不改任何后端行为；未知后端仍抛 ValueError（与旧行为一致）。
"""
from __future__ import annotations

from typing import Callable

from engine.adjudicate.adjudicator import Backend

_FACTORIES: dict[str, Callable[..., Backend]] = {}


def register_backend(name: str) -> Callable[[Callable[..., Backend]], Callable[..., Backend]]:
    def deco(fn: Callable[..., Backend]) -> Callable[..., Backend]:
        if name in _FACTORIES:
            raise ValueError(f"后端已注册：{name}")
        _FACTORIES[name] = fn
        return fn
    return deco


def build_backend(*, backend: str, model_path: str = "models", **kwargs) -> Backend:
    if backend not in _FACTORIES:
        raise ValueError(f"未知后端：{backend}")
    return _FACTORIES[backend](model_path=model_path, **kwargs)


def list_backends() -> tuple[str, ...]:
    return tuple(sorted(_FACTORIES))


# ---- 内置后端注册（懒 import 具体类，避免循环依赖/无谓加载）----

@register_backend("ollama")
def _make_ollama(*, model_path: str = "models", **kwargs) -> Backend:
    from engine.adjudicate.adjudicator import OllamaBackend

    return OllamaBackend(
        base_url=kwargs.get("base_url", "http://127.0.0.1:11434"),
        model=kwargs.get("model", "qwen2.5-coder:1.5b"),
        num_ctx=kwargs.get("num_ctx", 1024),
        timeout_s=kwargs.get("timeout_s", 3.0),
    )


@register_backend("rknn")
def _make_rknn(*, model_path: str = "models", **kwargs) -> Backend:
    from engine.adjudicate.adjudicator import RknnBackend

    return RknnBackend(model_path, timeout_s=kwargs.get("timeout_s", 1.0))


@register_backend("cpu")
def _make_cpu(*, model_path: str = "models", **kwargs) -> Backend:
    from engine.adjudicate.adjudicator import CpuBackend

    return CpuBackend()


@register_backend("gbdt")
def _make_gbdt(*, model_path: str = "models", **kwargs) -> Backend:
    from engine.adjudicate.adjudicator import GBDTBackend

    return GBDTBackend(
        kwargs.get("gbdt_model_path"),
        threshold=kwargs.get("gbdt_threshold", 0.5),
        timeout_s=kwargs.get("timeout_s", 1.0),
    )


__all__ = ["build_backend", "list_backends", "register_backend"]
