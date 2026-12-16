"""Provider 注册表：装配期校验能力声明与唯一性，关闭时逆序释放。"""
from __future__ import annotations

from engine.providers.base import Capability, Provider, ProviderError


class ProviderRegistry:
    def __init__(self) -> None:
        self._providers: dict[str, Provider] = {}

    def register(self, provider: Provider) -> None:
        name = (provider.name or "").strip()
        if not name:
            raise ProviderError("provider 缺少 name")
        if name in self._providers:
            raise ProviderError(f"provider 重复注册：{name}")
        capabilities = provider.capabilities()
        if not capabilities:
            raise ProviderError(f"provider 未声明任何能力：{name}")
        seen: set[str] = set()
        for capability in capabilities:
            if capability.id in seen:
                raise ProviderError(f"provider {name} 能力重复：{capability.id}")
            seen.add(capability.id)
        self._providers[name] = provider

    def get(self, name: str) -> Provider:
        provider = self._providers.get(name)
        if provider is None:
            raise ProviderError(f"未知 provider：{name}")
        return provider

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._providers))

    def list(self) -> tuple[Provider, ...]:
        return tuple(self._providers[name] for name in sorted(self._providers))

    def capabilities(self) -> tuple[tuple[str, Capability], ...]:
        pairs: list[tuple[str, Capability]] = []
        for name in sorted(self._providers):
            for capability in self._providers[name].capabilities():
                pairs.append((name, capability))
        return tuple(pairs)

    def close(self) -> None:
        failures: list[str] = []
        for name in reversed(tuple(self._providers)):
            try:
                self._providers[name].close()
            except Exception as exc:  # 单个 provider 清理失败不能吞掉其余清理
                failures.append(f"{name}: {exc}")
        if failures:
            raise ProviderError("关闭 provider 失败：" + "; ".join(failures))


__all__ = ["ProviderRegistry"]