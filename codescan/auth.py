"""可选的内网单令牌鉴权。

服务端**只保存令牌的 SHA-256**（`SECAI_AUTH_TOKEN_SHA256`），不保存明文；
审计里只出现哈希的前 12 位作为用户指纹。浏览器端由使用者输入令牌，
只放在 `sessionStorage`，关闭标签页即清空。

默认未配置时不启用鉴权（本机原型只监听回环）。对外服务必须配置令牌，
并建议在反向代理再加一层院内统一身份。
"""
from __future__ import annotations

import hashlib
import os
import secrets
import threading
import time
from typing import Callable

TOKEN_ENV = "SECAI_AUTH_TOKEN_SHA256"
TOKEN_HEADER = "X-SecAI-Token"
MIN_TOKEN_LENGTH = 16
MAX_TOKEN_LENGTH = 512
_DIGEST_LENGTH = 64


class AuthConfigError(RuntimeError):
    """令牌校验值格式不合法；服务应拒绝启动，而不是静默降级。"""


def digest_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def load_digest(environ: dict | None = None) -> str | None:
    raw = (environ if environ is not None else os.environ).get(TOKEN_ENV, "")
    raw = str(raw or "").strip().lower()
    if not raw:
        return None
    if len(raw) != _DIGEST_LENGTH or any(ch not in "0123456789abcdef" for ch in raw):
        raise AuthConfigError(
            f"{TOKEN_ENV} 必须是 SHA-256 的 64 位十六进制值（见 docs/部署.md）"
        )
    return raw


class AuthGuard:
    def __init__(self, digest: str | None = None) -> None:
        self._digest = digest

    @property
    def required(self) -> bool:
        return self._digest is not None

    def verify(self, token: str | None) -> bool:
        if self._digest is None:
            return True
        token = token or ""
        # 过短/过长的令牌直接拒绝：短的是低熵输入，长的没必要做哈希。
        if not MIN_TOKEN_LENGTH <= len(token) <= MAX_TOKEN_LENGTH:
            return False
        return secrets.compare_digest(digest_token(token), self._digest)

    def principal(self, token: str | None) -> str:
        """审计用的用户标识：令牌指纹，不含明文。"""
        if self._digest is None:
            return "local"
        if not self.verify(token):
            return "anonymous"
        return "tok-" + digest_token(token or "")[:12]


class FailureThrottle:
    """按来源 IP 限制令牌猜测；窗口外的失败记录自动过期。"""

    def __init__(
        self,
        limit: int = 10,
        window_seconds: float = 300.0,
        max_keys: int = 4096,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.limit = max(1, int(limit))
        self.window = max(1.0, float(window_seconds))
        self.max_keys = max(16, int(max_keys))
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._hits: dict[str, list[float]] = {}

    def _prune(self, key: str, now: float) -> list[float]:
        recent = [stamp for stamp in self._hits.get(key, []) if now - stamp < self.window]
        if recent:
            self._hits[key] = recent
        else:
            self._hits.pop(key, None)
        return recent

    @property
    def tracked(self) -> int:
        with self._lock:
            return len(self._hits)

    def blocked(self, key: str) -> bool:
        now = self._clock()
        with self._lock:
            return len(self._prune(key, now)) >= self.limit

    def fail(self, key: str) -> None:
        now = self._clock()
        with self._lock:
            recent = self._prune(key, now)
            recent.append(now)
            self._hits[key] = recent
            if len(self._hits) > self.max_keys:
                # 先丢掉窗口外的来源；仍然超限时按最近一次失败时间保留最新的。
                self._hits = {
                    name: stamps
                    for name, stamps in self._hits.items()
                    if any(now - stamp < self.window for stamp in stamps)
                }
            if len(self._hits) > self.max_keys:
                ordered = sorted(self._hits.items(), key=lambda item: item[1][-1])
                self._hits = dict(ordered[-self.max_keys :])

    def reset(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)
