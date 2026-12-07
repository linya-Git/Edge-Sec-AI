"""Ollama /api/chat 适配器（阶段 B）：只负责对话与工具调用，不做任何决策。

与既有 spike 的请求口径一致：非流式、`think:false`、temperature=0、固定
`num_ctx/num_predict`。HTTP 5xx 重试一次；个别版本不接受 `think` 字段时去掉重试。
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Optional

DEFAULT_BASE_URL = "http://127.0.0.1:11434"


def _post(url: str, payload: dict, timeout: float) -> dict:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8", "replace")
    try:
        value = json.loads(body)
    except json.JSONDecodeError as exc:
        raise ValueError("Ollama 返回不是 JSON") from exc
    if not isinstance(value, dict) or "message" not in value:
        raise ValueError("Ollama 返回缺 message")
    return value


@dataclass(frozen=True)
class OllamaChat:
    model: str
    base_url: str = DEFAULT_BASE_URL
    timeout_s: float = 120.0
    num_ctx: int = 4096
    num_predict: int = 256
    keep_alive: str = "10m"

    @property
    def name(self) -> str:
        return f"ollama:{self.model}"

    def chat(self, messages: list[dict],
             tools: Optional[list] = None) -> dict:
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "think": False,
            "keep_alive": self.keep_alive,
            "options": {
                "temperature": 0,
                "num_predict": self.num_predict,
                "num_ctx": self.num_ctx,
            },
        }
        if tools:
            payload["tools"] = tools
        return self._post_with_retry(payload)

    def _post_with_retry(self, payload: dict) -> dict:
        url = self.base_url.rstrip("/") + "/api/chat"
        for attempt in range(2):
            try:
                return _post(url, payload, self.timeout_s)
            except urllib.error.HTTPError as exc:
                body = exc.read().decode("utf-8", "replace")
                if attempt == 0 and "think" in body and "think" in payload:
                    payload.pop("think", None)
                    continue
                if attempt == 0 and exc.code >= 500:
                    time.sleep(0.5)
                    continue
                raise RuntimeError(
                    f"Ollama HTTP {exc.code}: {body[:200]}"
                ) from exc
        raise RuntimeError("Ollama 重试后仍失败")