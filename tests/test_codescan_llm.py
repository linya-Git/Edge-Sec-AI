"""Ollama 单测：模型标签精确匹配、判定解码、上下文窗口配置。"""
from __future__ import annotations

import os
import unittest
from unittest import mock

import requests

from codescan.llm import DEFAULT_NUM_CTX, MAX_NUM_CTX, MIN_NUM_CTX, OllamaClient


class FakeResponse:
    def __init__(self, names=None, payload=None):
        self._names = names or []
        self._payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        if self._payload is not None:
            return self._payload
        return {"models": [{"name": name} for name in self._names]}


class FakeGenerateResponse:
    def __init__(self, text, status_code=200):
        self.status_code = status_code
        self._text = text

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")

    def json(self):
        return {"response": self._text}


class FakeStreamResponse:
    """explain_stream 用：支持 with 与逐行迭代。"""

    status_code = 200

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def iter_lines(self, decode_unicode=True):
        yield '{"response": "修复建议"}'


class HealthTest(unittest.TestCase):
    def health(self, model, names=None, payload=None):
        client = OllamaClient(model=model)
        with mock.patch(
            "codescan.llm.requests.get",
            return_value=FakeResponse(names, payload),
        ):
            return client.health()

    def test_exact_tag_is_ready(self):
        ok, message = self.health("qwen2.5-coder:1.5b", ["qwen2.5-coder:1.5b"])
        self.assertTrue(ok)
        self.assertIn("1.5b", message)

    def test_other_tag_is_not_ready(self):
        ok, message = self.health("qwen2.5-coder:1.5b", ["qwen2.5-coder:0.5b"])
        self.assertFalse(ok)
        self.assertIn("未拉取", message)

    def test_latest_suffix_matches_untagged_model(self):
        ok, _ = self.health("qwen2.5-coder", ["qwen2.5-coder:latest"])
        self.assertTrue(ok)

    def test_model_name_is_case_insensitive(self):
        ok, _ = self.health("QWEN2.5-CODER:1.5B", ["qwen2.5-coder:1.5b"])
        self.assertTrue(ok)

    def test_malformed_payload_is_reported(self):
        ok, message = self.health("qwen2.5-coder:1.5b", payload=[])
        self.assertFalse(ok)
        self.assertIn("格式异常", message)

    def test_null_or_missing_names_do_not_crash(self):
        ok, message = self.health("qwen2.5-coder:1.5b", names=[None])
        self.assertFalse(ok)
        self.assertIn("未拉取", message)

        ok, message = self.health("qwen2.5-coder:1.5b", names=[])
        self.assertFalse(ok)
        self.assertIn("现有：无", message)

    def test_unreachable(self):
        client = OllamaClient(model="qwen2.5-coder:1.5b")
        with mock.patch(
            "codescan.llm.requests.get", side_effect=requests.ConnectionError("no")
        ):
            ok, message = client.health()
        self.assertFalse(ok)
        self.assertIn("不可达", message)


class JudgeTest(unittest.TestCase):
    def judge(self, responses):
        client = OllamaClient(model="qwen2.5-coder:1.5b", judge_timeout=3)
        with mock.patch(
            "codescan.llm.requests.post", side_effect=responses
        ) as post:
            result = client.judge("SQL注入", "cursor.execute(query)")
        return result, post

    def test_judge_uses_single_token_when_answer_is_complete(self):
        result, post = self.judge([FakeGenerateResponse("True")])

        self.assertTrue(result.verdict)
        self.assertFalse(result.degraded)
        self.assertEqual(post.call_count, 1)
        self.assertEqual(post.call_args.kwargs["json"]["options"]["num_predict"], 1)
        self.assertEqual(post.call_args.kwargs["json"]["options"]["temperature"], 0.0)

    def test_judge_tells_model_identifiers_are_injection_surface(self):
        _, post = self.judge([FakeGenerateResponse("True")])
        system = post.call_args.kwargs["json"]["system"]
        self.assertIn("表名、列名", system)
        self.assertIn("占位符不能抵消", system)

    def test_judge_sql_hint_is_not_sent_for_other_types(self):
        client = OllamaClient(model="qwen2.5-coder:1.5b", judge_timeout=3)
        with mock.patch(
            "codescan.llm.requests.post", return_value=FakeGenerateResponse("True")
        ) as post:
            client.judge("命令注入", "os.system(cmd)")
        system = post.call_args.kwargs["json"]["system"]
        self.assertNotIn("占位符不能抵消", system)

    def test_judge_retries_with_three_tokens_on_partial_answer(self):
        result, post = self.judge(
            [FakeGenerateResponse("T"), FakeGenerateResponse("True")]
        )

        self.assertTrue(result.verdict)
        self.assertFalse(result.degraded)
        self.assertEqual(post.call_count, 2)
        self.assertEqual(post.call_args_list[0].kwargs["json"]["options"]["num_predict"], 1)
        self.assertEqual(post.call_args_list[1].kwargs["json"]["options"]["num_predict"], 3)

    def test_judge_reports_unparseable_after_retry(self):
        result, post = self.judge(
            [FakeGenerateResponse("T"), FakeGenerateResponse("I cannot")]
        )

        self.assertIsNone(result.verdict)
        self.assertFalse(result.degraded)
        self.assertEqual(post.call_count, 2)
        self.assertIn("无法解析", result.note)

    def test_judge_does_not_retry_on_http_error(self):
        result, post = self.judge([FakeGenerateResponse("", status_code=500)])

        self.assertIsNone(result.verdict)
        self.assertTrue(result.degraded)
        self.assertEqual(post.call_count, 1)


class TriageTest(unittest.TestCase):
    def triage(self, responses, text="failed password for root from 10.0.0.5"):
        client = OllamaClient(model="qwen2.5-coder:1.5b")
        with mock.patch("codescan.llm.requests.post", side_effect=responses) as post:
            result = client.triage(text)
        return result, post, client

    def test_parses_structured_verdict(self):
        result, post, _ = self.triage(
            [
                FakeGenerateResponse(
                    '{"verdict":"true_positive","severity":"high",'
                    '"category":"暴力破解","summary":"多次失败登录",'
                    '"actions":["核对源 IP","确认账号锁定"]}'
                )
            ]
        )

        self.assertEqual(result.verdict, "true_positive")
        self.assertEqual(result.severity, "high")
        self.assertEqual(result.category, "暴力破解")
        self.assertEqual(result.actions, ["核对源 IP", "确认账号锁定"])
        self.assertFalse(result.degraded)
        self.assertEqual(post.call_args.kwargs["json"]["options"]["num_predict"], 240)
        self.assertEqual(post.call_args.kwargs["json"]["options"]["temperature"], 0.0)

    def test_masks_credentials_before_prompt(self):
        _, post, _ = self.triage(
            [FakeGenerateResponse('{"verdict":"needs_review"}')],
            text="password=hunter2 Authorization: Bearer eyJhbGciOi.abc.def",
        )
        prompt = post.call_args.kwargs["json"]["prompt"]
        self.assertNotIn("hunter2", prompt)
        self.assertNotIn("eyJhbGciOi", prompt)
        self.assertIn("***", prompt)

    def test_unparseable_output_needs_review(self):
        result, _, _ = self.triage([FakeGenerateResponse("looks like an attack")])
        self.assertEqual(result.verdict, "needs_review")
        self.assertFalse(result.degraded)
        self.assertIn("无法解析", result.note)

    def test_http_error_degrades(self):
        result, post, _ = self.triage([FakeGenerateResponse("", status_code=500)])
        self.assertEqual(result.verdict, "unknown")
        self.assertTrue(result.degraded)
        self.assertEqual(post.call_count, 1)

    def test_open_breaker_skips_request(self):
        client = OllamaClient(model="qwen2.5-coder:1.5b")
        for _ in range(3):
            client.breaker.record_failure()
        with mock.patch("codescan.llm.requests.post") as post:
            result = client.triage("anything")
        self.assertEqual(result.verdict, "unknown")
        self.assertTrue(result.degraded)
        post.assert_not_called()


class NumCtxTest(unittest.TestCase):
    """上下文窗口必须可配置，且所有请求用同一个值（否则 Ollama 会重载模型）。"""

    def client(self, value):
        env = {} if value is None else {"OLLAMA_NUM_CTX": value}
        with mock.patch.dict(os.environ, env, clear=False):
            if value is None:
                os.environ.pop("OLLAMA_NUM_CTX", None)
            return OllamaClient(model="qwen2.5-coder:1.5b")

    def test_default_is_measured_safe_value(self):
        self.assertEqual(self.client(None).num_ctx, DEFAULT_NUM_CTX)
        self.assertEqual(DEFAULT_NUM_CTX, 1024)

    def test_env_override(self):
        self.assertEqual(self.client("2048").num_ctx, 2048)

    def test_invalid_value_falls_back(self):
        self.assertEqual(self.client("abc").num_ctx, DEFAULT_NUM_CTX)

    def test_out_of_range_is_clamped(self):
        for raw in ("0", "-1", "256", "512"):
            with self.subTest(raw=raw):
                self.assertEqual(self.client(raw).num_ctx, MIN_NUM_CTX)
        self.assertEqual(self.client("999999").num_ctx, MAX_NUM_CTX)
        self.assertEqual(self.client(str(MAX_NUM_CTX)).num_ctx, MAX_NUM_CTX)
        self.assertEqual(self.client(str(MAX_NUM_CTX + 1)).num_ctx, MAX_NUM_CTX)

    def test_blank_value_uses_default(self):
        self.assertEqual(self.client(" ").num_ctx, DEFAULT_NUM_CTX)

    def test_all_request_paths_use_the_same_value(self):
        client = self.client("2048")
        with mock.patch(
            "codescan.llm.requests.post", return_value=FakeGenerateResponse("True")
        ) as post:
            client.warmup()
            client.judge("SQL注入", "cursor.execute(query)")
        for call in post.call_args_list:
            self.assertEqual(call.kwargs["json"]["options"]["num_ctx"], 2048)

    def test_classify_uses_configured_value(self):
        client = self.client("2048")
        with mock.patch(
            "codescan.llm.requests.post",
            return_value=FakeGenerateResponse('{"vulnerable": false}'),
        ) as post:
            client.classify("x = 1")
        self.assertEqual(post.call_args.kwargs["json"]["options"]["num_ctx"], 2048)
        self.assertEqual(post.call_args.kwargs["json"]["options"]["temperature"], 0.0)

    def test_explain_stream_uses_configured_value(self):
        client = self.client("2048")
        with mock.patch(
            "codescan.llm.requests.post", return_value=FakeStreamResponse()
        ) as post:
            list(client.explain_stream("SQL注入", "cursor.execute(query)"))
        self.assertEqual(post.call_args.kwargs["json"]["options"]["num_ctx"], 2048)


if __name__ == "__main__":
    unittest.main()
