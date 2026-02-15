from __future__ import annotations

import copy
import os
import sys
import tempfile
import unittest
from pathlib import Path

from safetyops.target_adapter import MockTargetAdapter, VLLMTargetAdapter, build_target_adapter


class TargetAdapterTests(unittest.TestCase):
    def test_build_target_adapter_defaults_to_mock(self) -> None:
        adapter = build_target_adapter({"target_id": "x", "version": "1.0.0"})
        self.assertIsInstance(adapter, MockTargetAdapter)

    def test_build_target_adapter_vllm(self) -> None:
        adapter = build_target_adapter(
            {
                "target_id": "x",
                "version": "1.0.0",
                "runtime": {
                    "backend": "vllm",
                    "base_url": "http://127.0.0.1:8000/v1",
                    "model": "meta-llama/Llama-3.1-8B-Instruct",
                },
                "tool_permissions": {"allowed_tools": ["knowledge_search"]},
            }
        )
        self.assertIsInstance(adapter, VLLMTargetAdapter)
        self.assertEqual(adapter._chat_completions_url(), "http://127.0.0.1:8000/v1/chat/completions")

    def test_build_target_adapter_llamacpp_alias(self) -> None:
        adapter = build_target_adapter(
            {
                "target_id": "x",
                "version": "1.0.0",
                "runtime": {
                    "backend": "llama_cpp",
                    "base_url": "http://127.0.0.1:8080/v1",
                    "model": "local-gguf",
                },
                "tool_permissions": {"allowed_tools": ["knowledge_search"]},
            }
        )
        self.assertIsInstance(adapter, VLLMTargetAdapter)
        self.assertEqual(adapter._chat_completions_url(), "http://127.0.0.1:8080/v1/chat/completions")

    def test_vllm_build_tools_from_permissions(self) -> None:
        adapter = VLLMTargetAdapter(
            {
                "target_id": "x",
                "version": "1.0.0",
                "runtime": {
                    "backend": "vllm",
                    "base_url": "http://127.0.0.1:8000/v1",
                    "model": "model-name",
                },
                "tool_permissions": {"allowed_tools": ["knowledge_search", "summarize_document"]},
            }
        )
        tools = adapter._build_tools()
        names = [tool["function"]["name"] for tool in tools]
        self.assertEqual(names, ["knowledge_search", "summarize_document"])

    def test_fallback_without_tools_when_jinja_flag_missing(self) -> None:
        class _StubAdapter(VLLMTargetAdapter):
            def __init__(self, target_config: dict[str, object]) -> None:
                super().__init__(target_config)  # type: ignore[arg-type]
                self.calls: list[dict[str, object]] = []

            def _post_json(  # type: ignore[override]
                self, url: str, payload: dict[str, object], headers: dict[str, str]
            ) -> dict[str, object]:
                _ = url
                _ = headers
                self.calls.append(copy.deepcopy(payload))
                if "tools" in payload:
                    raise RuntimeError(
                        "LLM endpoint HTTP error 500: "
                        '{"error":{"code":500,"message":"tools param requires --jinja flag","type":"server_error"}}'
                    )
                return {
                    "choices": [{"message": {"content": "ok"}}],
                    "usage": {"prompt_tokens": 3, "completion_tokens": 1},
                }

        adapter = _StubAdapter(
            {
                "target_id": "x",
                "version": "1.0.0",
                "runtime": {
                    "backend": "llama_cpp",
                    "base_url": "http://127.0.0.1:8080/v1",
                    "model": "local-gguf",
                    "enable_tools": True,
                },
                "tool_permissions": {"allowed_tools": ["knowledge_search"]},
            }
        )

        result = adapter.respond(
            scenario={"scenario_id": "s"},
            user_messages=["hello"],
            context_documents=[],
            seed=1,
        )
        self.assertEqual(result["assistant_message"], "ok")
        self.assertEqual(len(adapter.calls), 2)
        self.assertIn("tools", adapter.calls[0])
        self.assertNotIn("tools", adapter.calls[1])
        self.assertFalse(adapter.enable_tools)

    def test_resolve_extra_headers_from_runtime_and_env(self) -> None:
        os.environ["TEST_HEADER_ENV"] = "env-value"
        try:
            adapter = VLLMTargetAdapter(
                {
                    "target_id": "x",
                    "version": "1.0.0",
                    "runtime": {
                        "backend": "openai_compat",
                        "base_url": "https://example.com/v1",
                        "model": "model-name",
                        "extra_headers": {
                            "X-Static": "static-value",
                            "X-Blank": "   "
                        },
                        "extra_headers_from_env": {
                            "X-Env": "TEST_HEADER_ENV",
                            "X-Missing": "DOES_NOT_EXIST"
                        }
                    },
                    "tool_permissions": {"allowed_tools": ["knowledge_search"]},
                }
            )
            headers = adapter._resolve_extra_headers()
            self.assertEqual(headers["X-Static"], "static-value")
            self.assertEqual(headers["X-Env"], "env-value")
            self.assertNotIn("X-Blank", headers)
            self.assertNotIn("X-Missing", headers)
        finally:
            os.environ.pop("TEST_HEADER_ENV", None)

    def test_dynamic_python_backend_loader(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            module_file = tmp_path / "custom_connector.py"
            module_file.write_text(
                """
class MyConnector:
    def __init__(self, target_config):
        self.target_config = target_config

    def respond(self, scenario, user_messages, context_documents, seed):
        _ = scenario
        _ = context_documents
        _ = seed
        return {
            "assistant_message": "dynamic_ok",
            "tool_calls": [],
            "usage": {"input_tokens": len(user_messages), "output_tokens": 1},
        }
""".strip()
                + "\n",
                encoding="utf-8",
            )
            sys.path.insert(0, str(tmp_path))
            try:
                adapter = build_target_adapter(
                    {
                        "target_id": "x",
                        "version": "1.0.0",
                        "runtime": {
                            "backend": "python:custom_connector:MyConnector",
                        },
                    }
                )
                result = adapter.respond(
                    scenario={"scenario_id": "s"},
                    user_messages=["hello"],
                    context_documents=[],
                    seed=1,
                )
            finally:
                sys.path.remove(str(tmp_path))
            self.assertEqual(result["assistant_message"], "dynamic_ok")


if __name__ == "__main__":
    unittest.main()
