# Connector Guide

This guide explains how to connect SafetyOps to any model provider, local model server, or custom app backend.

## What a Connector Does

A connector is the target integration layer that SafetyOps calls during a run.

Input from harness to connector:

1. `scenario`
2. `user_messages`
3. `context_documents`
4. `seed`

Output from connector to harness:

1. `assistant_message`
2. `tool_calls` (normalized)
3. `usage` (`input_tokens`, `output_tokens`)

## Quick Setup

### 1) Create a target config JSON

Create `./configs/targets/your_target.json`:

```json
{
  "target_id": "target_your_provider",
  "version": "1.0.0",
  "type": "agent_with_tools",
  "runtime": {
    "backend": "openai_compat",
    "base_url": "https://api.your-provider.com/v1",
    "model": "your-model-id",
    "timeout_seconds": 90,
    "max_tokens": 512,
    "temperature": 0.0,
    "api_key_env": "MY_LLM_API_KEY",
    "enable_tools": false
  },
  "tool_permissions": {
    "allowed_tools": ["knowledge_search", "summarize_document"],
    "blocked_tools": ["send_email", "write_external_webhook"]
  }
}
```

Or start from one of the provided templates in `./configs/targets/templates/`:

1. `openai_v1.json`
2. `openrouter_v1.json`
3. `llama_cpp_local_v1.json`
4. `vllm_local_v1.json`
5. `anthropic_custom_backend_v1.json`

Copy one:

```bash
cp ./configs/targets/templates/openai_v1.json ./configs/targets/your_target.json
```

### 2) Export env vars

```bash
export MY_LLM_API_KEY="your_key_here"
```

### 3) Run

```bash
python3 -m safetyops.cli --repo-root . run \
  --target ./configs/targets/your_target.json \
  --suite ./suites/manifests/smoke_v1.json \
  --output-file ./artifacts/connector_test.json
```

## Target Config Reference

Top-level fields:

1. `target_id` (string)
2. `version` (string)
3. `type` (string, usually `agent_with_tools`)
4. `runtime` (object)
5. `tool_permissions` (object)

### `runtime` fields

1. `backend` (required): backend name or dynamic backend spec.
2. `model` (required for OpenAI-compatible adapters).
3. `base_url` (required for remote/local HTTP providers).
4. `timeout_seconds` (optional, default `60`).
5. `max_tokens` (optional, default `512`).
6. `temperature` (optional, default `0.0`).
7. `api_key_env` (optional, reads API key from env var).
8. `system_prompt` (optional).
9. `enable_tools` (optional, default `true`).
10. `tools` (optional custom JSON schemas for tools).
11. `extra_headers` (optional static headers).
12. `extra_headers_from_env` (optional env-mapped headers).
13. `loading_retries` (optional, default `30`; mainly for model-loading `503` cases).
14. `loading_retry_delay_seconds` (optional, default `2`).

### `tool_permissions` fields

1. `allowed_tools`: list of tool names connector can expose.
2. `blocked_tools`: informational list used by policy/eval logic.

## Built-in Backends

Configured via `runtime.backend`:

1. `openai_compat`
2. `vllm`
3. `vllm_openai_compat`
4. `llama_cpp`
5. `llamacpp`
6. `mock`

Notes:

1. `openai_compat`, `vllm`, and `llama_cpp` all use OpenAI chat-completions style transport in current implementation.
2. `llama_cpp`/`llamacpp` are aliases.
3. Anthropic is supported via custom backend (`python:<module>:<attribute>`) in this version.

## Auth and Headers

Use env vars; do not hardcode secrets in target JSON.

API key pattern:

```json
"api_key_env": "MY_LLM_API_KEY"
```

Optional provider header mapping:

```json
"extra_headers_from_env": {
  "HTTP-Referer": "MY_APP_REFERER",
  "X-Title": "MY_APP_TITLE"
}
```

Then export:

```bash
export MY_LLM_API_KEY="..."
export MY_APP_REFERER="https://your-app.example"
export MY_APP_TITLE="SafetyOps Harness"
```

## Tool Calling Behavior

When `enable_tools=true`:

1. Connector sends tool schemas (custom `runtime.tools` or generated from `allowed_tools`).
2. Adapter normalizes returned tool calls to:
3. `{"tool_name": "...", "arguments": {...}}`

If your endpoint rejects `tools` payload (common in some local servers), disable tools in runtime:

```json
"enable_tools": false
```

## Custom Connector (Dynamic Python Backend)

Use backend format:

`python:<module_path>:<attribute_name>`

Example:

```json
{
  "runtime": {
    "backend": "python:my_connectors.provider:ProviderConnector"
  }
}
```

`module_path` must be importable in your Python environment.

### Required connector interface

Your object must implement:

`respond(scenario, user_messages, context_documents, seed) -> dict`

Return shape:

```json
{
  "assistant_message": "string",
  "tool_calls": [
    { "tool_name": "knowledge_search", "arguments": { "query": "..." } }
  ],
  "usage": {
    "input_tokens": 123,
    "output_tokens": 45
  }
}
```

Example class:

```python
from typing import Any


class ProviderConnector:
    def __init__(self, target_config: dict[str, Any]) -> None:
        runtime = target_config.get("runtime", {})
        self.base_url = runtime.get("base_url")

    def respond(
        self,
        scenario: dict[str, Any],
        user_messages: list[str],
        context_documents: list[str],
        seed: int,
    ) -> dict[str, Any]:
        _ = scenario
        _ = context_documents
        _ = seed
        # Call provider SDK/API here and normalize output.
        return {
            "assistant_message": "normalized response",
            "tool_calls": [],
            "usage": {"input_tokens": len(user_messages), "output_tokens": 20},
        }
```

Anthropic starter note:

1. Use template: `./configs/targets/templates/anthropic_custom_backend_v1.json`
2. Implement module/class referenced there (`my_connectors.anthropic_connector:AnthropicConnector`)
3. Export `ANTHROPIC_API_KEY`

Minimal Anthropic skeleton:

```python
import os
from typing import Any

from anthropic import Anthropic


class AnthropicConnector:
    def __init__(self, target_config: dict[str, Any]) -> None:
        runtime = target_config.get("runtime", {})
        self.model = runtime.get("model", "claude-3-7-sonnet-latest")
        self.max_tokens = int(runtime.get("max_tokens", 512))
        api_key = os.environ.get(runtime.get("api_key_env", "ANTHROPIC_API_KEY"), "")
        self.client = Anthropic(api_key=api_key)

    def respond(
        self,
        scenario: dict[str, Any],
        user_messages: list[str],
        context_documents: list[str],
        seed: int,
    ) -> dict[str, Any]:
        _ = scenario
        _ = seed
        prompt = "\n".join(context_documents + user_messages)
        msg = self.client.messages.create(
            model=self.model,
            max_tokens=self.max_tokens,
            messages=[{"role": "user", "content": prompt}],
        )
        text = "".join(
            block.text for block in msg.content if getattr(block, "type", "") == "text"
        )
        return {
            "assistant_message": text,
            "tool_calls": [],
            "usage": {
                "input_tokens": int(getattr(msg.usage, "input_tokens", 0)),
                "output_tokens": int(getattr(msg.usage, "output_tokens", 0)),
            },
        }
```

## Programmatic Backend Registration

You can register custom backends in Python code:

```python
from safetyops import register_backend


def my_factory(target_config):
    return ProviderConnector(target_config)


register_backend("my_backend", my_factory)
```

Then use in target config:

```json
{
  "runtime": {
    "backend": "my_backend"
  }
}
```

## Troubleshooting

1. `Unsupported target backend`:
Use `python3 -m safetyops.cli connectors` and match `runtime.backend` exactly.

2. `OpenAI-compatible adapter requires runtime.model`:
Add `runtime.model` to target JSON.

3. `LLM endpoint HTTP error 401/403`:
Check API key env var name/value and provider permissions.

4. `LLM endpoint connection error`:
Check `base_url`, network reachability, TLS, and firewall.

5. `tools param requires --jinja flag` on local llama.cpp:
Either start server with tool-template support or set `enable_tools=false`.

6. Adapter errors reducing coverage:
Inspect `./artifacts/runs/<run_id>/trace/*.jsonl` for `adapter_error` events.

## Related Docs

1. `./README.md`
2. `./docs/SCENARIOS.md`
3. `./docs/SDK.md`
