"""Loopback-only asynchronous Ollama adapter for the existing grounded chat contract.

The sync bridge is called from the existing FastAPI worker-thread chat route.
Async callers use agenerate directly. No model pull, tools or cloud fallback exists.
"""

import asyncio
import json
import re
from urllib.parse import urlsplit

import httpx2 as httpx

from app.assistant.errors import AssistantError
from app.assistant.prompts import SYSTEM_PROMPT
from app.assistant.providers import ProviderResult
from app.core.config import Settings
from app.schemas.assistant import GeneratedAnswer, ProviderStatus


def local_endpoint(settings: Settings) -> str:
    """Never resolve arbitrary DNS, honor proxy env, or accept credentials/paths."""
    try:
        raw = settings.ollama_base_url
        parsed = urlsplit(raw)
        if (
            raw != raw.strip()
            or any(ord(char) < 33 for char in raw)
            or parsed.scheme != "http"
            or parsed.hostname not in ("127.0.0.1", "localhost", "::1")
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
            or "?" in raw
            or "#" in raw
            or "%" in raw
            or "\\" in raw
        ):
            raise ValueError()
        port = parsed.port if parsed.port is not None else 11434
        if not 1 <= port <= 65535:
            raise ValueError()
        model = settings.ollama_model
        if (
            not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_./:-]{0,99}", model)
            or "cloud" in model.lower()
            or ".." in model
        ):
            raise ValueError()
        # Pin localhost to an address literal rather than a DNS lookup.
        host = "[::1]" if parsed.hostname == "::1" else "127.0.0.1"
        return f"http://{host}:{port}"
    except (ValueError, TypeError, AttributeError):
        raise AssistantError(
            "provider_misconfigured",
            "Ollama requires an HTTP loopback origin and a valid local model name. Check server-side configuration.",
        ) from None


class OllamaProvider:
    def __init__(self, settings: Settings, client_factory=None):
        self.settings = settings
        self.client_factory = client_factory or httpx.AsyncClient

    def close(self):
        # Each async operation owns and closes its client in its own event loop.
        pass

    def generate(self, user_prompt: str) -> ProviderResult:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self.agenerate(user_prompt))
        raise AssistantError(
            "provider_async_required", "Async callers must use the asynchronous provider interface.", 500
        )

    def _client(self):
        return self.client_factory(
            timeout=httpx.Timeout(
                self.settings.ollama_timeout_seconds,
                connect=self.settings.ollama_connect_timeout_seconds,
            ),
            follow_redirects=False,
            trust_env=False,
            headers={"Accept": "application/json", "Accept-Encoding": "identity"},
        )

    async def _read_json(self, response):
        if response.headers.get("content-encoding", "identity").lower() != "identity":
            raise ValueError("Unexpected compressed response")
        length = response.headers.get("content-length")
        if length is not None and not 0 <= int(length) <= self.settings.ollama_max_response_bytes:
            raise ValueError("Response too large")
        body = bytearray()
        async for chunk in response.aiter_bytes(chunk_size=8192):
            if len(body) + len(chunk) > self.settings.ollama_max_response_bytes:
                raise ValueError("Response too large")
            body.extend(chunk)
        data = json.loads(body)
        if not isinstance(data, dict) or "error" in data:
            raise ValueError("Invalid response envelope")
        return data

    async def agenerate(self, user_prompt: str) -> ProviderResult:
        if self.settings.llm_provider != "ollama":
            raise AssistantError("provider_not_configured", "Ollama is not the selected provider.")
        base = local_endpoint(self.settings)
        if len(user_prompt.encode()) > self.settings.rag_prompt_max_bytes:
            raise AssistantError("provider_request_failed", "Generation input exceeds the configured budget.", 422)
        payload = {
            "model": self.settings.ollama_model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            "stream": False,
            "think": False,
            "format": GeneratedAnswer.model_json_schema(),
            "options": {
                "num_predict": self.settings.llm_max_output_tokens,
                "num_ctx": self.settings.ollama_num_ctx,
                "temperature": 0,
            },
            # Release unified memory after each request; cold-load latency is expected.
            "keep_alive": 0,
        }
        try:
            async with asyncio.timeout(self.settings.ollama_total_timeout_seconds):
                async with self._client() as client:
                    for attempt in range(self.settings.llm_max_attempts):
                        try:
                            async with client.stream("POST", base + "/api/chat", json=payload) as response:
                                if response.status_code == 404:
                                    raise AssistantError(
                                        "provider_model_unavailable",
                                        "The configured local model is unavailable. Install it manually before live inference.",
                                    )
                                if response.status_code in (408, 429) or response.status_code >= 500:
                                    if attempt + 1 == self.settings.llm_max_attempts:
                                        raise AssistantError(
                                            "provider_unavailable", "Local generation is temporarily unavailable after bounded retries.", 503, 30
                                        )
                                elif response.status_code != 200:
                                    raise AssistantError(
                                        "provider_request_failed", "Ollama rejected the request. Check local model/API compatibility.", 502
                                    )
                                else:
                                    return self._result(await self._read_json(response))
                        except httpx.TimeoutException:
                            # Do not repeat inference after a timeout: the server may still be computing.
                            raise AssistantError("provider_timeout", "Local generation timed out. Try a shorter request.", 504) from None
                        except httpx.TransportError:
                            if attempt + 1 == self.settings.llm_max_attempts:
                                raise AssistantError(
                                    "provider_unavailable", "Cannot reach the local Ollama service after bounded retries.", 503, 30
                                ) from None
                        await asyncio.sleep(2 ** attempt)
        except TimeoutError:
            raise AssistantError("provider_timeout", "Local generation exceeded the total timeout.", 504) from None
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            raise AssistantError(
                "provider_response_invalid", "Ollama returned an invalid answer. No generated content was accepted.", 502
            ) from None

    def _result(self, data) -> ProviderResult:
        if data.get("done") is not True or data.get("done_reason") not in (None, "stop"):
            raise AssistantError("provider_incomplete", "Local generation did not finish a usable answer.", 502)
        message = data.get("message")
        if not isinstance(message, dict) or message.get("role") != "assistant" or not isinstance(message.get("content"), str):
            raise ValueError("Invalid message")
        if message.get("tool_calls"):
            raise ValueError("Tool calls are unsupported")
        answer = GeneratedAnswer.model_validate_json(message["content"], strict=True)
        usage = {}
        for source, target in (("prompt_eval_count", "input_tokens"), ("eval_count", "output_tokens")):
            value = data.get(source)
            if type(value) is int and value >= 0:
                usage[target] = value
        if "input_tokens" in usage and "output_tokens" in usage:
            usage["total_tokens"] = usage["input_tokens"] + usage["output_tokens"]
        return ProviderResult(answer, self.settings.ollama_model, usage)

    async def status(self) -> ProviderStatus:
        try:
            base = local_endpoint(self.settings)
        except AssistantError:
            return ProviderStatus(provider="ollama", status="misconfigured", message="Check the local endpoint and model configuration.")
        try:
            # Listing models does not load, download, or invoke one; no retries here.
            async with asyncio.timeout(self.settings.ollama_connect_timeout_seconds):
                async with self._client() as client:
                    async with client.stream("GET", base + "/api/tags") as response:
                        if response.status_code != 200:
                            return ProviderStatus(provider="ollama", status="misconfigured", message="Local service rejected the model-list request.")
                        data = await self._read_json(response)
            models = data.get("models")
            if not isinstance(models, list) or any(
                not isinstance(item, dict) or not isinstance(item.get("name"), str)
                for item in models
            ):
                raise ValueError("Invalid model list")
            available = any(item["name"] == self.settings.ollama_model for item in models)
            return ProviderStatus(
                provider="ollama",
                status="ready" if available else "model_unavailable",
                model_available=available,
                message="Local service and configured model are available; inference is not verified." if available else "Local service is running but the configured model is not installed.",
            )
        except (httpx.TransportError, TimeoutError):
            return ProviderStatus(provider="ollama", status="unreachable", message="Cannot reach the local Ollama service within the status timeout.")
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            return ProviderStatus(provider="ollama", status="misconfigured", message="Local service returned an invalid model-list response.")


async def provider_status(settings: Settings) -> ProviderStatus:
    if settings.llm_provider == "disabled":
        return ProviderStatus(provider="disabled", status="disabled", message="Generation is disabled.")
    if settings.llm_provider == "ollama":
        return await OllamaProvider(settings).status()
    configured = bool(settings.openai_api_key and settings.openai_api_key.get_secret_value())
    return ProviderStatus(
        provider="openai",
        status="configured_unverified" if configured else "misconfigured",
        message="OpenAI credentials are configured; no paid probe was made." if configured else "OpenAI credentials are not configured.",
    )
