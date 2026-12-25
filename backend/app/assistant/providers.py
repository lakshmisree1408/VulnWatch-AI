"""Provider contract; REST adapter uses existing HTTP dependency, no agent framework."""

import json
import time
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from typing import Protocol

import httpx2 as httpx

from app.assistant.errors import AssistantError
from app.assistant.prompts import SYSTEM_PROMPT
from app.core.config import Settings
from app.schemas.assistant import GeneratedAnswer


@dataclass
class ProviderResult:
    answer: GeneratedAnswer
    model: str
    usage: dict


class LLMProvider(Protocol):
    def generate(self, user_prompt: str) -> ProviderResult: ...
    def close(self) -> None: ...


class OpenAIProvider:
    def __init__(
        self, settings: Settings, client=None, sleep=time.sleep, clock=time.monotonic
    ):
        self.settings = settings
        self.client = client or httpx.Client(
            timeout=settings.llm_timeout_seconds, follow_redirects=False
        )
        self.sleep, self.clock = sleep, clock

    def close(self):
        self.client.close()

    def generate(self, user_prompt: str) -> ProviderResult:
        settings = self.settings
        if settings.llm_provider != "openai" or not settings.openai_api_key:
            raise AssistantError(
                "provider_not_configured",
                "AI generation is not configured. Set OPENAI_API_KEY in backend/.env and restart the API. Keyword and semantic search remain available.",
            )
        payload = {
            "model": settings.llm_model,
            "store": False,
            "max_output_tokens": settings.llm_max_output_tokens,
            "input": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            "text": {
                "format": {
                    "type": "json_schema",
                    "name": "grounded_advisory_answer",
                    "strict": True,
                    "schema": GeneratedAnswer.model_json_schema(),
                }
            },
        }
        deadline = self.clock() + settings.llm_total_timeout_seconds
        for attempt in range(settings.llm_max_attempts):
            remaining = deadline - self.clock()
            if remaining <= 0:
                break
            delay = 2**attempt
            try:
                with self.client.stream(
                    "POST",
                    "https://api.openai.com/v1/responses",
                    headers={
                        "Authorization": f"Bearer {settings.openai_api_key.get_secret_value()}"
                    },
                    json=payload,
                    timeout=min(settings.llm_timeout_seconds, remaining),
                ) as response:
                    status = response.status_code
                    if status in (408, 409, 429) or status >= 500:
                        retry_after = response.headers.get("Retry-After", "")
                        if retry_after:
                            try:
                                delay = max(delay, float(retry_after))
                            except ValueError:
                                try:
                                    delay = max(
                                        delay,
                                        parsedate_to_datetime(retry_after).timestamp()
                                        - time.time(),
                                    )
                                except (ValueError, TypeError):
                                    pass
                        if delay > 5:
                            raise AssistantError(
                                "provider_rate_limited",
                                "Provider requested a longer retry delay. Try again later.",
                                503,
                                30,
                            )
                        raise httpx.HTTPStatusError(
                            "Transient provider error",
                            request=response.request,
                            response=response,
                        )
                    if status in (401, 403):
                        raise AssistantError(
                            "provider_authentication",
                            "Provider rejected authentication. Check the server-side API key and model access.",
                        )
                    if status >= 400:
                        raise AssistantError(
                            "provider_request_failed",
                            "Provider rejected this generation request. Check the configured model and structured-output support.",
                            502,
                        )
                    body = bytearray()
                    for chunk in response.iter_bytes():
                        if self.clock() > deadline:
                            raise AssistantError(
                                "provider_timeout",
                                "Provider request exceeded the total timeout.",
                                504,
                            )
                        body.extend(chunk)
                        if len(body) > 131072:
                            raise AssistantError(
                                "provider_response_invalid",
                                "Provider response exceeded the size limit.",
                                502,
                            )
                    data = json.loads(body)
                if data.get("status") != "completed":
                    raise AssistantError(
                        "provider_incomplete",
                        "Provider did not complete a usable answer. Try a shorter question.",
                        502,
                    )
                content = [
                    part
                    for item in data.get("output", [])
                    if item.get("type") == "message"
                    for part in item.get("content", [])
                ]
                if any(part.get("type") == "refusal" for part in content):
                    raise AssistantError(
                        "provider_refused",
                        "Provider declined to generate an answer for this request.",
                        502,
                    )
                text = "".join(
                    part.get("text", "")
                    for part in content
                    if part.get("type") == "output_text"
                )
                answer = GeneratedAnswer.model_validate_json(text)
                usage = data.get("usage") or {}
                safe_usage = {
                    key: value
                    for key, value in usage.items()
                    if key in ("input_tokens", "output_tokens", "total_tokens")
                    and type(value) is int
                    and value >= 0
                }
                return ProviderResult(
                    answer, str(data.get("model") or settings.llm_model), safe_usage
                )
            except AssistantError:
                raise
            except (httpx.TransportError, httpx.HTTPStatusError):
                if (
                    attempt + 1 < settings.llm_max_attempts
                    and delay <= deadline - self.clock()
                ):
                    self.sleep(delay)
                else:
                    break
            except (ValueError, TypeError, KeyError, AttributeError):
                raise AssistantError(
                    "provider_response_invalid",
                    "Provider returned an invalid answer. No generated content was accepted.",
                    502,
                ) from None
        raise AssistantError(
            "provider_unavailable",
            "Provider unavailable after bounded retries. Try again later.",
            503,
            30,
        )


class DisabledProvider:
    def generate(self, _user_prompt: str) -> ProviderResult:
        raise AssistantError(
            "provider_not_configured",
            "AI generation is disabled. Configure a server-side provider and restart the API. Search and deterministic analysis remain available.",
        )

    def close(self):
        pass


def create_provider(settings: Settings) -> LLMProvider:
    """Select exactly one provider; construction performs no inference or probes."""
    if settings.llm_provider == "disabled":
        return DisabledProvider()
    if settings.llm_provider == "ollama":
        from app.assistant.ollama import OllamaProvider

        return OllamaProvider(settings)
    if settings.llm_provider == "openai":
        return OpenAIProvider(settings)
    raise AssistantError("provider_misconfigured", "Invalid server-side provider configuration.")
