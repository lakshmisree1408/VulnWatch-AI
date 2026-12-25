from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.api.vulnerabilities import Severity


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class HistoryMessage(StrictModel):
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=2000)


class RetrievalFilters(StrictModel):
    severity: Severity | None = None
    kev_only: bool | None = None


class ChatRequest(StrictModel):
    message: str = Field(min_length=1, max_length=2000)
    history: list[HistoryMessage] = Field(default_factory=list, max_length=6)
    filters: RetrievalFilters = Field(default_factory=RetrievalFilters)

    @field_validator("message")
    @classmethod
    def nonblank(cls, value):
        value = value.strip()
        if not value:
            raise ValueError("Message must not be blank")
        return value

    @model_validator(mode="after")
    def history_budget(self):
        if sum(len(item.content) for item in self.history) > 8000:
            raise ValueError("Conversation history is too large")
        return self


class GeneratedClaim(StrictModel):
    kind: Literal["fact", "analysis", "remediation"]
    cve_id: str = Field(min_length=13, max_length=32)
    field: Literal[
        "description", "cvss", "kev", "affected", "published", "required_action"
    ]
    text: str = Field(min_length=1, max_length=600)
    quote: str = Field(min_length=3, max_length=600)


class GeneratedAnswer(StrictModel):
    insufficient_evidence: bool
    claims: list[GeneratedClaim] = Field(max_length=8)


class SourceReference(BaseModel):
    cve_id: str
    title: str
    url: str


class TokenUsage(BaseModel):
    input_tokens: int | None = None
    output_tokens: int | None = None
    total_tokens: int | None = None
    approximate_input_tokens: int


class RetrievalMetadata(BaseModel):
    strategy: str = "reciprocal_rank_fusion"
    rrf_k: int
    keyword_candidates: int
    semantic_candidates: int
    evidence_cve_ids: list[str]
    evidence_count: int
    degraded: bool
    warnings: list[str]
    latency_ms: float


class ChatResponse(BaseModel):
    answer: str
    claims: list[GeneratedClaim]
    supporting_cve_ids: list[str]
    sources: list[SourceReference]
    retrieval: RetrievalMetadata
    model: str | None
    usage: TokenUsage | None
    insufficient_evidence: bool
    generation: Literal["llm", "not_requested"]
    latency_ms: float


class ProviderStatus(BaseModel):
    provider: Literal["disabled", "ollama", "openai"]
    status: Literal["disabled", "ready", "model_unavailable", "unreachable", "misconfigured", "configured_unverified"]
    model_available: bool | None = None
    live_generation_verified: bool = False
    message: str
