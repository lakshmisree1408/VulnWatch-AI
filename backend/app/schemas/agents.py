from datetime import datetime
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    field_validator,
    model_validator,
)

from app.schemas.assistant import RetrievalFilters, RetrievalMetadata


class AnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=1, max_length=2000)
    limit: int = Field(default=5, ge=1, le=20)
    filters: RetrievalFilters = Field(default_factory=RetrievalFilters)

    @field_validator("query")
    @classmethod
    def nonblank(cls, value):
        if not value.strip():
            raise ValueError("Query cannot be blank")
        return value.strip()


class EvidenceReference(BaseModel):
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,19}$")
    url: str
    title: str
    vendor_advisory: bool = False
    provenance: str = "stored_source_reference"

    @field_validator("url")
    @classmethod
    def safe_reference(cls, value):
        from urllib.parse import urlsplit

        url = urlsplit(value)
        if (
            url.scheme not in ("http", "https")
            or not url.hostname
            or url.username
            or url.password
            or len(value) > 1500
        ):
            raise ValueError("Invalid advisory reference")
        return value


class EvidenceRecord(BaseModel):
    model_config = ConfigDict(frozen=True)
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,19}$")
    description: str
    cvss_score: float | None = Field(
        default=None, ge=0, le=10, strict=True, allow_inf_nan=False
    )
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"] | None = None
    is_kev: StrictBool
    published_at: datetime
    affected_software: list[Any]
    references: list[EvidenceReference]
    required_action: str | None = None
    limitations: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def reference_ids_match(self):
        if any(reference.cve_id != self.cve_id for reference in self.references):
            raise ValueError("Evidence references must belong to the same CVE")
        return self


class ResearchFindings(BaseModel):
    records: list[EvidenceRecord]
    retrieval: RetrievalMetadata
    limitations: list[str]


class RiskFinding(BaseModel):
    cve_id: str
    published_severity: str | None
    cvss_score: float | None
    known_exploitation: str
    potential_impact: str
    exposure: str = (
        "Unknown: no organizational deployment or exposure evidence was provided."
    )
    explanation: list[str]
    limitations: list[str]

    priority: Literal["P1", "P2", "P3", "P4", "NEEDS_REVIEW"] = "NEEDS_REVIEW"
    evidence_completeness: Literal["complete", "partial", "limited"] = "limited"
    impact_evidence: list[str] = Field(default_factory=list)
    evidence_dimensions: dict[str, bool] = Field(default_factory=dict)


class RiskAssessment(BaseModel):
    findings: list[RiskFinding]
    methodology: str = "Published CVSS and cached CISA KEV facts; deterministic interpretation, not LLM reasoning."


class RemediationFinding(BaseModel):
    cve_id: str
    status: Literal["documented", "unavailable"]
    guidance: str | None
    guidance_source: str | None
    references: list[EvidenceReference]
    limitations: list[str]

    fixed_versions: list[str] = Field(default_factory=list)
    verification: str = "Unavailable"


class RemediationFindings(BaseModel):
    findings: list[RemediationFinding]


class AgentError(BaseModel):
    code: str
    message: str


class AgentExecution(BaseModel):
    agent: Literal["research", "risk", "remediation"]
    status: Literal["completed", "failed", "timed_out", "skipped"]
    started_at: datetime | None
    finished_at: datetime
    duration_ms: float
    error: AgentError | None = None


class AnalysisResponse(BaseModel):
    request_id: str
    status: Literal["completed", "partial", "failed", "no_evidence"]
    research: ResearchFindings | None
    risk: RiskAssessment | None
    remediation: RemediationFindings | None
    references: list[EvidenceReference]
    executions: list[AgentExecution]
    mode: Literal["deterministic"] = "deterministic"
    llm_used: Literal[False] = False
    generated_at: datetime
    duration_ms: float
