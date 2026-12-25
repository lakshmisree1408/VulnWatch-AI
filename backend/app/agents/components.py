"""Independent typed deterministic components. No LLM providers or remote advisory fetches."""

import asyncio
import threading

from sqlalchemy.orm import Session

from app.assistant.retrieval import INJECTION, retrieve
from app.assistant.validation import references
from app.schemas.agents import (
    AnalysisRequest,
    EvidenceRecord,
    EvidenceReference,
    RemediationFindings,
    ResearchFindings,
    RiskAssessment,
)
from app.schemas.assistant import ChatRequest


class ResearchAgent:
    def __init__(self, engine, runtime, settings):
        self.engine, self.runtime, self.settings = engine, runtime, settings
        self._workers = threading.BoundedSemaphore(2)

    async def run(self, request: AnalysisRequest) -> ResearchFindings:
        return await asyncio.to_thread(self._research, request)

    def _research(self, request):
        if not self._workers.acquire(blocking=False):
            raise RuntimeError("Research capacity reached")
        try:
            settings = self.settings.model_copy(
                update={"rag_evidence_limit": request.limit}
            )
            with Session(self.engine) as session:
                evidence, metadata = retrieve(
                    session,
                    self.runtime,
                    ChatRequest(message=request.query, filters=request.filters),
                    settings,
                )
                records = []
                for item in evidence:
                    row = item.row
                    records.append(evidence_record(row))
            return ResearchFindings(
                records=records, retrieval=metadata, limitations=metadata.warnings
            )
        finally:
            self._workers.release()


class RiskAnalysisAgent:
    async def run(self, research: ResearchFindings) -> RiskAssessment:
        from app.agents.intelligence import classify_risk

        await asyncio.sleep(0)
        return RiskAssessment(
            findings=[classify_risk(row) for row in research.records],
            methodology="Custom ordinal triage v1: KEV → P1; critical/high → P2; unknown severity → NEEDS_REVIEW; medium → P3; low/none → P4. Evidence completeness and product metadata describe confidence/applicability gaps, never organizational exposure.",
        )


class RemediationAgent:
    async def run(self, research: ResearchFindings) -> RemediationFindings:
        from app.agents.intelligence import remediation_intelligence

        await asyncio.sleep(0)
        return RemediationFindings(
            findings=[remediation_intelligence(row) for row in research.records]
        )


def evidence_record(row):
    tagged = {
        ref.get("url")
        for ref in (row.source_references or [])
        if isinstance(ref, dict) and "Vendor Advisory" in (ref.get("tags") or [])
    }
    refs = [
        EvidenceReference(
            **source.model_dump(),
            vendor_advisory=source.url in tagged,
            provenance="nvd_vendor_advisory_tag"
            if source.url in tagged
            else "stored_source_reference",
        )
        for source in references(row)
    ]
    cisa = row.cisa_data if isinstance(row.cisa_data, dict) else {}
    action = (
        cisa.get("requiredAction")
        if row.is_kev and cisa.get("cveID") == row.cve_id
        else None
    )
    if not isinstance(action, str) or not action.strip() or INJECTION.search(action):
        action = None
    return EvidenceRecord(
        cve_id=row.cve_id,
        description=row.description,
        cvss_score=row.cvss_score,
        severity=row.severity,
        is_kev=row.is_kev,
        published_at=row.published_at,
        affected_software=row.affected_software,
        references=refs,
        required_action=action,
        limitations=["Local advisory subset; reference bodies have not been fetched."],
    )
