import asyncio
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.agents.components import RemediationAgent, ResearchAgent, RiskAnalysisAgent
from app.agents.orchestrator import AgentOrchestrator
from app.core.config import Settings
from app.main import with_cors
from app.schemas.agents import AnalysisRequest, EvidenceRecord, ResearchFindings
from app.schemas.assistant import RetrievalMetadata
from app.services.normalize import normalize_nvd
from app.services.repository import store_nvd
from tests.auth_helpers import create_feature_app as create_app


@pytest.fixture
def research(nvd_record):
    record = EvidenceRecord(
        **{
            key: value
            for key, value in normalize_nvd(nvd_record).items()
            if key
            in (
                "cve_id",
                "description",
                "cvss_score",
                "severity",
                "published_at",
                "affected_software",
            )
        },
        is_kev=False,
        references=[],
    )
    return ResearchFindings(
        records=[record],
        limitations=[],
        retrieval=RetrievalMetadata(
            rrf_k=60,
            keyword_candidates=1,
            semantic_candidates=0,
            evidence_cve_ids=[record.cve_id],
            evidence_count=1,
            degraded=False,
            warnings=[],
            latency_ms=1,
        ),
    )


def test_orchestration_order_and_typed_communication(research):
    events = []

    async def gather(_):
        events.append("research")
        return research

    async def risk(data):
        assert isinstance(data, ResearchFindings)
        assert events[0] == "research"
        events.append("risk")
        return await RiskAnalysisAgent().run(data)

    async def remediation(data):
        assert events[0] == "research"
        events.append("remediation")
        return await RemediationAgent().run(data)

    orchestrator = AgentOrchestrator(
        Mock(run=gather), Mock(run=risk), Mock(run=remediation)
    )
    result = asyncio.run(orchestrator.analyze(AnalysisRequest(query="test")))
    assert result.status == "completed" and result.llm_used is False
    assert [item.agent for item in result.executions] == [
        "research",
        "risk",
        "remediation",
    ]
    assert (
        result.risk.findings[0].cvss_score == 9.8
        and result.remediation.findings[0].guidance is None
    )


def test_agent_failure_preserves_independent_result(research):
    orchestrator = AgentOrchestrator(
        Mock(run=AsyncMock(return_value=research)),
        Mock(run=AsyncMock(side_effect=RuntimeError("private"))),
        RemediationAgent(),
    )
    result = asyncio.run(orchestrator.analyze(AnalysisRequest(query="test")))
    assert result.status == "partial" and result.remediation and result.risk is None
    assert "private" not in result.model_dump_json()


def test_timeout_and_missing_evidence(research):
    async def slow(_):
        await asyncio.sleep(0.1)

    orchestrator = AgentOrchestrator(
        Mock(run=slow), RiskAnalysisAgent(), RemediationAgent(), 0.01
    )
    result = asyncio.run(orchestrator.analyze(AnalysisRequest(query="test")))
    assert result.status == "failed" and result.executions[0].status == "timed_out"
    assert result.executions[1].status == "skipped"
    research.records = []
    orchestrator.research = Mock(run=AsyncMock(return_value=research))
    assert (
        asyncio.run(orchestrator.analyze(AnalysisRequest(query="test"))).status
        == "no_evidence"
    )


def test_real_research_and_api(db_engine, nvd_record):
    with Session(db_engine) as session, session.begin():
        store_nvd(session, [normalize_nvd(nvd_record)])
    settings = Settings(_env_file=None, database_url=None)
    api = create_app(settings)
    api.state.db_engine = db_engine
    api.state.agents = AgentOrchestrator(
        ResearchAgent(db_engine, Mock(), settings),
        RiskAnalysisAgent(),
        RemediationAgent(),
    )
    api.state.llm_provider.generate = Mock(
        side_effect=AssertionError("No LLM calls allowed")
    )
    with TestClient(with_cors(api)) as client:
        response = client.post("/api/agents/analyze", json={"query": nvd_record["id"]})
        assert response.status_code == 200 and response.json()["status"] == "completed"
        assert response.json()["research"]["records"][0]["cve_id"] == nvd_record["id"]
        assert (
            client.post("/api/agents/analyze", json={"query": " "}).status_code == 422
        )
        assert (
            client.post(
                "/api/agents/analyze", json={"query": "test", "limit": 21}
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/agents/analyze", json={"query": "test", "model": "paid"}
            ).status_code
            == 422
        )
    api.state.llm_provider.generate.assert_not_called()
