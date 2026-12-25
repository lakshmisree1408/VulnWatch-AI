import asyncio
import time
from datetime import datetime, timezone
from uuid import uuid4

from app.schemas.agents import AgentError, AgentExecution, AnalysisResponse


def utcnow():
    return datetime.now(timezone.utc)


class AgentOrchestrator:
    def __init__(self, research, risk, remediation, timeout_seconds=15):
        self.research, self.risk, self.remediation = research, risk, remediation
        self.timeout_seconds = timeout_seconds

    async def _stage(self, name, agent, payload):
        started_at = utcnow()
        started = time.monotonic()
        value = None
        error = None
        try:
            value = await asyncio.wait_for(
                agent.run(payload), timeout=self.timeout_seconds
            )
            status = "completed"
        except TimeoutError:
            status = "timed_out"
            error = AgentError(
                code="agent_timeout", message=f"{name} exceeded its execution deadline."
            )
        except Exception:
            status = "failed"
            error = AgentError(
                code="agent_failed",
                message=f"{name} failed; check local evidence services and configuration.",
            )
        return value, AgentExecution(
            agent=name,
            status=status,
            started_at=started_at,
            finished_at=utcnow(),
            duration_ms=round((time.monotonic() - started) * 1000, 2),
            error=error,
        )

    async def analyze(self, request):
        started = time.monotonic()
        research, research_execution = await self._stage(
            "research", self.research, request
        )
        executions = [research_execution]
        risk = remediation = None
        if research is not None and research.records:
            # No shared SQLAlchemy session: immutable evidence snapshots feed independent analyses.
            risk_result, remediation_result = await asyncio.gather(
                self._stage("risk", self.risk, research.model_copy(deep=True)),
                self._stage(
                    "remediation", self.remediation, research.model_copy(deep=True)
                ),
            )
            risk, risk_execution = risk_result
            remediation, remediation_execution = remediation_result
            executions.extend([risk_execution, remediation_execution])
            status = (
                "completed"
                if all(item.status == "completed" for item in executions)
                else "partial"
            )
        else:
            reason = (
                "Research returned no evidence."
                if research is not None
                else "Research did not complete."
            )
            for name in ("risk", "remediation"):
                executions.append(
                    AgentExecution(
                        agent=name,
                        status="skipped",
                        started_at=None,
                        finished_at=utcnow(),
                        duration_ms=0,
                        error=AgentError(code="dependency_unavailable", message=reason),
                    )
                )
            status = "no_evidence" if research is not None else "failed"
        refs = (
            [ref for record in research.records for ref in record.references]
            if research
            else []
        )
        return AnalysisResponse(
            request_id=str(uuid4()),
            status=status,
            research=research,
            risk=risk,
            remediation=remediation,
            references=refs,
            executions=executions,
            generated_at=utcnow(),
            duration_ms=round((time.monotonic() - started) * 1000, 2),
        )
